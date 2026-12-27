"""ClamAV detections are tied to the right file, and gaps in the scan are reported."""

import errno
import hashlib
import json
import os
import shutil
import socket
import struct
import tempfile
import threading
from pathlib import Path

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

EICAR = b"stand-in for a detected file"


class FakeClamd:
    """Speaks clamd's INSTREAM protocol: length-prefixed chunks, then one reply."""

    def __init__(self, path: str):
        self.path = path
        self.stream_limit = 1024 * 1024
        self.starts = 0
        self._listener = None

    def start(self):
        self.starts += 1
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(self.path)
        self._listener.listen()
        threading.Thread(target=self._serve, args=(self._listener,), daemon=True).start()

    def stop(self):
        if self._listener:
            self._listener.close()
            self._listener = None
            Path(self.path).unlink()

    def _serve(self, listener):
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection, connection.makefile("rb") as stream:
                command = stream.read(10)
                if not command:  # only checking whether the daemon is up
                    continue
                assert command == b"zINSTREAM\0"
                reply = self._scan(stream)
                if reply is None:  # crashed on this file
                    self.stop()
                    return
                connection.sendall(reply + b"\0")

    def _scan(self, stream):
        data = b""
        while size := struct.unpack("!L", stream.read(4))[0]:
            data += stream.read(size)
            if len(data) > self.stream_limit:
                return b"INSTREAM size limit exceeded. ERROR"
        if data == b"crash":
            return None
        if data == b"archive bomb":
            return b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND"
        return b"stream: Unix.Trojan.Mirai-1 FOUND" if data == EICAR else b"stream: OK"


@pytest.fixture
def clamd():
    directory = tempfile.mkdtemp(dir="/tmp")  # socket paths have to be short
    daemon = FakeClamd(f"{directory}/clamd.sock")
    yield daemon
    daemon.stop()
    shutil.rmtree(directory)


@pytest.fixture
def scan(make_tool, monkeypatch, clamd):
    def run(prepare=lambda tool: None):
        tool, _ = make_tool("clamav")
        monkeypatch.setattr(type(tool), "SOCKET_PATH", clamd.path)
        monkeypatch.setattr(tool, "_download_definitions", lambda: None)
        monkeypatch.setattr(tool, "_start_clamd", clamd.start)
        monkeypatch.setattr(tool, "_stop_clamd", clamd.stop)
        prepare(tool)
        return tool.run()

    return run


def test_a_clean_disk(scan, disk):
    (disk / "file").write_bytes(b"harmless" * 100_000)
    result = scan()
    assert (result.status, result.findings) == ("success", [])
    assert (result.files_scanned, result.bytes_scanned) == (1, 800_000)


@pytest.mark.parametrize("name", ["mal\n", "x\n/usr/sbin/sshd", "a: b FOUND", "plain"])
def test_a_detection_names_the_infected_file(scan, disk, name):
    path = disk / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(EICAR)
    result = scan()
    assert [f.file_path for f in result.findings] == [f"/{name}"]
    assert result.findings[0].rule_name == "Unix.Trojan.Mirai-1"
    assert result.status == "success"


def test_a_name_that_is_not_utf8_does_not_lose_detections(scan, disk):
    """macOS cannot store such a name, so the walk reports one for an ordinary file."""
    (disk / "implant").write_bytes(EICAR)

    def rename_in_walk(tool):
        good, bad = tool.reader.stat("/implant"), tool.reader.stat("/implant")
        bad.path = "/\udcff"
        open_file = tool.reader.open_file
        tool.reader.walk = lambda _path: iter([("/", [], [good, bad])])
        tool.reader.open_file = lambda path: open_file(path.replace("\udcff", "implant"))

    assert [f.file_path for f in scan(rename_in_walk).findings] == ["/implant", "/\udcff"]


@pytest.mark.parametrize(
    "content, reason",
    [(b"x" * 1024 * 1024 * 3, "size limit exceeded"), (b"archive bomb", "Heuristics.Limits.Exceeded")],
)
def test_a_file_over_the_limits_is_listed_as_not_scanned(scan, disk, aws, content, reason):
    (disk / "big").write_bytes(content)
    (disk / "implant").write_bytes(EICAR)
    result = scan()
    assert [f.file_path for f in result.findings] == ["/implant"]
    assert (result.status, result.errors_count, result.files_scanned) == ("partial", 1, 1)
    [entry] = json.loads(aws.uploads["cases/case-1/clamav/raw/not_scanned.json"])
    assert entry["file"] == "/big"
    assert reason in entry["reason"]


def test_a_reset_after_the_reply_does_not_replace_the_reason(scan, disk, aws):
    """Linux reports one after the reply, because clamd did not read the rest of the file."""

    class ResetAtTheEnd:
        def __init__(self, connection):
            self._connection = connection

        def __getattr__(self, name):
            return getattr(self._connection, name)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self._connection.close()

        def recv(self, size):
            if data := self._connection.recv(size):
                return data
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

    def reset_connections(tool):
        connect = tool._connect
        tool._connect = lambda: ResetAtTheEnd(connect())

    (disk / "big").write_bytes(b"x" * 1024 * 1024 * 3)
    (disk / "implant").write_bytes(EICAR)
    result = scan(reset_connections)
    assert [f.file_path for f in result.findings] == ["/implant"]
    [entry] = json.loads(aws.uploads["cases/case-1/clamav/raw/not_scanned.json"])
    assert (entry["file"], entry["reason"]) == ("/big", "INSTREAM size limit exceeded. ERROR")


def test_a_pipe_in_place_of_settings_is_listed_as_not_scanned(scan, disk, aws):
    (disk / "implant").write_bytes(EICAR)
    (disk / "etc" / "cron.d").mkdir(parents=True)
    os.mkfifo(disk / "etc" / "cron.d" / "job")
    os.mkfifo(disk / "ordinary")
    result = scan()
    assert (result.status, result.errors_count, len(result.findings)) == ("partial", 1, 1)
    assert result.metadata["special_files"] == 2
    [entry] = json.loads(aws.uploads["cases/case-1/clamav/raw/not_scanned.json"])
    assert entry["file"] == "/etc/cron.d/job"


def test_a_file_that_crashes_the_scanner_does_not_protect_the_others(scan, disk, clamd):
    (disk / "a").write_bytes(b"crash")
    (disk / "b").write_bytes(EICAR)
    result = scan()
    assert [f.file_path for f in result.findings] == ["/b"]
    assert (result.status, result.errors_count) == ("partial", 1)
    assert clamd.starts == 2


def test_a_scanner_that_keeps_crashing_fails_the_scan_but_keeps_its_findings(scan, disk):
    (disk / "implant").write_bytes(EICAR)
    for i in range(10):
        (disk / f"z{i}").write_bytes(b"crash")
    result = scan(lambda tool: setattr(
        tool.reader, "walk", lambda _: iter([("/", [], [tool.reader.stat(f"/{n}") for n in ["implant"] + [f"z{i}" for i in range(10)]])])
    ))
    assert result.status == "failed"
    assert [f.file_path for f in result.findings] == ["/implant"]


@pytest.fixture
def scan_with_databases(make_tool, monkeypatch, clamd, aws, disk, tmp_path):
    """Returns run(names): scans with only these files in the signatures bucket."""
    (disk / "file").write_bytes(b"harmless")
    sigtool = tmp_path / "bin" / "sigtool"
    sigtool.parent.mkdir()
    sigtool.write_text('#!/bin/bash\nset -e\necho "File: $2"\necho "Version: $(cat "$2")"\necho "Signatures: 3"\n')
    sigtool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{sigtool.parent}:{os.environ['PATH']}")

    def run(files):
        for name, content in files.items():
            aws.objects[f"signatures/clamav/{name}"] = content
        tool, _ = make_tool("clamav")
        monkeypatch.setattr(type(tool), "SOCKET_PATH", clamd.path)
        monkeypatch.setattr(type(tool), "DATABASE_DIR", str(tmp_path))
        monkeypatch.setattr(tool, "_start_clamd", clamd.start)
        monkeypatch.setattr(tool, "_stop_clamd", clamd.stop)
        return tool.run()

    return run


@pytest.mark.parametrize("extension", ["cvd", "cld"])
def test_the_version_is_read_from_the_daily_database(scan_with_databases, extension):
    files = {f"main.{extension}": b"62", f"daily.{extension}": b"27500", f"bytecode.{extension}": b"335"}
    result = scan_with_databases(files)
    assert (result.status, result.signature_version) == ("success", "27500")
    assert result.metadata["databases_missing"] == []


@pytest.mark.parametrize("missing, version", [("main", "27500"), ("daily", "unknown"), ("bytecode", "27500")])
def test_a_missing_database_makes_the_result_partial(scan_with_databases, missing, version):
    files = {"main.cvd": b"62", "daily.cvd": b"27500", "bytecode.cvd": b"335"}
    del files[f"{missing}.cvd"]
    result = scan_with_databases(files)
    assert (result.status, result.files_scanned, result.errors_count) == ("partial", 1, 1)
    assert result.metadata["databases_missing"] == [missing]
    assert result.signature_version == version


@pytest.mark.parametrize("cld, cvd, kept", [("9999", "28000", "cvd"), ("28001", "28000", "cld"), ("x", "1", "cvd")])
def test_the_newer_database_is_used_if_the_bucket_has_two(scan_with_databases, tmp_path, cld, cvd, kept):
    # freshclam makes a .cld when it updates a .cvd, and an upload does not delete the other
    files = {"main.cvd": b"62", "bytecode.cvd": b"335"}
    for extension, version in (("cld", cld), ("cvd", cvd)):
        files[f"daily.{extension}"] = f"ClamAV-VDB:24 Dec 2026 08-32 -0400:{version}:2000000:90:X:X:me:1".encode()
    result = scan_with_databases(files)
    assert (result.status, result.metadata["databases_missing"]) == ("success", [])
    assert [path.name for path in tmp_path.glob("daily.*")] == [f"daily.{kept}"]


@pytest.mark.parametrize(
    "error",
    [ClientError({"Error": {"Code": "503"}}, "GetObject"), ReadTimeoutError(endpoint_url="x"), OSError("disk full")],
)
def test_an_older_database_is_not_used_silently_if_the_other_cannot_be_downloaded(scan_with_databases, error):
    files = {"main.cvd": b"62", "daily.cld": b"9999", "daily.cvd": error, "bytecode.cvd": b"335"}
    result = scan_with_databases(files)
    assert (result.status, result.files_scanned, result.metadata["databases_missing"]) == ("partial", 1, ["daily"])


def test_the_version_is_that_of_the_database_and_not_of_an_older_note(scan_with_databases):
    daily = b"ClamAV-VDB:24 Dec 2026 08-32 -0400:28000:2000000:90:X:X:me:1"
    files = {"main.cvd": b"62", "daily.cvd": daily, "bytecode.cvd": b"335", "version.txt": b"9999"}
    assert scan_with_databases(files).signature_version == "28000"


def test_a_detection_records_the_hash_of_the_file(scan, disk):
    (disk / "implant").write_bytes(EICAR)
    [finding] = scan().findings
    assert finding.metadata["sha256"] == hashlib.sha256(EICAR).hexdigest()


def test_a_detected_file_that_could_not_be_hashed_is_still_a_finding(scan, disk):
    (disk / "implant").write_bytes(EICAR)

    def run_out_of_time_after_the_scan(tool):
        scan_file = tool._scan_file

        def scan_one(path):
            signature = scan_file(path)
            tool.config.scan_deadline = 0
            return signature

        tool._scan_file = scan_one

    [finding] = scan(run_out_of_time_after_the_scan).findings
    assert finding.metadata["sha256"] is None
    assert "time limit" in finding.metadata["sha256_error"]
