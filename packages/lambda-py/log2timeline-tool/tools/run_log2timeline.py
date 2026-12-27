"""
Runs Plaso's log2timeline with the same arguments, after correcting mistakes in Plaso 20240308.

- Plaso opens some files on the disk without checking what they are, such as /etc/localtime in
  any case. If one is a pipe, that waits forever for a program at its other end. An error
  instead would end the whole extraction, so Plaso sees an empty file in place of the pipe. The
  timeline still lists it as a pipe.
- It opens the files next to a database or a cache by their names, also if they are links. Those
  lead to the files of this container instead of the disk, so Plaso sees an empty file there too.
- Settings that are not UTF-8, or that Plaso does not expect, ended the whole extraction.
- A time that it cannot convert, which any user can write to a file, made it wait forever.
- After some lines that it cannot read, or a large hole, Plaso ended a text log.
- Times without a zone, as in most system logs, were taken for UTC whatever zone the host had.
- A line with an empty message in a system log took the next line, whose event was lost.
- So were lines from another host, with a time of another precision or with "Z", and lines after
  NUL characters.
- A line that does not begin with a time became a part of the message before it, without a warning.
- Lines of the package manager of SUSE, with the tag "[RPM][pid]", were rejected.
- Audit logs were taken for binary files, because of a character that auditd puts in its lines,
  and were rejected if auditd also puts the name of the host there.
- A binary field or a damaged entry ended a journal, one without entries was an error, and one
  in the new format garbled the next one.
- Two parsers failed on files that only resemble their format, such as console fonts of Ubuntu.
- A file that took longer than 15 minutes ended there, without a warning.
- So did compressed logs after the first 8 or 16 MB, as if they had nothing more.
- Login records of a 64-bit ARM host were garbled, and a damaged one ended the file.
"""

import io
import os
import posixpath
import re
import stat
import sys
import zoneinfo
from collections import deque
from datetime import datetime, timedelta

import pytz
from dfdatetime import interface as dates
from dfdatetime import semantic_time
from dfvfs.file_io import compressed_stream_io, os_file_io
from dfvfs.lib import gzipfile
from log_files import MAX_LOGIN_HISTORY_BYTES, UNKNOWN_TIME_ZONE, is_empty_journal, login_records
from plaso.engine import timeliner
from plaso.lib import errors
from plaso.multi_process import extraction_process
from plaso.parsers import opera, pls_recall, systemd_journal, text_parser, utmp
from plaso.parsers.text_plugins import selinux, syslog
from plaso.preprocessors import interface as preprocessors
from plaso.scripts import log2timeline

MAX_TIME_ZONE_BYTES = 1024 * 1024
MAX_DAMAGED_ENTRIES = 1000  # Of a journal
ISO_TIME = re.compile(
    r"^((?:<\d{1,3}>1 )?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)(?=\s)", re.ASCII | re.MULTILINE
)
# What ends a message in a system log, once the times are corrected
TIME_OF_LINE = (
    r"(?:\w{3}\s+\d{1,2}\s\d\d:\d\d:\d\d|(?:<\d{1,3}>1\s)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d\s)"
)
NEAR_END = r"[^\n]{0,60}\Z"  # Plaso may have read only a part of a time here
TIME_OR_END = re.compile(f"{TIME_OF_LINE}|{NEAR_END}", re.ASCII | re.DOTALL)
LINE_WITHOUT_TIME = re.compile(rf"\n(?!{TIME_OF_LINE}|[ \t\r]*+(?:\n|\Z)|{NEAR_END})", re.ASCII | re.DOTALL)
# Other logs, such as those of load balancers on AWS, have such a time too
SYSLOG_LINE = re.compile(r"<\d{1,3}>1 \S|\S+ \S+ [^\s:\[]+(?:\[\d+\])?: ")
LOGIN_HISTORY_NAMES = re.compile(r"[bw]tmp(?:[-.]\d+)*(?:\.(?:gz|xz|bz2|zst))?")

open_file = os_file_io.OSFile._Open
read_gzip = gzipfile.GzipMember.ReadAtOffset
read_compressed = compressed_stream_io.CompressedStream.read
parse_settings = preprocessors.FileArtifactPreprocessorPlugin._ParseFileEntry
get_event = timeliner.EventDataTimeliner._GetEvent
get_timestamp = dates.DateTimeValues.GetPlasoTimestamp
parse_syslog_lines = syslog.BaseSyslogTextPlugin._ParseLines
is_syslog = syslog.SyslogTextPlugin.CheckRequiredFormat
is_audit_log = selinux.SELinuxTextPlugin.CheckRequiredFormat
read_lines = text_parser.EncodedTextReader.ReadLines
read_line = text_parser.EncodedTextReader.ReadLine
parse_journal = systemd_journal.SystemdJournalParser.ParseFileObject
parse_journal_entry = systemd_journal.SystemdJournalParser._ParseJournalEntry
parse_journal_data = systemd_journal.SystemdJournalParser._ParseDataObject
is_recall_file = pls_recall.PlsRecallParser._VerifyFirstRecord
is_valid_url = opera.OperaGlobalHistoryParser._IsValidUrl
parse_logins = utmp.UtmpParser.ParseFileObject
process_path = extraction_process.ExtractionWorkerProcess._ProcessPathSpec


class ConsumedEntries:
    """An iterator that removes from a queue what it returns."""

    def __init__(self, entries):
        self._entries = entries

    def __iter__(self):
        while self._entries:
            yield self._entries.popleft()


class LoginRecords(io.BytesIO):
    """Login records in the form of a file that Plaso can read."""

    def get_size(self):
        return len(self.getbuffer())


def is_behind_link(location):
    """Whether a link on the disk leads to this path. The path of the disk itself may contain links."""
    mount = sys.argv[-1]
    return os.path.realpath(location) != os.path.join(os.path.realpath(mount), os.path.relpath(location, mount))


def open_regular_file(self, mode="rb"):
    location = getattr(self._path_spec, "location", None)
    if location and (is_behind_link(location) or not stat.S_ISREG(os.stat(location).st_mode)):
        self._file_object = io.BytesIO()
        self._size = 0
        return None
    return open_file(self, mode=mode)


def read_all_of_gzip(self, offset, size=None):
    if offset == self._cache_end_offset and offset < self.uncompressed_data_size:
        # Read on, without starting again at the beginning of the file
        self._cache, self._cache_start_offset, self._cache_end_offset = b"", None, None
    return read_gzip(self, offset, size)


def read_all_of_compressed(self, size=None):
    if size is None:
        size = self.get_size()
    parts = []
    while size > 0:
        left = self._uncompressed_data_size - self._uncompressed_data_offset
        if not self._realign_offset and left <= 0:
            if self._current_offset >= self.get_size() or not self._ReadCompressedData(self._COMPRESSED_DATA_BUFFER_SIZE):
                break
            self._uncompressed_data_offset = 0
            continue
        # After a jump to another place, the first byte fills the buffer
        part = read_compressed(self, 1 if self._realign_offset else min(size, left))
        if not part:
            break
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def parse_settings_or_fail(self, mediator, file_entry):
    try:
        return parse_settings(self, mediator, file_entry)
    except errors.PreProcessFail:
        raise
    except Exception as e:
        raise errors.PreProcessFail(f"Unable to parse: {e}") from e  # Plaso goes on after this


def get_timestamp_or_none(self):
    try:
        return get_timestamp(self)
    except (ArithmeticError, ValueError):
        return None  # Plaso warns about it and goes on


class TimeZoneOfHost:
    """A time zone in the form that Plaso uses."""

    def __init__(self, get_offset):
        self._get_offset = get_offset
        for month in range(1, 13):
            self._get_offset(datetime(2025, month, 1))  # Raises an error if the zone is not valid

    def utcoffset(self, moment, is_dst=False):
        try:
            return self._get_offset(moment)
        except (ArithmeticError, ValueError):  # At the ends of the calendar
            return timedelta(0)


def read_time_zone(data):
    """Return the time zone in a file. Raises an error if the file has more or less than one."""
    file = io.BytesIO(data + b"\n")  # Python would search forever for a last line break that is missing
    zone = zoneinfo.ZoneInfo.from_file(file)
    if len(data) > MAX_TIME_ZONE_BYTES or file.tell() != len(data):
        raise ValueError("Damaged")
    return TimeZoneOfHost(lambda moment: moment.replace(tzinfo=zone).utcoffset())


def get_event_or_warn(self, storage_writer, event_data, event_data_stream, date_time, description):
    try:
        return get_event(self, storage_writer, event_data, event_data_stream, date_time, description)
    except Exception as e:
        self._ProduceTimeliningWarning(storage_writer, event_data, f"unable to convert the time: {e}")
        invalid = semantic_time.InvalidTime()
        return get_event(self, storage_writer, event_data, event_data_stream, invalid, description)


def find_time_zone(mount):
    """Return the time zone of the host, or None if it has none. Raises an error if it is not known."""
    etc = os.path.join(mount, "etc")
    path = os.path.join(etc, "localtime")
    if os.path.islink(etc):
        raise ValueError("Leads to another directory")
    if os.path.islink(path):
        target = posixpath.normpath(os.readlink(path))
        name = re.sub("^(?:posix|right)/", "", target.partition("/zoneinfo/")[2])
        if name not in pytz.all_timezones_set:
            raise ValueError("Leads to another file")
        zone = pytz.timezone(name)
        return TimeZoneOfHost(lambda moment: zone.localize(moment, is_dst=False).utcoffset())
    if not os.path.lexists(path):
        return None
    if not os.path.isfile(path):
        raise ValueError("Not a file")
    with open(path, "rb") as file:
        return read_time_zone(file.read(MAX_TIME_ZONE_BYTES + 1))


def set_time_zone(self, system_configurations):
    self._time_zone_of_host = None
    try:
        self._time_zone_of_host = find_time_zone(sys.argv[-1])
    except Exception:
        print(UNKNOWN_TIME_ZONE)


def correct_lines(reader):
    reader.lines = reader.lines.replace(" [RPM][", " RPM[")
    if getattr(reader, "is_syslog", False):
        lines = ISO_TIME.sub(correct_time, re.sub("(?<=\0)(?!\0)", "\n", reader.lines.lstrip("\0")))
        reader.lines = re.sub("(\n?)\0+\n", lambda hole: end_at_hole(hole, lines), lines)
        if reader.mediator and LINE_WITHOUT_TIME.search(reader.lines):
            reader.mediator.ProduceExtractionWarning("a line of this log does not begin with a time")
            reader.mediator = None
    reader.lines_size = len(reader.lines)


def end_at_hole(hole, lines):
    """A host that lost power can leave NUL characters, also in the middle of a line."""
    return "\n" if hole[1] or TIME_OR_END.match(lines, hole.end()) else " "


def correct_time(time):
    return f"{time[1]}.{(time[2] or '').ljust(6, '0')[:6]}{time[3].replace('Z', '+00:00')}"


def is_any_syslog(self, parser_mediator, text_reader):
    original = text_reader.lines, text_reader.lines_size
    if SYSLOG_LINE.match(text_reader.lines):
        text_reader.lines = ISO_TIME.sub(correct_time, text_reader.lines, count=1)
        text_reader.lines_size = len(text_reader.lines)
    if is_syslog(self, parser_mediator, text_reader):
        return True
    text_reader.lines, text_reader.lines_size = original
    return False


def is_any_audit_log(self, parser_mediator, text_reader):
    original = text_reader.lines
    text_reader.lines = re.sub(r"\Anode=\S+ (?=type=)", "", original)
    try:
        return is_audit_log(self, parser_mediator, text_reader)  # The parser itself skips the name
    finally:
        text_reader.lines = original


def parse_any_syslog_lines(self, parser_mediator, text_reader):
    text_reader.is_syslog = True
    text_reader.mediator = parser_mediator
    correct_lines(text_reader)
    return parse_syslog_lines(self, parser_mediator, text_reader)


def read_lines_and_correct_them(self):
    while True:
        size, offset = self.lines_size, self.get_offset()
        read_lines(self)
        if self.lines_size != size:
            correct_lines(self)
        # Plaso would end here if nothing is left, although the file may go on
        if self.lines not in ("", "\n") or self.get_offset() == offset:
            return


def end_at_line_breaks(element, seen):
    """Let a part of a grammar skip blanks, but not the end of a line."""
    if element is not None and id(element) not in seen:
        seen.add(id(element))
        element.set_whitespace_chars(" \t")
        for part in [getattr(element, "expr", None), *getattr(element, "exprs", ())]:
            end_at_line_breaks(part, seen)


def read_line_and_count(self):
    line = read_line(self)
    self.lines_size = len(self.lines)
    if not self.lines:
        self.ReadLines()
    return line


def parse_any_journal(self, parser_mediator, file_object):
    if is_empty_journal(file_object):
        return
    file_object.seek(152)
    self._entries_in_header = int.from_bytes(file_object.read(8), "little")
    self._mediator = parser_mediator
    self._is_compact = False
    self._entries_left = None
    for _ in range(MAX_DAMAGED_ENTRIES):
        self._is_damaged = False
        parse_journal(self, parser_mediator, file_object)
        if not self._is_damaged:
            return
        # Plaso stopped after a warning. Go on with the entry that follows.


def list_entries_left(self, file_object, file_offset):
    if self._entries_left is None:
        entries = []
        seen = set()
        while file_offset:
            if file_offset in seen:
                raise errors.ParseError("The arrays of entries form a loop")
            seen.add(file_offset)
            array = self._ParseEntryArrayObject(file_object, file_offset)
            entries.extend(filter(None, array.entry_object_offsets))
            file_offset = array.next_entry_array_offset
        if len(entries) < max(self._entries_in_header, 1):
            self._mediator.ProduceExtractionWarning("Not all entries of the journal are listed")
        self._entries_left = deque(entries)
    return ConsumedEntries(self._entries_left)


def parse_any_journal_entry(self, file_object, file_offset):
    try:
        fields = parse_journal_entry(self, file_object, file_offset)
        if len(fields) < 2:
            raise ValueError("It has only a time")
        return fields
    except Exception as e:
        self._is_damaged = True
        raise errors.ParseError(f"Unable to parse: {e}") from e


def parse_any_journal_data(self, file_object, file_offset):
    data = parse_journal_data(self, file_object, file_offset)
    return data.decode("utf-8", errors="backslashreplace").encode("utf-8")


def is_valid_recall_file(self, parser_mediator, pls_record):
    try:
        return is_recall_file(self, parser_mediator, pls_record)
    except (ArithmeticError, ValueError):
        return False


def is_any_valid_url(self, url):
    try:
        return is_valid_url(self, url)
    except ValueError:
        return False


def parse_all_logins(self, parser_mediator, file_object):
    name = parser_mediator.GetDisplayName().rsplit("/", 1)[-1]
    if LOGIN_HISTORY_NAMES.fullmatch(name) and file_object.get_size() <= MAX_LOGIN_HISTORY_BYTES:
        records = LoginRecords()
        file_object.seek(0)
        try:
            for record in login_records(iter(lambda: file_object.read(1024 * 1024), b"")):
                records.write(record)
        except ValueError:
            pass  # The tool reports the damage
        records.seek(0)
        file_object = records
    return parse_logins(self, parser_mediator, file_object)


def process_path_or_warn(self, extraction_worker, parser_mediator, path_spec):
    process_path(self, extraction_worker, parser_mediator, path_spec)
    if self._abort:
        parser_mediator.ProduceExtractionWarning("stopped before the end of the file", path_spec=path_spec)


# Not below: the worker processes of Plaso import this module, but do not run it
os_file_io.OSFile._Open = open_regular_file
gzipfile.GzipMember.ReadAtOffset = read_all_of_gzip
compressed_stream_io.CompressedStream.read = read_all_of_compressed
preprocessors.FileArtifactPreprocessorPlugin._ParseFileEntry = parse_settings_or_fail
timeliner.EventDataTimeliner._CreateTimeZonePerPathSpec = set_time_zone
timeliner.EventDataTimeliner._GetTimeZoneByPathSpec = lambda self, path_spec: self._time_zone_of_host
timeliner.EventDataTimeliner._GetEvent = get_event_or_warn
dates.DateTimeValues.GetPlasoTimestamp = get_timestamp_or_none
syslog.BaseSyslogTextPlugin._ParseLines = parse_any_syslog_lines
syslog.SyslogTextPlugin.CheckRequiredFormat = is_any_syslog
selinux.SELinuxTextPlugin.CheckRequiredFormat = is_any_audit_log
text_parser.EncodedTextReader.ReadLines = read_lines_and_correct_them
text_parser.EncodedTextReader.ReadLine = read_line_and_count
text_parser.TextLogParser._NON_TEXT_CHARACTERS -= {"\x1d"}
for plugin in (syslog.SyslogTextPlugin, syslog.TraditionalSyslogTextPlugin):
    for _, line in plugin._LINE_STRUCTURES:
        end_at_line_breaks(line, set())
systemd_journal.SystemdJournalParser.ParseFileObject = parse_any_journal
systemd_journal.SystemdJournalParser._ParseEntryObjectOffsets = list_entries_left
systemd_journal.SystemdJournalParser._ParseJournalEntry = parse_any_journal_entry
systemd_journal.SystemdJournalParser._ParseDataObject = parse_any_journal_data
pls_recall.PlsRecallParser._VerifyFirstRecord = is_valid_recall_file
opera.OperaGlobalHistoryParser._IsValidUrl = is_any_valid_url
utmp.UtmpParser.ParseFileObject = parse_all_logins
extraction_process.ExtractionWorkerProcess._ProcessPathSpec = process_path_or_warn

if __name__ == "__main__":
    sys.exit(log2timeline.Main())
