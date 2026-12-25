"""
Log2Timeline Tool - Forensic timeline generation

Uses Plaso to extract timestamps from various forensic artifacts:
- File system metadata (MAC times)
- Windows Event Logs
- Windows Registry
- Browser history
- Application logs
- Authentication logs
- And many more sources

Produces:
- Plaso storage file (.plaso) for detailed analysis
- Normalized timeline events as findings
- JSON export for integration
"""

import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, deque
from contextlib import suppress
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path
from typing import Callable, Iterator, Optional, TypeVar

import structlog

# Import through the src package so the tool and entrypoint share one copy
from src import log_files
from src.commands import NETCAT_WITH_PROGRAM, find_attack
from src.log_files import (
    ARM_LOGIN_RECORD_BYTES,
    CHUNK_BYTES,
    DECOMPRESSORS,
    JOURNAL_SIGNATURE,
    MAX_LOGIN_HISTORY_BYTES,
    is_empty_journal,
    is_from_arm,
    login_records,
    read_log,
)
from src.snapshot_reader import EBSMountReader, FileEntry, LINK_TIME_LIMIT, NOT_REGULAR, TIME_IS_UP
from src.progress import ProgressReporter, PhaseInfo
from src.result_handler import (
    ResultHandler,
    NormalizedResult,
    Finding,
    FindingType,
    Severity,
    create_finding_id,
)

logger = structlog.get_logger(__name__)

T = TypeVar("T")

# Event types that indicate potential security issues
SECURITY_EVENT_TYPES = {
    # Authentication events
    "windows:evtx:record": {
        "4624": ("Successful Logon", Severity.INFO),
        "4625": ("Failed Logon", Severity.MEDIUM),
        "4648": ("Explicit Credentials Logon", Severity.MEDIUM),
        "4672": ("Special Privileges Assigned", Severity.LOW),
        "4688": ("Process Creation", Severity.INFO),
        "4697": ("Service Installed", Severity.MEDIUM),
        "4698": ("Scheduled Task Created", Severity.MEDIUM),
        "4720": ("User Account Created", Severity.MEDIUM),
        "4732": ("Member Added to Security Group", Severity.MEDIUM),
        "7045": ("Service Installed", Severity.MEDIUM),
    },
    # Linux auth events
    "linux:utmp:event": {
        "USER_LOGIN": ("User Login", Severity.INFO),
        "USER_LOGOUT": ("User Logout", Severity.INFO),
    },
    "syslog:line": {
        "authentication failure": ("Auth Failure", Severity.MEDIUM),
        "Failed password": ("Auth Failure", Severity.MEDIUM),
        "Accepted publickey": ("SSH Key Auth", Severity.INFO),
        "Accepted password": ("SSH Password Auth", Severity.LOW),
        "session opened": ("Session Opened", Severity.INFO),
    },
    # Plaso gives the sshd lines it recognizes their own types and wording
    "syslog:ssh:login": {
        "method: publickey": ("SSH Key Auth", Severity.INFO),
        "method: password": ("SSH Password Auth", Severity.LOW),
    },
    "syslog:ssh:failed_connection": {
        "Unsuccessful connection": ("Auth Failure", Severity.MEDIUM),
    },
}

# On many hosts, the journal of systemd is the only system log
SECURITY_EVENT_TYPES["systemd:journal"] = SECURITY_EVENT_TYPES["syslog:line"]

# MITRE ATT&CK mappings for timeline events
MITRE_MAPPING = {
    "4624": ("TA0001", "T1078"),  # Valid Accounts
    "4625": ("TA0006", "T1110"),  # Brute Force
    "4648": ("TA0008", "T1021"),  # Remote Services
    "4697": ("TA0003", "T1543"),  # Create or Modify System Process
    "4698": ("TA0003", "T1053"),  # Scheduled Task
    "4720": ("TA0003", "T1136"),  # Create Account
    "7045": ("TA0003", "T1543"),  # Create or Modify System Process
    "authentication failure": ("TA0006", "T1110"),
    "Failed password": ("TA0006", "T1110"),
    "Unsuccessful connection": ("TA0006", "T1110"),
    "Accepted publickey": ("TA0001", "T1078.004"),
    "method: publickey": ("TA0001", "T1078.004"),
}

# Seconds each program may run. Together they stay below the 4-hour limit of the task,
# so that a timeline that takes too long to analyze is still uploaded. psort may also
# use what log2timeline left of its time.
TIME_LIMITS = {
    "log2timeline": 3 * 3600,
    "psort": 2400,
    "pinfo": 300,
}

# Rules whose repeated matches point to password guessing
AUTH_FAILURE_RULES = {
    "windows:evtx:record-4625",
    "syslog:line-authentication failure",
    "syslog:line-Failed password",
    "systemd:journal-authentication failure",
    "systemd:journal-Failed password",
    "syslog:ssh:failed_connection-Unsuccessful connection",
}
BRUTE_FORCE_THRESHOLD = 100

# The logs, in these directories, of which Plaso reads every line. Rotated ones have a number or a date.
LOG_DIRECTORIES = ("/var/log", "/var/log/audit")
ROTATED = r"(?:[-.]\d+)*(\.(?:gz|xz|bz2|zst))?"
SYSTEM_LOG = re.compile(
    r"(?:(?:audit|auth|cron|daemon|kern|mail|ufw|user)\.log|cron|localmessages|mail(?:\.(?:err|info|warn))?"
    rf"|maillog|messages|secure|syslog|warn){ROTATED}"
)
LOGIN_HISTORY = re.compile(rf"[bw]tmp{ROTATED}")
COMPRESSED_FILES = {b"\x1f\x8b": ".gz", b"BZh": ".bz2", b"\xfd7zXZ\0": ".xz"}  # By what they start with
ZSTD_SIGNATURE = b"\x28\xb5\x2f\xfd"
LOG_CHECK_TIME_LIMIT = 300  # Seconds. A crafted disk can have any number of logs and homes.
# What the types of the events of each kind of log begin with
SYSTEM_LOG_EVENTS, AUDIT_EVENTS, LOGIN_EVENTS, JOURNAL_EVENTS = "syslog:", "selinux:", "linux:utmp", "systemd:journal"
# Shell histories, with the start of the type of their events, and with what their lines with a
# time look like. Others have nothing for a timeline.
SHELL_HISTORIES = {
    ".bash_history": ("bash:history", re.compile(rb"^#\d{9,10}\s*$", re.MULTILINE)),
    ".zsh_history": ("shell:zsh:history", re.compile(rb"^: \d+:\d+;", re.MULTILINE)),
}

# Findings listed per rule, from each end of the timeline. The rest are only counted,
# so that a log full of matches cannot exhaust memory.
LISTED_PER_END = 500


class Log2TimelineTool:
    """
    Log2Timeline/Plaso forensic timeline generation tool.

    Extracts timestamps from forensic artifacts and generates
    a comprehensive timeline for incident analysis.
    """

    def __init__(
        self,
        config,
        reader: EBSMountReader,
        progress: ProgressReporter,
        result_handler: ResultHandler,
    ):
        self.config = config
        self.reader = reader
        self.progress = progress
        self.result_handler = result_handler
        self._logger = logger.bind(tool="log2timeline", case_id=config.case_id)

        # Output paths
        self._plaso_file = f"/output/plaso/{config.case_id}.plaso"
        self._timeline_file = f"/output/plaso/{config.case_id}_timeline.json"

        self._extraction_warnings: Optional[int] = None
        self._warning_counters: dict = {}
        self._unprocessed_files = 0
        self._unreadable_events = 0
        self._special_types: dict[str, str] = {}  # Of every pipe, socket and device by its path
        self._links: set[str] = set()
        self._special_files: set[str] = set()  # Pipes, sockets and devices in place of settings
        self._log_check_deadline = 0.0
        # Local path -> start of the type that its events should have -> path on the disk
        self._logs_without_events: dict[str, dict[str, str]] = {}
        self._files_with_warnings: set[str] = set()  # Local paths
        self._not_analyzed: dict[str, str] = {}  # Path of a log -> reason
        self._analysis_errors: list[str] = []
        self._spare_time = 0.0

    def run(self) -> NormalizedResult:
        """Execute Log2Timeline on the mounted snapshot."""
        start_time = datetime.now(timezone.utc)
        findings: list[Finding] = []
        errors_count = 0
        events_processed = 0

        # Define processing phases
        self.progress.define_phases([
            PhaseInfo("extract", weight=0.70, description="Extracting timeline events"),
            PhaseInfo("analyze", weight=0.20, description="Analyzing timeline"),
            PhaseInfo("upload", weight=0.10, description="Uploading results"),
        ])

        status = "failed"
        try:
            # Phase 1: Run log2timeline extraction
            with self.progress.phase("extract"):
                self._run_log2timeline()

            # Phase 2: Analyze timeline for security events. The extracted timeline
            # is evidence in its own right, so it is kept even if this fails.
            with self.progress.phase("analyze"):
                events_processed = self._attempt(self._count_plaso_events, 0)
                self._attempt(self._export_timeline, None)
                self._attempt(self._find_logs, None)
                # An export that was stopped still contains the events up to that point
                if os.path.exists(self._timeline_file):
                    findings = self._attempt(self._parse_timeline_json, [])
                self._attempt(self._check_special_files, None)
                for path in self._special_files:
                    self._not_analyzed.pop(path, None)
                for path in chain.from_iterable(map(dict.values, self._logs_without_events.values())):
                    self._not_analyzed.setdefault(path, "Plaso found no events in this log")
                self._add_hashes(findings)
            incomplete = (
                self._unreadable_events
                or self._unprocessed_files
                or self._special_files
                or self._not_analyzed
                or self._analysis_errors
            )
            status = "partial" if incomplete else "success"

            if events_processed == 0 and status == "success":
                # Any mounted disk has file timestamps
                raise RuntimeError("The timeline contains no events")

            # Phase 3: Upload results
            with self.progress.phase("upload"):
                self._upload_results()

        except Exception as e:
            self._logger.error("Log2Timeline failed", error=str(e))
            status = "failed"
            errors_count += 1

        errors_count += (
            self._unreadable_events
            + self._unprocessed_files
            + len(self._special_files)
            + len(self._not_analyzed)
            + len(self._analysis_errors)
        )

        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        # Get Plaso version
        try:
            tool_version = self._run_plaso("log2timeline", "--version").split()[-1]
        except Exception:
            tool_version = "unknown"

        return NormalizedResult(
            tool_name="log2timeline",
            case_id=self.config.case_id,
            snapshot_id=self.config.snapshot_id,
            status=status,
            started_at=start_time,
            completed_at=end_time,
            duration_seconds=duration,
            findings=findings,
            files_scanned=events_processed,
            bytes_scanned=0,
            errors_count=errors_count,
            tool_version=tool_version,
            metadata={
                "plaso_file": self._plaso_file,
                "events_extracted": events_processed,
                "extraction_warnings": self._extraction_warnings,
                "unprocessed_files": self._unprocessed_files,
                "unreadable_events": self._unreadable_events,
                "special_files": sorted(self._special_files),
                "not_analyzed": self._not_analyzed,
                "analysis_errors": self._analysis_errors,
            },
        )

    def _attempt(self, step: Callable[[], T], default: T) -> T:
        """Run a step of the analysis. If it fails, note that and return the default."""
        try:
            return step()
        except Exception as e:
            self._logger.error("Timeline analysis is incomplete", error=str(e))
            self._analysis_errors.append(str(e))
            return default

    def _run_plaso(self, program: str, *args: str) -> str:
        """Run a Plaso program and return its output. Raises if it fails or hangs."""
        limit = TIME_LIMITS[program]
        if program == "psort":
            limit = max(limit, self._spare_time)
        command = [program]
        if program == "log2timeline":
            command = [sys.executable, str(Path(__file__).with_name("run_log2timeline.py"))]
        search_path = [os.path.dirname(log_files.__file__), os.environ.get("PYTHONPATH")]
        completed = subprocess.run(
            [*command, *args],
            env={**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, search_path))},
            capture_output=True,
            text=True,
            errors="replace",
            timeout=limit,
        )
        if completed.returncode != 0:
            output = (completed.stdout + completed.stderr).strip()
            raise RuntimeError(f"{program} exited with {completed.returncode}: {output[-1000:]}")
        return completed.stdout

    def _run_log2timeline(self) -> None:
        """Run log2timeline to extract events."""
        mount_path = self.reader.get_access_path()

        self._logger.info("Starting log2timeline extraction", source=mount_path)
        started = time.monotonic()

        output = self._run_plaso(
            "log2timeline",
            "--status_view", "none",  # Disable interactive status
            "--unattended",
            "--logfile", "/tmp/log2timeline.log",
            "--storage_file", self._plaso_file,
            # Parsers to use (optimize for common forensic artifacts)
            "--parsers", self._get_parser_string(),
            # Source path
            mount_path,
        )

        if log_files.UNKNOWN_TIME_ZONE in output:
            reason = "The time zone is not known, so the times of logs that do not name it may be wrong"
            self._not_analyzed["/etc/localtime"] = reason

        self._spare_time = TIME_LIMITS["log2timeline"] - (time.monotonic() - started)
        self._logger.info("Extraction complete")

    def _get_parser_string(self) -> str:
        """Get the parser configuration string for log2timeline."""
        # Use preset for Linux/general analysis
        # Can be customized based on detected OS
        # Plaso rejects the whole list if it does not know one of the names
        parsers = [
            # Linux
            "linux",
            "text/syslog",
            "text/syslog_traditional",
            "utmp",
            "text/bash_history",
            "text/zsh_extended_history",
            # General (sqlite includes the Chrome and Firefox history plugins)
            "sqlite",
            "filestat",
            # Web browsers
            "chrome_cache",
            "firefox_cache",
            # Applications
            "jsonl/docker_container_log",
            "text/aws_elb_access",
            # Windows (if present)
            "winevt",
            "winevtx",
            "winreg",
        ]
        return ",".join(parsers)

    def _count_plaso_events(self) -> int:
        """Count the events in the plaso storage file, and Plaso's warnings about files."""
        output = self._run_plaso(
            "pinfo",
            "--logfile", "/tmp/pinfo.log",
            "--output_format", "json",
            # The other sections list every file on the disk
            "--sections", "events,warnings",
            self._plaso_file,
        )
        counters = json.loads(output)["storage_counters"]
        warnings = counters.get("warnings_by_parser", {})
        self._warning_counters = {k: v for k, v in counters.items() if k.startswith("warnings")}
        self._extraction_warnings = sum(warnings.values())
        # Files that a parser rejected are common: many only resemble a known format. Without
        # a parser name, Plaso could not open the file ("") or a worker died on it ("null").
        self._unprocessed_files = warnings.get("", 0) + warnings.get("null", 0)
        for path_spec in counters.get("warnings_by_path_spec", {}):
            location = re.match("type: OS, location: (.*)", path_spec)
            if location:
                self._files_with_warnings.add(location[1])
        events = counters.get("parsers", {}).get("total", 0)
        self.progress.set_metadata(events_extracted=events)
        return events

    def _export_timeline(self) -> None:
        """Export the timeline to JSON for analysis."""
        self._logger.info("Exporting timeline to JSON")
        self._run_plaso(
            "psort",
            "--status_view", "none",
            "--unattended",
            "--logfile", "/tmp/psort.log",
            "--include_all",  # Otherwise, it lists equal events only once
            "--output_format", "json_line",
            "--write", self._timeline_file,
            self._plaso_file,
        )

    def _parse_timeline_json(self) -> list[Finding]:
        """
        Parse timeline JSON and extract security-relevant findings.

        Reads every event: they are in time order, so stopping early would hide the
        most recent activity.
        """
        first: dict[str, list[Finding]] = {}
        last: dict[str, deque[Finding]] = {}
        matches: Counter[str] = Counter()

        with open(self._timeline_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    event = json.loads(line)
                    event_findings = [self._security_event(event), self._suspicious_event(event)]
                    # An event of another type shows that Plaso took the log for something else
                    kinds = self._logs_without_events.get(event.get("filename")) or {}
                    for kind in [kind for kind in kinds if (event.get("data_type") or "").startswith(kind)]:
                        del kinds[kind]
                    file_type = event.get("file_entry_type") or "file"
                    if file_type == "link":
                        self._links.add(self._path_on_disk(event))
                    elif file_type not in ("file", "directory"):
                        path = self._path_on_disk(event)
                        with suppress(OSError):  # Plaso does not know what the device is
                            file_type = self.reader.stat(path).special_type or file_type
                        self._special_types[path] = file_type
                except Exception:
                    self._unreadable_events += 1
                    continue

                for finding in filter(None, event_findings):
                    rule = finding.rule_name
                    matches[rule] += 1
                    if matches[rule] <= LISTED_PER_END:
                        first.setdefault(rule, []).append(finding)
                    else:
                        last.setdefault(rule, deque(maxlen=LISTED_PER_END)).append(finding)

        if self._unreadable_events:
            self._logger.warning("Could not read some events", count=self._unreadable_events)

        findings = []
        for rule, count in matches.items():
            listed = [*first[rule], *last.get(rule, ())]
            findings.extend(listed)
            if count > len(listed):
                findings.append(self._create_omission_finding(listed[0], count - len(listed)))

        # Add summary findings for event clusters
        findings.extend(self._create_cluster_findings(matches))

        self.progress.increment_findings(len(findings))
        self._logger.info("Timeline analysis complete", findings=len(findings))
        return findings

    def _check_special_files(self) -> None:
        """Note the pipes, sockets and devices in place of settings. Plaso lists, but cannot read them."""
        if any("\\" in path for path in chain(self._links, self._special_types)):
            # Plaso escapes some characters, and has the original names only for regular files
            self.reader.files_to_scan(time.monotonic() + 2 * LINK_TIME_LIMIT)
        else:
            self.reader.check_special_files(
                self._special_types, list(self._links), time.monotonic() + LINK_TIME_LIMIT
            )
        for path, error in self.reader.walk_errors:
            if error == NOT_REGULAR:
                self._special_files.add(path)
            else:
                self._not_analyzed.setdefault(path, error)

    def _find_logs(self) -> None:
        """
        List the logs that should have events, and note those that are not on this volume.

        Plaso says nothing about a log whose first line is not one, whatever follows. All its
        timeline has of such a file are the times of the file itself.
        """
        self._log_check_deadline = time.monotonic() + LOG_CHECK_TIME_LIMIT
        for entry in chain.from_iterable(map(self._list_directory, LOG_DIRECTORIES)):
            log = SYSTEM_LOG.fullmatch(entry.name)
            if entry.path == "/var/log/mail" and entry.is_directory:  # Red Hat systems with sendmail have this
                if {file.name for file in self._list_directory(entry.path)} <= {"statistics"}:
                    continue
            if log:
                kind = AUDIT_EVENTS if entry.name.startswith("audit.log") else SYSTEM_LOG_EVENTS
                self._check_log(entry.path, kind, lambda local_path: self._has_content(local_path, log[1]))
            logins = LOGIN_HISTORY.fullmatch(entry.name)
            if logins:
                # Plaso keeps a login whose user name it warns about
                self._check_log(
                    entry.path, LOGIN_EVENTS, lambda local_path: self._has_logins(local_path, logins[1]),
                    may_have_warnings=True,
                )
        for host in self._list_directory("/var/log/journal"):
            for entry in self._list_directory(host.path) if host.is_directory or host.is_symlink else ():
                if entry.name.endswith((".journal", ".journal~")):
                    self._check_log(entry.path, JOURNAL_EVENTS, self._has_entries)

        homes = [entry.path for entry in self._list_directory("/home") if entry.is_directory or entry.is_symlink]
        for home in ["/root", *homes]:
            for name, (kind, time_line) in SHELL_HISTORIES.items():
                self._check_log(f"{home}/{name}", kind, lambda local_path: self._has_times(local_path, time_line))

    def _check_log(
        self, path: str, kind: str, has_content: Callable[[str], bool], may_have_warnings: bool = False
    ) -> None:
        """Note a log that Plaso cannot read completely, and expect events of this kind of any other with content."""
        self._check_link(path)
        try:
            local_path = self.reader.regular_file(path)
        except (FileNotFoundError, NotADirectoryError):  # Such as a link that leads nowhere
            return
        except OSError as e:
            self._not_analyzed.setdefault(path, str(e))
            return
        try:
            if local_path in self._files_with_warnings and not may_have_warnings:
                self._not_analyzed.setdefault(path, "Plaso could not read all of this log")
            elif has_content(local_path):
                self._logs_without_events.setdefault(local_path, {})[kind] = path
        except TimeoutError:
            raise
        except (OSError, ValueError) as e:
            self._not_analyzed.setdefault(path, str(e))

    def _list_directory(self, path: str) -> list[FileEntry]:
        """List a directory, or return nothing if it is absent or on another volume."""
        self._check_link(path, is_directory=True)
        try:
            return self.reader.list_directory(path)
        except FileNotFoundError:
            return []
        except OSError as e:
            self._not_analyzed.setdefault(path, str(e))
            return []

    def _check_link(self, path: str, is_directory: bool = False) -> None:
        """Note a path that leads to another volume, or to a directory in memory."""
        if time.monotonic() > self._log_check_deadline:
            raise TimeoutError(f"{TIME_IS_UP}: checking the logs stopped at {path}")
        try:
            link = self.reader.broken_link(path, is_directory)
        except OSError as e:
            self._not_analyzed[path] = str(e)
            return
        if link and self.reader.leads_to_dev_null(path, (os.path.dirname(path),)):
            self._not_analyzed[link] = "Leads to /dev/null, so nothing was recorded"
        elif link:
            self._not_analyzed[link] = "The target of this link is not on this volume"

    def _has_content(self, local_path: str, compression: Optional[str]) -> bool:
        """Whether a log has anything in it. An empty one is not empty once it is compressed."""
        if compression is None:  # Plaso looks only at the content
            with open(local_path, "rb") as log:
                start = log.read(max(map(len, COMPRESSED_FILES)))
            compression = next((name for magic, name in COMPRESSED_FILES.items() if start.startswith(magic)), None)
        if compression not in DECOMPRESSORS:
            return os.path.getsize(local_path) > 0
        return sum(map(len, self._read(local_path, compression))) > 0  # Reads it to the end

    def _has_logins(self, local_path: str, compression: Optional[str]) -> bool:
        """Whether a login history has records. Raises a ValueError if Plaso cannot read all of them."""
        chunks = self._read(local_path, compression)
        start = next(chunks, b"")
        count = sum(1 for _ in login_records(chain([start], chunks)))
        if is_from_arm(start) and count * ARM_LOGIN_RECORD_BYTES > MAX_LOGIN_HISTORY_BYTES:
            raise ValueError("Too large to convert from the format of ARM processors")
        return count > 0

    def _has_times(self, local_path: str, time_line: re.Pattern[bytes]) -> bool:
        """Whether a shell history has the times of its commands. Raises a ValueError if it is compressed."""
        last_line = b""
        for position, chunk in enumerate(self._read(local_path, None)):
            if position == 0 and chunk.startswith((*COMPRESSED_FILES, ZSTD_SIGNATURE)):
                raise ValueError("Compressed, although no shell does that")
            if time_line.search(last_line + chunk):
                return True
            last_line = chunk[chunk.rfind(b"\n") + 1:][:64]
        return False

    @staticmethod
    def _has_entries(local_path: str) -> bool:
        """Whether a journal has entries, or is damaged."""
        with open(local_path, "rb") as journal:
            start = journal.read(len(JOURNAL_SIGNATURE))
            if not JOURNAL_SIGNATURE.startswith(start):  # Such as a compressed file, of which Plaso may read a part
                raise ValueError("Not a journal")
            return start != b"" and not is_empty_journal(journal)

    def _read(self, local_path: str, compression: Optional[str]) -> Iterator[bytes]:
        """Give the contents of a log in parts. Raises an error if Plaso cannot read all of them."""
        if compression not in DECOMPRESSORS:
            with open(local_path, "rb") as log:
                while chunk := log.read(CHUNK_BYTES):
                    if time.monotonic() > self._log_check_deadline:
                        raise TimeoutError(f"{TIME_IS_UP}: checking the logs stopped at {local_path}")
                    yield chunk
            return
        for stream, chunk in read_log(local_path, compression, self._log_check_deadline):
            if stream > 1 and compression != ".gz":
                raise ValueError("Consists of several compressed streams, of which Plaso reads the first")
            yield chunk

    def _add_hashes(self, findings: list[Finding]) -> None:
        """Add the hash of its file to each finding that names one."""
        with_file = [finding for finding in findings if finding.file_path]
        paths = [finding.file_path for finding in with_file]
        # Plaso does not follow links: an event of a link is not about the file behind it
        hashes = self.reader.hash_files(paths, self.config.scan_deadline, follow_links=False)
        for finding in with_file:
            finding.metadata.update(hashes[finding.file_path])

    def _create_omission_finding(self, example: Finding, count: int) -> Finding:
        """Create a finding that stands for the matches of a rule that are not listed."""
        return Finding(
            id=create_finding_id("log2timeline", "events-not-listed", example.rule_name),
            type=FindingType.TIMELINE_ANOMALY,
            severity=example.severity,
            title=f"{example.title} ({count} more events)",
            description=(
                f"Only the first and last {LISTED_PER_END} matches of {example.rule_name} are "
                "listed. The uploaded timeline contains all of them."
            ),
            tool_name="log2timeline",
            rule_name="events-not-listed",
            metadata={"count": count, "rule": example.rule_name},
            mitre_tactic=example.mitre_tactic,
            mitre_technique=example.mitre_technique,
        )

    def _security_event(self, event: dict) -> Optional[Finding]:
        """Convert a timeline event of a known security-relevant type to a finding."""
        data_type = event.get("data_type") or ""
        message = event.get("message") or ""

        # Windows events have a number. Their text contains names an attacker can choose.
        identifier = event.get("event_identifier")

        if data_type in SECURITY_EVENT_TYPES:
            type_config = SECURITY_EVENT_TYPES[data_type]

            for pattern, (title, severity) in type_config.items():
                matched = pattern in message if identifier is None else pattern == str(identifier)
                if matched:
                    # Get MITRE mapping
                    mitre_tactic = None
                    mitre_technique = None
                    if pattern in MITRE_MAPPING:
                        mitre_tactic, mitre_technique = MITRE_MAPPING[pattern]

                    return Finding(
                        id=create_finding_id(
                            "log2timeline",
                            f"{data_type}-{pattern}",
                            str(event.get("timestamp", ""))
                        ),
                        type=FindingType.TIMELINE_ANOMALY,
                        severity=severity,
                        title=f"Timeline: {title}",
                        description=message[:500],
                        file_path=self._path_on_disk(event),
                        timestamp=self._parse_timestamp(event.get("timestamp")),
                        tool_name="log2timeline",
                        rule_name=f"{data_type}-{pattern}",
                        metadata={
                            "data_type": data_type,
                            "source": event.get("parser", ""),
                            "hostname": event.get("hostname", ""),
                            "username": event.get("username", ""),
                        },
                        mitre_tactic=mitre_tactic,
                        mitre_technique=mitre_technique,
                    )

        return None

    def _suspicious_event(self, event: dict) -> Optional[Finding]:
        """Convert a timeline event of any type to a finding if its text looks like an attack."""
        message = event.get("message") or ""

        suspicious_patterns = [
            ("reverse shell", Severity.CRITICAL, "TA0011", "T1059"),
            ("nc -e", Severity.CRITICAL, "TA0011", "T1059"),
            ("bash -i", Severity.HIGH, "TA0011", "T1059"),
            ("/dev/tcp/", Severity.CRITICAL, "TA0011", "T1059"),
            ("mimikatz", Severity.CRITICAL, "TA0006", "T1003"),
            ("sekurlsa", Severity.CRITICAL, "TA0006", "T1003"),
            ("powershell -enc", Severity.HIGH, "TA0002", "T1059.001"),
            ("certutil -decode", Severity.MEDIUM, "TA0005", "T1140"),
            ("command", Severity.HIGH, "TA0002", "T1059"),
        ]
        # These are more than a text. For example, "rsync -e" is no "nc -e".
        rules = {"nc -e": NETCAT_WITH_PROGRAM.search, "command": find_attack}

        message_lower = message.lower()
        for pattern, severity, tactic, technique in suspicious_patterns:
            if rules[pattern](message) if pattern in rules else pattern in message_lower:
                return Finding(
                    id=create_finding_id("log2timeline", pattern, str(event.get("timestamp", ""))),
                    type=FindingType.SUSPICIOUS_FILE,
                    severity=severity,
                    title=f"Suspicious activity: {pattern}",
                    description=f"Timeline event contains suspicious pattern: {message[:200]}",
                    file_path=self._path_on_disk(event),
                    timestamp=self._parse_timestamp(event.get("timestamp")),
                    tool_name="log2timeline",
                    rule_name=f"suspicious-{pattern.replace(' ', '-')}",
                    mitre_tactic=tactic,
                    mitre_technique=technique,
                )

        return None

    def _path_on_disk(self, event: dict) -> str:
        """
        Return the path of an event's file on the evidence disk, as the other tools give it.

        Plaso gives the path in the container, and escapes unusual characters. For regular
        files, the path specification has the original name. That of a compressed file is
        the parent of the one for its contents.
        """
        path = event.get("filename") or (event.get("display_name") or "").removeprefix("OS:")
        spec = event.get("pathspec")
        while spec:
            if spec.get("type_indicator") == "OS":
                path = spec["location"]
            spec = spec.get("parent")

        mount = str(Path(self.reader.get_access_path()))
        if path == mount or path.startswith(f"{mount}/"):
            return path[len(mount):] or "/"
        return path

    def _parse_timestamp(self, timestamp) -> Optional[datetime]:
        """Parse timestamp from various formats."""
        if timestamp is None:
            return None

        if isinstance(timestamp, (int, float)):
            # Unix timestamp (microseconds)
            try:
                return datetime.fromtimestamp(timestamp / 1000000, tz=timezone.utc)
            except (ValueError, OSError):
                return None

        if isinstance(timestamp, str):
            try:
                return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                return None

        return None

    def _create_cluster_findings(self, matches: Counter[str]) -> list[Finding]:
        """Create findings for unusual event clusters."""
        return [
            Finding(
                id=create_finding_id("log2timeline", "auth-failure-cluster", rule),
                type=FindingType.TIMELINE_ANOMALY,
                severity=Severity.HIGH,
                title=f"Authentication failure cluster ({count} events)",
                description=f"Detected {count} authentication failures, possible brute force attack",
                tool_name="log2timeline",
                rule_name="auth-failure-cluster",
                metadata={"count": count, "event_type": rule},
                mitre_tactic="TA0006",
                mitre_technique="T1110",
            )
            for rule, count in matches.items()
            if rule in AUTH_FAILURE_RULES and count > BRUTE_FORCE_THRESHOLD
        ]

    def _upload_results(self) -> None:
        """Upload plaso file, timeline and Plaso's warnings."""
        if self._extraction_warnings:
            self.result_handler.upload_raw_output(
                json.dumps(self._warning_counters, indent=2).encode(),
                "extraction_warnings.json",
                "application/json"
            )

        # Upload plaso storage file
        if os.path.exists(self._plaso_file):
            self.result_handler.upload_raw_file(
                self._plaso_file,
                "timeline.plaso",
                "application/octet-stream"
            )

        # Upload JSON timeline (compressed if large)
        if os.path.exists(self._timeline_file):
            file_size = os.path.getsize(self._timeline_file)

            if file_size > 50 * 1024 * 1024:  # > 50MB
                # Compress large files
                import gzip
                compressed_file = f"{self._timeline_file}.gz"
                with open(self._timeline_file, "rb") as f_in:
                    with gzip.open(compressed_file, "wb") as f_out:
                        f_out.writelines(f_in)

                self.result_handler.upload_raw_file(
                    compressed_file,
                    "timeline.json.gz",
                    "application/gzip"
                )
            else:
                self.result_handler.upload_raw_file(
                    self._timeline_file,
                    "timeline.json",
                    "application/json"
                )

        self._logger.info("Results uploaded")
