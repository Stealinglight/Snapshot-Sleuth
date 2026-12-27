"""
ClamAV Tool - Antivirus malware detection

Scans mounted snapshot filesystem using ClamAV to detect:
- Known malware signatures
- Viruses, trojans, worms
- Potentially unwanted programs (PUP)
- Suspicious patterns

Note: This tool is marked as "optional" in the workflow - failures
do not abort the overall forensic analysis.
"""

import json
import os
import re
import socket
import struct
import subprocess
import time
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import boto3
import pyclamd
import structlog
from botocore.exceptions import ClientError

# Import through the src package so the tool and entrypoint share one copy
from src.snapshot_reader import EBSMountReader, FileEntry, TIME_IS_UP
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

# ClamAV signature severity mapping
SEVERITY_MAP = {
    # Known dangerous malware families
    "Trojan": Severity.HIGH,
    "Ransomware": Severity.CRITICAL,
    "Backdoor": Severity.CRITICAL,
    "Rootkit": Severity.CRITICAL,
    "Worm": Severity.HIGH,
    "Virus": Severity.HIGH,
    "Exploit": Severity.HIGH,
    "Packed": Severity.MEDIUM,
    "Cryptor": Severity.HIGH,
    "Downloader": Severity.MEDIUM,
    "Dropper": Severity.HIGH,
    "Keylogger": Severity.CRITICAL,
    "Spyware": Severity.HIGH,
    "Adware": Severity.LOW,
    "PUA": Severity.LOW,  # Potentially Unwanted Application
    "Phishing": Severity.MEDIUM,
    "Coinminer": Severity.MEDIUM,
    "Webshell": Severity.CRITICAL,
}

# MITRE ATT&CK mapping
MITRE_MAPPING = {
    "Trojan": ("TA0002", "T1204"),
    "Ransomware": ("TA0040", "T1486"),
    "Backdoor": ("TA0003", "T1547"),
    "Rootkit": ("TA0005", "T1014"),
    "Worm": ("TA0008", "T1080"),
    "Exploit": ("TA0001", "T1190"),
    "Keylogger": ("TA0009", "T1056"),
    "Spyware": ("TA0009", "T1005"),
    "Coinminer": ("TA0040", "T1496"),
    "Webshell": ("TA0003", "T1505.003"),
}


class ClamavTool:
    """
    ClamAV scanning tool for forensic analysis.

    Downloads virus definitions from S3 and scans the mounted
    snapshot filesystem for malware.
    """

    SOCKET_PATH = "/var/run/clamav/clamd.sock"
    DATABASE_DIR = "/var/lib/clamav"
    CHUNK_SIZE = 1024 * 1024

    # clamd gives up on a file after two minutes by default
    REPLY_TIMEOUT_SECONDS = 180

    # Restart clamd when a file crashes it, but not forever
    MAX_RESTARTS = 5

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
        self._definitions_version: str = "unknown"
        self._databases_missing: list[str] = []
        self._clamd: Optional[pyclamd.ClamdUnixSocket] = None
        self._s3 = boto3.client("s3", region_name=config.region)
        self._logger = logger.bind(tool="clamav", case_id=config.case_id)

    def run(self) -> NormalizedResult:
        """Execute ClamAV scanning on the mounted snapshot."""
        start_time = datetime.now(timezone.utc)
        findings: list[Finding] = []
        files_scanned = 0
        bytes_scanned = 0
        errors_count = 0
        not_scanned: list[tuple[str, str]] = []

        # Define processing phases
        self.progress.define_phases([
            PhaseInfo("download", weight=0.15, description="Downloading virus definitions"),
            PhaseInfo("start", weight=0.05, description="Starting ClamAV daemon"),
            PhaseInfo("scan", weight=0.75, description="Scanning filesystem"),
            PhaseInfo("upload", weight=0.05, description="Uploading results"),
        ])

        try:
            # Phase 1: Download definitions
            with self.progress.phase("download"):
                self._download_definitions()

            # Phase 2: Start clamd
            with self.progress.phase("start"):
                self._start_clamd()

            # Phase 3: Scan filesystem
            with self.progress.phase("scan"):
                files_scanned, bytes_scanned = self._scan_filesystem(findings, not_scanned)
                errors_count = len(not_scanned) + len(self._databases_missing)

            # Phase 4: Upload raw results
            with self.progress.phase("upload"):
                self._upload_raw_results(findings, not_scanned)

            status = "success" if errors_count == 0 else "partial"

        except Exception as e:
            self._logger.error("ClamAV scan failed", error=str(e))
            status = "failed"
            errors_count = len(not_scanned) + 1

        finally:
            self._stop_clamd()

        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        # Get ClamAV version
        try:
            version_output = subprocess.run(
                ["clamscan", "--version"],
                capture_output=True,
                text=True
            )
            tool_version = version_output.stdout.strip().split()[1] if version_output.returncode == 0 else "unknown"
        except Exception:
            tool_version = "unknown"

        return NormalizedResult(
            tool_name="clamav",
            case_id=self.config.case_id,
            snapshot_id=self.config.snapshot_id,
            status=status,
            started_at=start_time,
            completed_at=end_time,
            duration_seconds=duration,
            findings=findings,
            files_scanned=files_scanned,
            bytes_scanned=bytes_scanned,
            errors_count=errors_count,
            tool_version=tool_version,
            signature_version=self._definitions_version,
            metadata={
                "definitions_source": self.config.signature_bucket,
                "databases_missing": self._databases_missing,
                "files_not_scanned": len(not_scanned),
                "special_files": self.reader.special_files,
            },
        )

    def _download_definitions(self) -> None:
        """Download ClamAV definitions from S3."""
        bucket = self.config.signature_bucket
        prefix = f"{self.config.signature_prefix}clamav/"

        self._logger.info("Downloading ClamAV definitions", bucket=bucket, prefix=prefix)

        for database in ("main", "daily", "bytecode"):
            downloaded, errors, is_uncertain = [], [], False
            for extension in ("cld", "cvd"):
                path = Path(self.DATABASE_DIR, f"{database}.{extension}")
                try:
                    self._s3.download_file(bucket, f"{prefix}{path.name}", str(path))
                    downloaded.append(path)
                except Exception as e:
                    errors.append(f"{path.name}: {e}")
                    is_missing = isinstance(e, ClientError) and e.response["Error"]["Code"] in ("404", "NoSuchKey")
                    is_uncertain |= not is_missing
            if is_uncertain or not downloaded:  # The one that failed may be the newer
                self._logger.warning("Could not download a database", database=database, errors=errors)
                self._databases_missing.append(database)
            # An upload of one kind does not delete the other, which can be older
            for path in sorted(downloaded, key=self._database_version)[:-1]:
                self._logger.warning("Ignoring the older of two databases", file=path.name)
                path.unlink()

        daily = next(Path(self.DATABASE_DIR).glob("daily.c[lv]d"), None)
        version = self._database_version(daily) if daily else -1
        self._definitions_version = str(version) if version >= 0 else self._noted_version(bucket, prefix)

        self._logger.info("Definitions downloaded", version=self._definitions_version)

    def _noted_version(self, bucket: str, prefix: str) -> str:
        """Return the version in the note next to the databases, or else what sigtool says."""
        try:
            response = self._s3.get_object(Bucket=bucket, Key=f"{prefix}version.txt")
            return response["Body"].read().decode().strip()
        except Exception:
            try:
                daily = next(Path(self.DATABASE_DIR).glob("daily.c[lv]d"))
                result = subprocess.run(["sigtool", "--info", str(daily)], capture_output=True, text=True)
                if result.returncode == 0:
                    for line in result.stdout.split("\n"):
                        if "Version:" in line:
                            return line.split(":")[1].strip()
            except Exception as e:
                self._logger.warning("Definitions version is unknown", error=repr(e))
        return "unknown"

    @staticmethod
    def _database_version(path: Path) -> int:
        """Return the version in the header of a database, or -1 if it has none."""
        with open(path, "rb") as database:
            header = database.read(512).split(b":")  # ClamAV-VDB:time:version:...
        try:
            return int(header[2])
        except (IndexError, ValueError):
            return -1

    def _start_clamd(self) -> None:
        """Start the ClamAV daemon."""
        self._logger.info("Starting ClamAV daemon")

        # Start clamd in background
        subprocess.Popen(
            ["clamd"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        # Wait for socket to be available
        max_wait = 60
        waited = 0

        while waited < max_wait:
            if os.path.exists(self.SOCKET_PATH):
                try:
                    self._clamd = pyclamd.ClamdUnixSocket(self.SOCKET_PATH)
                    if self._clamd.ping():
                        self._logger.info("ClamAV daemon started")
                        return
                except Exception:
                    pass

            import time
            time.sleep(1)
            waited += 1

        raise RuntimeError("ClamAV daemon failed to start")

    def _stop_clamd(self) -> None:
        """Stop the ClamAV daemon."""
        try:
            subprocess.run(["pkill", "clamd"], capture_output=True)
            self._logger.info("ClamAV daemon stopped")
        except Exception:
            pass

    def _scan_filesystem(
        self,
        findings: list[Finding],
        not_scanned: list[tuple[str, str]],
    ) -> tuple[int, int]:
        """
        Scan every regular file on the mounted filesystem.

        Adds to `findings` and `not_scanned` as it goes, so that they survive if the
        scan breaks off.

        Returns:
            Number of files and bytes scanned
        """
        files = self.reader.files_to_scan(self.config.scan_deadline)
        not_scanned.extend(self.reader.walk_errors)
        files_scanned = 0
        bytes_scanned = 0
        restarts = 0

        self._logger.info("Starting ClamAV scan", total_files=len(files))

        for i, entry in enumerate(files):
            if time.monotonic() > self.config.scan_deadline:
                not_scanned.extend((f.path, TIME_IS_UP) for f in files[i:])
                break

            self.progress.item_progress(i + 1, len(files), entry.path)

            try:
                signature = self._scan_file(entry.path)
            except Exception as e:
                self._logger.warning("Error scanning file", path=entry.path, error=str(e))
                not_scanned.append((entry.path, str(e)))
                self.progress.increment_errors()

                if not self._clamd_is_running():
                    if restarts == self.MAX_RESTARTS:
                        raise RuntimeError("ClamAV daemon keeps crashing") from e
                    restarts += 1
                    self._start_clamd()
                continue

            files_scanned += 1
            bytes_scanned += entry.size

            if signature:
                findings.append(self._create_finding(entry, signature))
                self.progress.increment_findings()
                self._logger.info("Malware detected", file=entry.path, signature=signature)

        return files_scanned, bytes_scanned

    def _clamd_is_running(self) -> bool:
        try:
            with self._connect():
                return True
        except OSError:
            return False

    def _connect(self) -> socket.socket:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(self.REPLY_TIMEOUT_SECONDS)
            connection.connect(self.SOCKET_PATH)
        except OSError:
            connection.close()
            raise
        return connection

    def _scan_file(self, path: str) -> Optional[str]:
        """
        Scan one file with clamd.

        The content is streamed, so no file name has to be passed to ClamAV or parsed
        from its output. pyclamd is not used here because it reports a file as clean
        when clamd dies without answering.

        Returns:
            Name of the matching signature, or None if clamd says the file is clean

        Raises:
            RuntimeError: If clamd did not scan the whole file
            OSError: If the file or clamd cannot be reached
        """
        with self.reader.open_file(path) as f, self._connect() as connection:
            try:
                connection.sendall(b"zINSTREAM\0")
                while chunk := f.read(self.CHUNK_SIZE):
                    connection.sendall(struct.pack("!L", len(chunk)) + chunk)
                connection.sendall(struct.pack("!L", 0))
            except (BrokenPipeError, ConnectionResetError):
                pass  # clamd stops reading when the file is too large; the reply says so

            reply = b""
            with suppress(ConnectionResetError):  # Linux reports this after the reply if clamd stopped reading
                while data := connection.recv(4096):
                    reply += data

        verdict = reply.rstrip(b"\0\n").decode(errors="replace")
        if verdict == "stream: OK":
            return None

        match = re.fullmatch(r"stream: (.+) FOUND", verdict)
        # AlertExceedsMax in clamd.conf reports files that were not scanned completely
        if match and not match.group(1).startswith("Heuristics.Limits.Exceeded"):
            return match.group(1)
        raise RuntimeError(verdict or "clamd closed the connection without a verdict")

    def _create_finding(self, entry: FileEntry, signature: str) -> Finding:
        """Create a normalized Finding from ClamAV detection."""
        # Determine severity and type from signature name
        severity = Severity.HIGH  # Default for malware
        finding_type = FindingType.MALWARE

        for keyword, sev in SEVERITY_MAP.items():
            if keyword.lower() in signature.lower():
                severity = sev
                break

        # Get MITRE mapping
        mitre_tactic = None
        mitre_technique = None
        for keyword, mapping in MITRE_MAPPING.items():
            if keyword.lower() in signature.lower():
                mitre_tactic, mitre_technique = mapping
                break

        return Finding(
            id=create_finding_id("clamav", signature, entry.path),
            type=finding_type,
            severity=severity,
            title=f"ClamAV: {signature}",
            description=f"ClamAV detected malware signature '{signature}' in file",
            file_path=entry.path,
            timestamp=entry.mtime,
            detected_at=datetime.now(timezone.utc),
            tool_name="clamav",
            rule_name=signature,
            confidence=0.95,  # ClamAV has high confidence for known signatures
            indicators=[signature],
            metadata={
                "signature": signature,
                "file_size": entry.size,
                **self.reader.hash_metadata(entry.path, self.config.scan_deadline),
            },
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
        )

    def _upload_raw_results(
        self,
        findings: list[Finding],
        not_scanned: list[tuple[str, str]],
    ) -> None:
        """Upload raw ClamAV output."""
        raw_outputs = {
            "detections.json": [{"file": f.file_path, "signature": f.rule_name} for f in findings],
        }
        if not_scanned:
            raw_outputs["not_scanned.json"] = [
                {"file": path, "reason": reason} for path, reason in not_scanned
            ]

        for filename, content in raw_outputs.items():
            self.result_handler.upload_raw_output(
                json.dumps(content, indent=2).encode("utf-8"),
                filename,
                "application/json"
            )

        self._logger.info("Raw results uploaded", findings_count=len(findings))
