"""
YARA Tool - Rule-based malware and indicator detection

Scans mounted snapshot filesystem using YARA rules to detect:
- Malware signatures
- Suspicious patterns
- Indicators of compromise (IOCs)
- Custom threat intelligence rules
"""

import hashlib
import json
import mmap
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import boto3
import structlog
import yara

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

# Severity mapping based on YARA rule metadata
SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

CONFIDENCE_MAP = {"high": 0.9, "medium": 0.6, "low": 0.3}
DEFAULT_CONFIDENCE = 0.8


def parse_severity(value) -> Severity:
    """
    Read a rule's severity, which may be a word or a number on an unknown scale.

    Numbers above 10 are read as 0-100, as in Elastic's rules. Anything unclear is
    medium, so that a match is neither lost nor played down.
    """
    if isinstance(value, int) and not isinstance(value, bool) and value > 10:
        if value >= 90:
            return Severity.CRITICAL
        if value >= 70:
            return Severity.HIGH
        if value >= 40:
            return Severity.MEDIUM
        return Severity.LOW
    return SEVERITY_MAP.get(str(value).lower(), Severity.MEDIUM)


def parse_confidence(value) -> float:
    """Read a rule's confidence: a word, a fraction or a percentage."""
    word = str(value).lower()
    if word in CONFIDENCE_MAP:
        return CONFIDENCE_MAP[word]
    try:
        number = float(value)
    except (TypeError, ValueError):
        return DEFAULT_CONFIDENCE
    if 1 < number <= 100:
        number /= 100
    return number if 0 <= number <= 1 else DEFAULT_CONFIDENCE


# What has to be removed from a rule file before its rules can be told apart: text and comments
RULE_LITERAL = re.compile(
    r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/|(?P<regex>/(?:\\.|[^/\\\n])+/)', re.DOTALL
)
RULE_NAME = re.compile(r"(?<![$#@!\w])rule\s+(\w+)", re.ASCII)
RULE_CONDITION = re.compile(r"\bcondition\s*:([^}]*)\}")
# A string of which the first million matches may not be enough. Either the condition uses the
# number, place or length of its matches, or its definition contains a jump: YARA searches
# for the parts of such a string separately, so it can give up without having found it.
COUNTED_STRING = re.compile(
    r"[#@](\w*)|!(?!=)(\w*)|\$(\w*)(?:\s+(?:at|in)\b|\s*=\s*(?:\{[^}]*)?\[)"
    r"|\bof\s*(?:them|\([^()]*\))\s*(?:at|in)\b",
    re.ASCII,
)
SIZE_LIMIT = re.compile(r"(?:^|\band\b)\s*filesize\s*<=?\s*(\d+)(KB|MB)?\s*(?:$|and\b)")


def counted_strings(rule_file: str) -> list[tuple[str, set[str], float]]:
    """
    Find out for which strings of a rule file a million matches may not be enough.

    Returns the name of each rule, the names of these strings without the "$" (an empty
    one stands for all strings of the rule), and the largest file that the rule can match.
    Rules that it does not understand are left out.
    """
    # Of the regular expressions, keep a sign that there may be a jump, like .{0,1000}?
    text = RULE_LITERAL.sub(lambda m: " [ " if "}?" in (m["regex"] or "") else " ", rule_file)
    _, *parts = RULE_NAME.split(text)
    rules = []
    for name, body in zip(parts[::2], parts[1::2]):
        strings = {"".join(groups) for groups in COUNTED_STRING.findall(body)}
        found = RULE_CONDITION.search(body)
        if not found:
            continue
        condition, nested = found[1], 1
        while nested:
            condition, nested = re.subn(r"\([^()]*\)", " ", condition)
        limit = None if re.search(r"\bor\b", condition) else SIZE_LIMIT.search(condition)
        unit = {"KB": 1024, "MB": 1024 * 1024}.get(limit[2], 1) if limit else 1
        rules.append((name, strings, int(limit[1]) * unit if limit else float("inf")))
    return rules


# MITRE ATT&CK mapping for common rule categories
MITRE_MAPPING = {
    "malware": ("TA0002", "T1204"),  # Execution / User Execution
    "ransomware": ("TA0040", "T1486"),  # Impact / Data Encrypted
    "backdoor": ("TA0003", "T1547"),  # Persistence / Boot or Logon
    "trojan": ("TA0002", "T1204"),  # Execution / User Execution
    "webshell": ("TA0003", "T1505.003"),  # Persistence / Web Shell
    "miner": ("TA0040", "T1496"),  # Impact / Resource Hijacking
    "exploit": ("TA0001", "T1190"),  # Initial Access / Exploit
    "credential": ("TA0006", "T1003"),  # Credential Access / OS Credential Dumping
    "lateral": ("TA0008", "T1021"),  # Lateral Movement / Remote Services
    "exfil": ("TA0010", "T1041"),  # Exfiltration / Exfiltration Over C2
}


class YaraTool:
    """
    YARA scanning tool for forensic analysis.

    Downloads rules from S3, compiles them, and scans the mounted
    snapshot filesystem for matches.
    """

    # Where rules are downloaded to
    RULES_DIR = "/app/rules"

    # Files that take longer are reported as not scanned
    FILE_TIMEOUT_SECONDS = 60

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
        self._rules: Optional[yara.Rules] = None
        self._rules_version: str = "unknown"
        self._rules_sha256: Optional[str] = None
        self._rule_files_not_used: list[str] = []
        self._counted_strings: dict[str, list[tuple[set[str], float]]] = {}  # By name of the rule
        self._undecided: list[str] = []  # Strings and rules that YARA gave up on in the last file
        self._s3 = boto3.client("s3", region_name=config.region)
        self._logger = logger.bind(tool="yara", case_id=config.case_id)

    def run(self) -> NormalizedResult:
        """Execute YARA scanning on the mounted snapshot."""
        start_time = datetime.now(timezone.utc)
        findings: list[Finding] = []
        files_scanned = 0
        bytes_scanned = 0
        errors_count = 0
        not_scanned: list[tuple[str, str]] = []

        # Define processing phases
        self.progress.define_phases([
            PhaseInfo("download", weight=0.1, description="Downloading YARA rules"),
            PhaseInfo("compile", weight=0.1, description="Compiling rules"),
            PhaseInfo("scan", weight=0.75, description="Scanning filesystem"),
            PhaseInfo("upload", weight=0.05, description="Uploading results"),
        ])

        try:
            # Phase 1: Download rules
            with self.progress.phase("download"):
                rules_dir = self._download_rules()

            # Phase 2: Compile rules
            with self.progress.phase("compile"):
                self._compile_rules(rules_dir)

            # Phase 3: Scan filesystem
            with self.progress.phase("scan"):
                scan_results = self._scan_filesystem()
                findings = scan_results["findings"]
                files_scanned = scan_results["files_scanned"]
                bytes_scanned = scan_results["bytes_scanned"]
                not_scanned = scan_results["not_scanned"]
                errors_count = len(not_scanned) + len(self._rule_files_not_used)

            # Phase 4: Upload raw results
            with self.progress.phase("upload"):
                self._upload_raw_results(findings, not_scanned)

            status = "success" if errors_count == 0 else "partial"

        except Exception as e:
            self._logger.error("YARA scan failed", error=str(e))
            status = "failed"
            errors_count += 1

        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        return NormalizedResult(
            tool_name="yara",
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
            tool_version=yara.__version__,
            signature_version=self._rules_version,
            metadata={
                "rules_source": self.config.signature_bucket,
                "rules_sha256": self._rules_sha256,
                "rule_files_not_used": self._rule_files_not_used,
                "files_not_scanned": len(not_scanned),
                "special_files": self.reader.special_files,
            },
        )

    def _download_rules(self) -> str:
        """Download YARA rules from S3 signature bucket."""
        rules_dir = self.RULES_DIR
        os.makedirs(rules_dir, exist_ok=True)

        bucket = self.config.signature_bucket
        prefix = f"{self.config.signature_prefix}yara/rules/"

        self._logger.info("Downloading YARA rules", bucket=bucket, prefix=prefix)

        # List and download all rule files
        paginator = self._s3.get_paginator("list_objects_v2")
        rule_files = []

        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.lower().endswith((".yar", ".yara")):
                    # Keep the folders: names repeat, and rules include each other by path
                    filename = key[len(prefix):]
                    if not {"", ".", ".."}.isdisjoint(filename.split("/")):
                        # It could end up outside the directory or replace another file
                        self._logger.error("Refused rule file because of its path", key=key)
                        self._rule_files_not_used.append(key)
                        continue
                    local_path = os.path.join(rules_dir, filename)
                    os.makedirs(os.path.dirname(local_path), exist_ok=True)

                    self._s3.download_file(bucket, key, local_path)
                    rule_files.append(local_path)

                    self._logger.debug("Downloaded rule file", file=filename)

        self._rules_sha256 = self._hash_rules(rules_dir)

        # Get version from metadata file if exists
        try:
            version_key = f"{self.config.signature_prefix}yara/version.txt"
            response = self._s3.get_object(Bucket=bucket, Key=version_key)
            self._rules_version = response["Body"].read().decode().strip()
        except Exception:
            self._rules_version = f"sha256:{self._rules_sha256}"

        self._logger.info(
            "Rules downloaded",
            count=len(rule_files),
            version=self._rules_version
        )

        return rules_dir

    def _rule_files(self, rules_dir: str) -> list[Path]:
        """List the downloaded rule files in a fixed order."""
        return sorted(
            f for f in Path(rules_dir).rglob("*") if f.name.lower().endswith((".yar", ".yara")) and f.is_file()
        )

    def _hash_rules(self, rules_dir: str) -> str:
        """Hash the paths and contents of all rule files, to identify what a scan looked for."""
        digest = hashlib.sha256()
        for rule_file in self._rule_files(rules_dir):
            digest.update(rule_file.relative_to(rules_dir).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(rule_file.read_bytes()).digest())
        return digest.hexdigest()

    def _compile_rules(self, rules_dir: str) -> None:
        """Compile all YARA rules in directory."""
        rule_files = self._rule_files(rules_dir)

        if not rule_files:
            raise RuntimeError("No YARA rules found to compile")

        self._logger.info("Compiling YARA rules", count=len(rule_files))

        # Build filepaths dict for compilation. The keys become namespaces.
        filepaths = {
            f.relative_to(rules_dir).as_posix(): str(f) for f in rule_files
        }

        try:
            self._rules = yara.compile(filepaths=filepaths)
            for rule_file in rule_files:
                for name, strings, size_limit in counted_strings(rule_file.read_text(encoding="latin-1")):
                    self._counted_strings.setdefault(name, []).append((strings, size_limit))
            self._logger.info("Rules compiled successfully")
        except yara.SyntaxError as e:
            self._logger.error("YARA syntax error", error=str(e))
            raise

    def _scan_filesystem(self) -> dict:
        """Scan mounted filesystem with YARA rules."""
        findings: list[Finding] = []
        files_scanned = 0
        bytes_scanned = 0

        # Every regular file is scanned: names and sizes are chosen by the attacker
        self._logger.info("Counting files to scan...")
        scannable_files = self.reader.files_to_scan(self.config.scan_deadline)

        not_scanned = list(self.reader.walk_errors)
        total_files = len(scannable_files)
        self._logger.info("Starting scan", total_files=total_files)

        # Scan files with progress reporting
        for i, file_entry in enumerate(scannable_files):
            if time.monotonic() > self.config.scan_deadline:
                not_scanned.extend((f.path, TIME_IS_UP) for f in scannable_files[i:])
                break

            try:
                self.progress.item_progress(i + 1, total_files, file_entry.path)

                matches = self._match_file(file_entry.path)
                file_hash = (
                    self.reader.hash_metadata(file_entry.path, self.config.scan_deadline) if matches else {}
                )
                for match in matches:
                    finding = self._match_to_finding(match, file_entry, file_hash)
                    findings.append(finding)
                    self.progress.increment_findings()

                    self._logger.info(
                        "YARA match found",
                        rule=match.rule,
                        file=file_entry.path
                    )

                if self._undecided:
                    # An attacker can cause this by padding a file. The findings above stay.
                    raise RuntimeError(f"Too many matches of {', '.join(self._undecided[:10])}")

                files_scanned += 1
                bytes_scanned += file_entry.size

            except Exception as e:
                self._logger.warning(
                    "Error scanning file",
                    path=file_entry.path,
                    error=str(e)
                )
                not_scanned.append((file_entry.path, str(e)))
                self.progress.increment_errors()

        return {
            "findings": findings,
            "files_scanned": files_scanned,
            "bytes_scanned": bytes_scanned,
            "not_scanned": not_scanned,
        }

    def _match_file(self, path: str) -> list[yara.Match]:
        """
        Match the rules against a file of any size and name.

        YARA stops looking for a string after a million matches. A rule that did not
        match, but might have with the rest of them, is noted in `_undecided`.
        """
        cut_off = []
        # Map the file instead of passing its path, which YARA requires to be UTF-8
        with self.reader.open_file(path) as f:
            with mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ) as data:
                size = len(data)
                matches = self._rules.match(
                    data=data,
                    timeout=self.FILE_TIMEOUT_SECONDS,
                    warnings_callback=lambda _type, string: cut_off.append(string),
                )
        matched = {(match.namespace, match.rule) for match in matches}
        self._undecided = [
            f"{s.string} in rule {s.rule}"
            for s in cut_off
            if (s.namespace, s.rule) not in matched and self._needs_all_matches(s.rule, s.string, size)
        ]
        return matches

    def _needs_all_matches(self, rule: str, string: str, size: int) -> bool:
        """Whether a rule may match a file of this size because of further matches of a string."""
        unknown = [({""}, float("inf"))]
        return any(
            size <= size_limit and not strings.isdisjoint({"", string.removeprefix("$")})
            for strings, size_limit in self._counted_strings.get(rule, unknown)
        )

    def _match_to_finding(self, match: yara.Match, file_entry: FileEntry, file_hash: dict) -> Finding:
        """Convert YARA match to normalized Finding."""
        # Extract metadata from rule
        meta = match.meta or {}
        severity = parse_severity(meta.get("severity"))

        # Determine finding type from tags or metadata
        finding_type = FindingType.SUSPICIOUS_FILE
        tags = [t.lower() for t in (match.tags or [])]

        if "malware" in tags or meta.get("malware"):
            finding_type = FindingType.MALWARE
        elif "credential" in tags:
            finding_type = FindingType.CREDENTIAL
        elif "persistence" in tags:
            finding_type = FindingType.PERSISTENCE
        elif "lateral" in tags:
            finding_type = FindingType.LATERAL_MOVEMENT
        elif "exfil" in tags:
            finding_type = FindingType.DATA_EXFILTRATION

        # Get MITRE mapping
        mitre_tactic = None
        mitre_technique = None
        for tag in tags:
            if tag in MITRE_MAPPING:
                mitre_tactic, mitre_technique = MITRE_MAPPING[tag]
                break

        # Build description
        description = str(meta.get("description", f"YARA rule '{match.rule}' matched"))

        # Extract matched strings (limit to avoid huge findings)
        matched_strings = []
        for string_match in match.strings[:10]:
            matched_strings.append(f"{string_match.identifier}: {string_match.instances[0].matched_data[:50]!r}")

        return Finding(
            id=create_finding_id("yara", f"{match.namespace}:{match.rule}", file_entry.path),
            type=finding_type,
            severity=severity,
            title=f"YARA: {match.rule}",
            description=description,
            file_path=file_entry.path,
            timestamp=file_entry.mtime,
            detected_at=datetime.now(timezone.utc),
            tool_name="yara",
            rule_name=match.rule,
            rule_id=match.namespace,
            confidence=parse_confidence(meta.get("confidence")),
            indicators=matched_strings,
            related_files=[],
            metadata={
                "tags": match.tags or [],
                "meta": meta,
                "namespace": match.namespace,
                "file_size": file_entry.size,
                "file_permissions": file_entry.permissions,
                **file_hash,
            },
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
        )

    def _upload_raw_results(
        self,
        findings: list[Finding],
        not_scanned: list[tuple[str, str]],
    ) -> None:
        """Upload raw YARA output for archival."""
        # Create YARA-native format output
        raw_output = []
        for finding in findings:
            raw_output.append({
                "rule": finding.rule_name,
                "namespace": finding.metadata.get("namespace"),
                "file": finding.file_path,
                "tags": finding.metadata.get("tags", []),
                "meta": finding.metadata.get("meta", {}),
                "strings": finding.indicators,
            })

        raw_json = json.dumps(raw_output, indent=2, default=str)

        self.result_handler.upload_raw_output(
            raw_json.encode("utf-8"),
            "matches.json",
            "application/json"
        )

        if not_scanned:
            self.result_handler.upload_raw_output(
                json.dumps(
                    [{"file": path, "reason": reason} for path, reason in not_scanned],
                    indent=2,
                ).encode("utf-8"),
                "not_scanned.json",
                "application/json"
            )

        self._logger.info("Raw results uploaded", findings_count=len(findings))
