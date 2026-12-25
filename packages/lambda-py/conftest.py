"""
Shared test harness for the forensic containers.

Recreates the image layout (/app/entrypoint.py, /app/src, /app/tools) by putting
the same directories on sys.path, and replaces AWS with in-memory fakes. Nothing
here touches the network.
"""

import io
import json
import os
import sys
import types
from contextlib import suppress
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

ROOT = Path(__file__).parent
TOOLS = {
    "yara": ("yara-tool", "yara_tool", "YaraTool"),
    "clamav": ("clamav-tool", "clamav_tool", "ClamavTool"),
    "evidence-miner": ("evidence-miner-tool", "evidence_miner_tool", "EvidenceMinerTool"),
    "log2timeline": ("log2timeline-tool", "log2timeline_tool", "Log2TimelineTool"),
}


class FakeAws:
    """Stands in for boto3: records uploads and events, serves canned objects."""

    def __init__(self):
        self.uploads: dict[str, bytes] = {}
        self.upload_options: dict[str, dict] = {}
        self.objects: dict[str, bytes] = {}
        self.events: list[dict] = []

    # boto3 module surface
    def client(self, _service, **_kwargs):
        return self

    # S3
    def put_object(self, Bucket, Key, Body, **options):
        self.uploads[Key] = Body
        self.upload_options[Key] = options

    def upload_file(self, filename, _bucket, key, ExtraArgs=None):
        self.uploads[key] = Path(filename).read_bytes()
        self.upload_options[key] = ExtraArgs or {}

    def download_file(self, _bucket, key, filename):
        if key not in self.objects:
            raise ClientError({"Error": {"Code": "404", "Message": "Not Found"}}, "HeadObject")
        if isinstance(self.objects[key], Exception):
            raise self.objects[key]
        Path(filename).write_bytes(self.objects[key])

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise FileNotFoundError(Key)
        return {"Body": io.BytesIO(self.objects[Key])}

    def get_paginator(self, _name):
        return self

    def paginate(self, Bucket, Prefix):
        yield {"Contents": [{"Key": k} for k in self.objects if k.startswith(Prefix)]}

    # EventBridge
    def put_events(self, Entries):
        self.events.extend(Entries)
        return {"FailedEntryCount": 0}


@pytest.fixture
def aws(monkeypatch):
    fake = FakeAws()
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=fake.client))
    return fake


@pytest.fixture
def container(monkeypatch, aws, tmp_path):
    """Returns load(tool): sys.path and modules as they are in that tool's image."""

    def purge():
        for name in list(sys.modules):
            if name.split(".")[0] in {
                "src", "tools", "entrypoint", "progress", "heartbeat", "result_handler", "snapshot_reader",
            }:
                del sys.modules[name]

    def load(tool: str):
        purge()
        # Same search path as `python /app/entrypoint.py` with PYTHONPATH=/app/src
        for path in (ROOT / "forensics-base" / "src", ROOT / TOOLS[tool][0], ROOT / "forensics-base"):
            monkeypatch.syspath_prepend(str(path))
        import entrypoint

        # Paths that only exist inside the image
        if tool == "yara":
            monkeypatch.setattr(entrypoint.load_tool_class(tool), "RULES_DIR", str(tmp_path / "rules"))
        return entrypoint

    yield load
    purge()


@pytest.fixture
def disk(tmp_path):
    """Root directory standing in for the mounted snapshot."""
    root = tmp_path / "evidence"
    root.mkdir()
    return root


def add_ordinary_files(disk):
    """Give a disk some files that every system has, unless a test put something else there."""
    if not {path.name for path in disk.iterdir()} - {"lost+found"}:
        return
    for directory in ("var/log/journal", "var/spool/mail"):
        with suppress(OSError):
            (disk / directory).mkdir(parents=True, exist_ok=True)
    with suppress(OSError):
        (disk / "etc" / "ssh" / "ssh_config").touch()
    shadow = disk / "etc" / "shadow"
    with suppress(OSError):
        if not os.path.lexists(shadow):
            shadow.write_text("root:*:20000::::::\n")


@pytest.fixture
def make_tool(container, disk):
    """Returns make_tool(name): a tool instance reading from `disk`, and its module."""

    def make(name: str):
        if name == "evidence-miner":
            add_ordinary_files(disk)
        entrypoint = container(name)
        tool_class = entrypoint.load_tool_class(name)
        config = types.SimpleNamespace(
            case_id="case-1",
            snapshot_id="snap-0123456789abcdef0",
            region="us-east-1",
            signature_bucket="signatures",
            signature_prefix="signatures/",
            scan_deadline=float("inf"),
        )
        heartbeat = entrypoint.HeartbeatEmitter(
            entrypoint.HeartbeatConfig(
                case_id="case-1", tool_name=name, snapshot_id=config.snapshot_id
            )
        )
        reader = entrypoint.EBSMountReader(
            entrypoint.AccessConfig(snapshot_id=config.snapshot_id, mount_path=str(disk))
        )
        results = entrypoint.ResultHandler("case-1", name, "evidence")
        tool = tool_class(config, reader, entrypoint.ProgressReporter(heartbeat), results)
        return tool, sys.modules[tool_class.__module__]

    return make


@pytest.fixture
def run_entrypoint(container, aws, disk, monkeypatch):
    """Returns run(tool): runs the container's main() on `disk`; gives (exit code, results.json)."""

    def run(tool: str, mounted: bool = True):
        if tool == "evidence-miner":
            add_ordinary_files(disk)
        for name, value in {
            "CASE_ID": "case-1",
            "SNAPSHOT_ID": "snap-0123456789abcdef0",
            "TOOL_NAME": tool,
            "EVIDENCE_BUCKET": "evidence",
            "SIGNATURE_BUCKET": "signatures",
            "MOUNT_PATH": str(disk),
        }.items():
            monkeypatch.setenv(name, value)
        real_ismount = os.path.ismount
        monkeypatch.setattr(
            os.path, "ismount", lambda p: mounted if str(p) == str(disk) else real_ismount(p)
        )
        entrypoint = container(tool)
        # The background thread sleeps between beats, which would only slow the tests
        monkeypatch.setattr(entrypoint.HeartbeatEmitter, "start", lambda self: None)
        exit_code = entrypoint.main()
        results = aws.uploads.get(f"cases/case-1/{tool}/results.json")
        return exit_code, json.loads(results) if results else None

    return run


MARKER = b"EVIL_MARKER"
RULE = 'rule evil : malware { meta: %s strings: $a = "EVIL_MARKER" condition: $a }'


@pytest.fixture
def yara_scan(make_tool, aws):
    """Returns scan(meta): runs the YARA tool with one rule that matches MARKER."""

    def scan(meta: str = 'severity = "high"', prepare=lambda tool: None):
        aws.objects["signatures/yara/rules/test.yar"] = (RULE % meta).encode()
        tool, _ = make_tool("yara")
        prepare(tool)
        return tool.run()

    return scan
