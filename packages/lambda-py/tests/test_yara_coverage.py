"""YARA looks at every file, or says which ones it could not."""

import hashlib
import json
import os
import time

import pytest

from conftest import MARKER


@pytest.mark.parametrize(
    "name", ["bins.x86", "libfoo.so.1", "rootkit.ko", "shell.phtml", "a.jar", "note.txt", "x.service"]
)
def test_the_file_name_does_not_decide_what_is_scanned(yara_scan, disk, name):
    (disk / name).write_bytes(MARKER)
    result = yara_scan()
    assert [f.file_path for f in result.findings] == [f"/{name}"]


def test_padding_a_file_does_not_hide_it(yara_scan, disk):
    with open(disk / "implant", "wb") as f:
        f.write(MARKER)
        f.truncate(100 * 1024 * 1024 + 1)  # sparse, as an attacker would do
    assert len(yara_scan().findings) == 1


def test_a_file_whose_name_is_not_utf8_is_scanned(yara_scan, disk):
    """macOS cannot store such a name, so the walk reports one for an ordinary file."""
    (disk / "implant").write_bytes(MARKER)

    def rename_in_walk(tool):
        entry = tool.reader.stat("/implant")
        entry.path = "/\udcff"
        open_file = tool.reader.open_file
        tool.reader.walk = lambda _path: iter([("/", [], [entry])])
        tool.reader.open_file = lambda path: open_file(path.replace("\udcff", "implant"))

    result = yara_scan(prepare=rename_in_walk)
    assert [f.file_path for f in result.findings] == ["/\udcff"]
    json.dumps(result.to_dict(), default=str).encode()


def test_files_that_could_not_be_scanned_are_listed(yara_scan, disk, aws):
    (disk / "implant").write_bytes(MARKER)
    (disk / "locked").write_bytes(MARKER)
    os.chmod(disk / "locked", 0)
    result = yara_scan()

    assert result.status == "partial"
    assert (result.files_scanned, result.errors_count) == (1, 1)
    assert result.metadata["files_not_scanned"] == 1
    [entry] = json.loads(aws.uploads["cases/case-1/yara/raw/not_scanned.json"])
    assert entry["file"] == "/locked"
    assert "Permission denied" in entry["reason"]


def test_a_file_padded_with_a_string_of_a_rule_is_not_counted_as_scanned(yara_scan, disk, aws):
    # YARA forgets the matches of a string after the first million, here the one at the end
    (disk / "implant").write_bytes(b"ABCD" * 1_100_000 + MARKER)
    aws.objects["signatures/yara/rules/tail.yar"] = (
        b'rule tail { strings: $a = "ABCD" condition: $a at (filesize - 15) }'
    )
    result = yara_scan()
    assert [f.rule_name for f in result.findings] == ["evil"]
    assert (result.status, result.files_scanned, result.errors_count) == ("partial", 0, 1)
    [entry] = json.loads(aws.uploads["cases/case-1/yara/raw/not_scanned.json"])
    assert entry["file"] == "/implant"
    assert "$a" in entry["reason"] and "tail" in entry["reason"]


def test_a_rule_that_matches_a_padded_file_anyway_needs_no_warning(yara_scan, disk):
    # Large files of an ordinary disk can contain a string of a rule a million times
    (disk / "padded").write_bytes(MARKER * 1_100_000)
    result = yara_scan()
    assert len(result.findings) == 1
    assert (result.status, result.files_scanned, result.errors_count) == ("success", 1, 0)


@pytest.mark.parametrize(
    "rule",
    [
        "rule r { strings: $a = \"ABCD\" $z = \"ZZZZ\" condition: $a and $z }",
        "rule r { strings: $a = \"ABCD\" $z = \"ZZZZ\" condition: all of them and #z != 5 and $z at 0 }",
        "rule r { strings: $a = \"ABCD\" /* #a */ $z = \"$a at 0\" condition: for all of ($a, $z) : ($) } // #a",
        "rule r { strings: $a = \"ABCD\" condition: filesize < 1KB and #a > 5 }",
        "rule r { strings: $a = \"ABCD\" condition: #a > 2000000 and (#a > 5 or $a) and filesize <= 4MB }",
        "private rule p { strings: $a = \"ABCD\" condition: $a } rule r { condition: p and filesize < 5 }",
    ],
)
def test_a_large_log_is_scanned_if_the_number_of_matches_decides_nothing(yara_scan, disk, aws, rule):
    # On an ordinary busy server, a string of a rule can be in every line of a log
    (disk / "auth.log").write_bytes(b"ABCD\n" * 1_100_000)
    aws.objects["signatures/yara/rules/r.yar"] = rule.encode()
    result = yara_scan()
    assert (result.status, result.files_scanned, result.errors_count) == ("success", 1, 0)


@pytest.mark.parametrize(
    "rule",
    [
        "rule r { strings: $a = \"ABCD\" condition: #a > 1050000 }",
        "rule r { strings: $a = \"ABCD\" condition: @a[1050000] > 0 }",
        "rule r { strings: $a = \"ABCD\" condition: $a in (filesize - 5 .. filesize) }",
        "rule r { strings: $a = \"ABCD\" condition: any of them in (filesize - 5 .. filesize) }",
        "rule r { strings: $a = \"ABCD\" condition: for any of them : ($ at filesize - 5) }",
        "rule r { strings: $a = \"ABCD\" condition: for any of ($a*) : (# > 1050000) }",
        "rule r { strings: $ = \"ABCD\" condition: any of them at filesize - 5 }",
        "rule r { strings: $a = \"ABCD\" condition: filesize < 1KB or #a > 1050000 }",
        "rule r { strings: $a = \"ABCD\" condition: not (filesize < 1KB) and #a > 1050000 }",
        # YARA searches for the parts of these separately and only gave up on the first part
        "rule r { strings: $a = { 41 42 43 44 [0-1000] 54 41 49 4C } condition: $a }",
        "rule r { strings: $a = /ABCD.{0,1000}?TAIL/s condition: all of them }",
        "private rule p { strings: $a = \"ABCD\" condition: #a > 1050000 } rule r { condition: p }",
        "include \"r2.yar\" rule r { condition: r2 }",
    ],
)
def test_a_file_is_reported_if_the_missing_matches_could_decide(yara_scan, disk, aws, rule):
    (disk / "implant").write_bytes(b"ABCD\n" * 1_100_000 + b"TAIL")
    aws.objects["signatures/yara/rules/r.yar"] = rule.encode()
    if "include" in rule:
        aws.objects["signatures/yara/rules/r2.yar"] = (
            b'rule r2 { strings: $a = "ABCD" condition: $a at filesize - 9 }'
        )
    result = yara_scan()
    assert (result.status, result.findings) == ("partial", [])
    [entry] = json.loads(aws.uploads["cases/case-1/yara/raw/not_scanned.json"])
    assert entry["file"] == "/implant"


def test_a_flagged_file_is_hashed_once_for_all_its_findings(yara_scan, disk, aws):
    (disk / "implant").write_bytes(MARKER)
    (disk / "harmless").write_bytes(b"x")
    aws.objects["signatures/yara/rules/more.yar"] = b"rule more { condition: filesize > 5 }"
    hashed = []

    def count_hashes(tool):
        read = tool.reader.read_file_chunked
        tool.reader.read_file_chunked = lambda path: hashed.append(path) or read(path)

    result = yara_scan(prepare=count_hashes)
    assert [f.metadata["sha256"] for f in result.findings] == [hashlib.sha256(MARKER).hexdigest()] * 2
    assert hashed == ["/implant"]


@pytest.mark.parametrize("problem", ["time", "read error"])
def test_a_file_that_could_not_be_hashed_is_still_a_finding(yara_scan, disk, problem):
    (disk / "implant").write_bytes(MARKER)

    def prepare(tool):
        match_file = tool._match_file

        def match_then_break(path):
            matches = match_file(path)
            if problem == "time":
                tool.config.scan_deadline = 0
            else:
                os.chmod(disk / "implant", 0)
            return matches

        tool._match_file = match_then_break

    [finding] = yara_scan(prepare=prepare).findings
    assert finding.metadata["sha256"] is None
    assert ("time limit" if problem == "time" else "Permission denied") in finding.metadata["sha256_error"]


def test_file_timestamps_say_that_they_are_in_utc(yara_scan, disk, monkeypatch):
    (disk / "implant").write_bytes(MARKER)
    os.utime(disk / "implant", (0, 1_700_000_000))
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    try:
        [finding] = yara_scan().findings
    finally:
        monkeypatch.undo()
        time.tzset()
    assert finding.to_dict()["timestamp"] == "2023-11-14T22:13:20+00:00"
