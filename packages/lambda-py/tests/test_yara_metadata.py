"""Rule metadata is free-form, so it must never cost a match."""

import json

import pytest

from conftest import MARKER


@pytest.mark.parametrize(
    "meta, severity",
    [
        ('severity = "HIGH"', "high"),
        ("severity = 100", "critical"),  # Elastic's scale
        ("severity = 75", "high"),
        ("severity = 50", "medium"),
        ("severity = 20", "low"),
        ("severity = 3", "medium"),  # unknown scale: do not play it down
        ("severity = true", "medium"),
        ('severity = "bogus"', "medium"),
    ],
)
def test_severity(yara_scan, disk, meta, severity):
    (disk / "implant").write_bytes(MARKER)
    result = yara_scan(meta)
    assert [f.severity.value for f in result.findings] == [severity]
    assert result.status == "success"


@pytest.mark.parametrize(
    "meta, confidence",
    [
        ('confidence = "high"', 0.9),
        ('confidence = "0.4"', 0.4),
        ("confidence = 75", 0.75),
        ("confidence = 1", 1.0),
        ('confidence = "nan"', 0.8),
        ('confidence = "bogus"', 0.8),
        ("confidence = 5000", 0.8),
    ],
)
def test_confidence(yara_scan, disk, meta, confidence):
    (disk / "implant").write_bytes(MARKER)
    [finding] = yara_scan(meta).findings
    assert finding.confidence == confidence
    json.dumps(finding.to_dict(), allow_nan=False)


def test_description_is_always_text(yara_scan, disk):
    (disk / "implant").write_bytes(MARKER)
    [finding] = yara_scan("description = 5").findings
    assert finding.description == "5"
