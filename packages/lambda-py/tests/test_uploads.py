"""How evidence objects are stored in S3."""

import base64
import hashlib
import json

import pytest


@pytest.fixture
def handler(container):
    return container("yara").ResultHandler("case-1", "yara", "evidence")


def test_objects_are_encrypted_with_the_key_of_the_bucket(handler, tmp_path, aws, disk, run_entrypoint):
    (tmp_path / "timeline").write_bytes(b"timeline")
    handler.upload_raw_output(b"matches", "matches.json")
    handler.upload_raw_file(str(tmp_path / "timeline"))
    (disk / "etc").mkdir()
    run_entrypoint("evidence-miner")

    assert {key.split("/")[-1] for key in aws.upload_options} >= {"matches.json", "timeline", "results.json"}
    for options in aws.upload_options.values():
        assert "ContentType" in options
        # Naming aws:kms without a key would select the AWS managed key instead
        assert "ServerSideEncryption" not in options


def test_the_hash_of_every_object_is_logged_and_checked_by_s3(handler, tmp_path, aws, caplog):
    caplog.set_level("INFO")
    (tmp_path / "timeline").write_bytes(b"timeline")
    handler.upload_raw_output(b"matches", "matches.json")
    handler.upload_raw_file(str(tmp_path / "timeline"))
    handler.upload_normalized_results(
        type("Result", (), {"findings": [], "to_dict": lambda self: {"toolName": "yara"}})()
    )

    lines = [json.loads(record.message) for record in caplog.records]
    logged = {line["key"]: line["sha256"] for line in lines if "sha256" in line}
    digests = {key: hashlib.sha256(body) for key, body in aws.uploads.items()}
    assert len(digests) == 3
    assert logged == {key: digest.hexdigest() for key, digest in digests.items()}

    for key, options in aws.upload_options.items():
        if key.endswith("timeline"):
            # It may be sent in parts, for which S3 does not accept a SHA-256 of the whole
            assert options["ChecksumAlgorithm"] == "SHA256"
        else:
            assert base64.b64decode(options["ChecksumSHA256"]) == digests[key].digest()
