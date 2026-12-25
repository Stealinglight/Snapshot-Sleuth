"""A tool must not report on evidence it never received."""

import pytest

TOOL = "evidence-miner"


def test_a_missing_mount_fails_the_task(run_entrypoint, disk):
    (disk / "etc").mkdir()
    exit_code, results = run_entrypoint(TOOL, mounted=False)
    assert exit_code != 0
    assert results is None


@pytest.mark.parametrize("contents", [[], ["lost+found"]])
def test_an_empty_mount_fails_the_task(run_entrypoint, disk, contents):
    for name in contents:
        (disk / name).mkdir()
    exit_code, results = run_entrypoint(TOOL)
    assert exit_code != 0
    assert results is None


def test_a_mounted_snapshot_is_analyzed(run_entrypoint, disk):
    (disk / "etc").mkdir()
    (disk / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
    exit_code, results = run_entrypoint(TOOL)
    assert exit_code == 0
    assert results["snapshotId"] == "snap-0123456789abcdef0"
