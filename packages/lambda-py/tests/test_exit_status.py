"""The container's exit code is the only thing ECS and Step Functions see."""

import json
import os


def final_event(aws):
    return json.loads(aws.events[-1]["Detail"])


def test_a_tool_that_reports_failure_fails_the_task(run_entrypoint, aws, disk, caplog):
    (disk / "file").write_text("x")
    # The signatures bucket is empty, so YARA has nothing to scan with
    exit_code, results = run_entrypoint("yara")

    assert "No YARA rules found" in caplog.text
    assert results["status"] == "failed"  # uploaded for the investigator
    assert exit_code != 0
    assert final_event(aws)["status"] == "failed"


def test_a_successful_tool_exits_zero(run_entrypoint, aws, disk):
    (disk / "etc").mkdir()
    for name in ("passwd", "shadow"):
        (disk / "etc" / name).write_text("root:x:0:0:root:/root:/bin/bash\n")
    (disk / "root").mkdir()
    (disk / "root" / ".bashrc").write_text("")
    exit_code, results = run_entrypoint("evidence-miner")

    assert results["status"] == "success"
    assert exit_code == 0
    assert final_event(aws)["status"] == "completed"


def test_a_partial_tool_does_not_say_that_it_failed(run_entrypoint, aws, disk):
    (disk / "etc").mkdir()
    os.mkfifo(disk / "etc" / "sudoers")
    exit_code, results = run_entrypoint("evidence-miner")
    assert (exit_code, results["status"]) == (0, "partial")
    assert final_event(aws)["progress"]["currentPhase"] == "partial"
