"""CI runs all tests and hides no failure, and only runs fixed code with few permissions."""

import json
import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).parents[3]
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))
JOBS = [
    pytest.param(job, id=f"{path.name}:{name}")
    for path in WORKFLOWS
    for name, job in yaml.safe_load(path.read_text())["jobs"].items()
]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_actions_are_pinned_to_a_commit(path):
    uses = re.findall(r"^\s*(?:- )?uses:(?! \./\.github/workflows/[\w-]+\.yml$).*$", path.read_text(), re.MULTILINE)
    assert uses
    # The comment lets a reader (and update tools) see which release the commit is
    assert [u.strip() for u in uses if not re.search(r"uses: [\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", u)] == []


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_trivy_is_a_safe_release_that_only_runs_fixed_code(path):
    """
    GHSA-69fq-xp46-6x23 names v0.35.0 and later as safe, but v0.35.0 runs a script from the
    main branch of Trivy. In v0.36.0 all that it runs is pinned, down to the last nested action.
    Check the advisory and the nested actions again before changing this.
    """
    commits = set(re.findall(r"aquasecurity/trivy-action@(\S+)", path.read_text()))
    assert commits <= {"ed142fd0673e97e23eac54620cfb913e5ce36c25"}


@pytest.mark.parametrize("job", JOBS)
def test_every_job_states_its_permissions(job):
    assert isinstance(job.get("permissions"), dict)


def test_the_production_push_uses_no_shared_cache():
    """Any job on main can write to the GitHub Actions cache, including ones that run other code."""
    workflow = yaml.safe_load((WORKFLOWS[0].parent / "docker-build.yml").read_text())
    push = workflow["jobs"]["push-to-ecr"]
    assert push["permissions"] == {"contents": "read"}
    for step in push["steps"]:
        options = step.get("with", {})
        assert not {"cache-from", "cache-to"} & options.keys()
        assert not step.get("uses", "").startswith(("actions/cache", "actions/download-artifact"))
        if step.get("uses", "").startswith("docker/setup-buildx-action@"):
            assert options.get("cache-binary") is False


def test_the_production_push_waits_for_all_checks_and_an_approval():
    """ci.yml starts on the same push, but a workflow cannot stop another one."""
    jobs = yaml.safe_load((REPO / ".github/workflows/docker-build.yml").read_text())["jobs"]
    ci = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text())
    assert set(jobs["push-to-ecr"]["needs"]) == {"checks", "build-base", "build-tools"}
    assert jobs["checks"]["uses"] == "./.github/workflows/ci.yml"
    assert "workflow_call" in ci[True]  # YAML reads the key `on` as a boolean
    assert ci["jobs"].keys() == {"lint-and-test", "python-tests", "security-scan"}
    assert [name for name, job in ci["jobs"].items() if "if" in job] == []
    # A called workflow cannot have more permissions than its caller
    for job in ci["jobs"].values():
        assert job["permissions"].items() <= jobs["checks"]["permissions"].items()
    # It only asks somebody if the environment has a required reviewer, which is a setting on GitHub
    assert jobs["push-to-ecr"]["environment"] == "production"
    # A condition with one of these functions would run the job after a failure
    assert not re.search(r"\b(always|failure|cancelled)\(", jobs["push-to-ecr"]["if"])


def test_runs_that_publish_images_wait_for_each_other():
    """They all move the tag `latest`, so an older run must not finish after a newer one."""
    workflow = yaml.safe_load((REPO / ".github/workflows/docker-build.yml").read_text())
    # For the whole workflow: with only its last job in the group, an older run that builds
    # slowly could still get there last
    concurrency = workflow.get("concurrency", {})
    assert "github.ref" in concurrency.get("group", "")
    assert concurrency["cancel-in-progress"] is False


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_every_manual_input_has_an_effect(path):
    triggers = yaml.safe_load(path.read_text())[True]  # YAML reads the key `on` as a boolean
    inputs = (triggers.get("workflow_dispatch") or {}).get("inputs", {})
    assert [name for name in inputs if f"inputs.{name}" not in path.read_text()] == []


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_every_job_output_is_used(path):
    jobs = yaml.safe_load(path.read_text())["jobs"]
    outputs = [f"needs.{name}.outputs.{output}" for name, job in jobs.items() for output in job.get("outputs", {})]
    assert [output for output in outputs if output not in path.read_text()] == []


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_no_step_hides_a_failure(path):
    workflow = yaml.safe_load(path.read_text())
    for job in workflow["jobs"].values():
        assert "continue-on-error" not in job
        for step in job.get("steps", []):
            command = re.sub(r'"[^"]*"', "", step.get("run", ""))
            assert not re.search(r"\|\||set \+e|;\s*(true|exit 0)\b", command), command
            if "|" in command:
                # Actions only set pipefail if a step names bash as its shell
                assert step.get("shell") == "bash", command
            if "continue-on-error" in step:
                assert command == "bun audit"


def test_ci_runs_the_tests_of_every_package():
    jobs = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text())["jobs"]
    steps = [step for job in jobs.values() for step in job["steps"]]
    assert {"name": "Test", "run": "bun run test"} in steps
    assert {"name": "Lint", "run": "bun run lint"} in steps
    python = jobs["python-tests"]
    assert python["defaults"]["run"]["working-directory"] == "packages/lambda-py"
    commands = [step.get("run") for step in python["steps"]]
    assert "python -m pip install -r requirements-dev.txt" in commands
    assert "python -m pytest tests/" in commands

    # `bun run test` skips a package without a test script
    for tests in REPO.glob("packages/*/test"):
        scripts = json.loads((tests.parent / "package.json").read_text())["scripts"]
        assert scripts.get("test") == "bun test", tests
