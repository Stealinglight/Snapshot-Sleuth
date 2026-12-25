"""The images must build from known parts: an existing base image and exact Python packages."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

LAMBDA_PY = Path(__file__).parents[1]
REPO = LAMBDA_PY.parents[1]
TOOLS = ["yara", "clamav", "evidence-miner", "log2timeline"]
# What each tool runs, apart from its Python packages
PROGRAMS = {
    "yara": [],
    "clamav": ["clamd", "clamscan"],
    "evidence-miner": ["last"],
    "log2timeline": ["log2timeline", "psort"],
}
IMAGES = {
    "forensics-base/Dockerfile": "forensics-base/requirements.txt",
    **{f"{tool}-tool/Dockerfile": f"{tool}-tool/requirements.txt" for tool in TOOLS},
}


def pins(requirements):
    """The lines of a requirements file without comments, split at `==`."""
    lines = [line.split("#")[0].strip() for line in (LAMBDA_PY / requirements).read_text().splitlines()]
    return [line.partition("==")[::2] for line in lines if line]


def instructions(dockerfile):
    """The instructions of a Dockerfile, without comments and each on one line."""
    lines = [line for line in (LAMBDA_PY / dockerfile).read_text().splitlines() if not line.strip().startswith("#")]
    return "\n".join(lines).replace("\\\n", " ").splitlines()


def run_build_script(tmp_path, *args, **variables):
    """Run the build script with a `docker` that only records its arguments."""
    log = tmp_path / "docker.log"
    docker = tmp_path / "docker"
    docker.write_text(f'#!/bin/bash\necho "$*" >> "{log}"\n')
    docker.chmod(0o755)
    subprocess.run(
        ["bash", str(REPO / "scripts/build-forensics-images.sh"), "--account", "111111111111", *args],
        check=True,
        capture_output=True,
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}", **variables},
    )
    return log.read_text().splitlines()


@pytest.mark.parametrize("tool", TOOLS)
def test_dockerfile_takes_its_base_image_as_an_argument(tool):
    lines = (LAMBDA_PY / f"{tool}-tool" / "Dockerfile").read_text().splitlines()
    instructions = [line for line in lines if line and not line.startswith("#")]
    assert instructions[:2] == ["ARG BASE_IMAGE=forensics-base:latest", "FROM ${BASE_IMAGE}"]


@pytest.mark.parametrize("tool", TOOLS)
def test_build_script_builds_the_base_first_and_passes_it_on(tool, tmp_path):
    builds = [c for c in run_build_script(tmp_path, "--tool", tool, "--tag", "v1") if c.startswith("build ")]
    assert "--tag snapshot-sleuth/forensics-base:v1" in builds[0]
    assert "--build-arg BASE_IMAGE=snapshot-sleuth/forensics-base:v1" in builds[1]


def test_build_script_pushes_to_the_repositories_of_the_project_that_was_deployed(tmp_path):
    (tmp_path / "aws").symlink_to(shutil.which("true"))  # Only asked for the registry's password
    calls = run_build_script(tmp_path, "--push", PROJECT_NAME="forensics")
    registry = "111111111111.dkr.ecr.us-east-1.amazonaws.com"
    assert [c for c in calls if c.startswith("push ")] == [
        f"push {registry}/forensics/{tool}:latest" for tool in ["forensics-base", *TOOLS]
    ]


@pytest.mark.parametrize("tool", TOOLS)
def test_ecr_job_builds_from_the_base_it_just_pushed(tool):
    workflow = yaml.safe_load((REPO / ".github/workflows/docker-build.yml").read_text())
    steps = {s["name"]: s for s in workflow["jobs"]["push-to-ecr"]["steps"]}
    base_tag = steps["Build and push forensics-base"]["with"]["tags"].splitlines()[0]
    assert base_tag.endswith("forensics-base:${{ github.sha }}")
    build_args = steps[f"Build and push {tool}"]["with"].get("build-args", "")
    assert build_args.strip() == f"BASE_IMAGE={base_tag}"


@pytest.mark.parametrize("requirements", IMAGES.values())
def test_every_python_package_has_an_exact_version(requirements):
    assert [name for name, version in pins(requirements) if not re.fullmatch(r"\d+(\.\w+)+|\d{8}", version)] == []


@pytest.mark.parametrize("dockerfile", IMAGES)
def test_a_package_without_a_pin_fails_the_build(dockerfile):
    installs = [line for line in instructions(dockerfile) if "pip install" in line]
    assert len(installs) == 1
    # Without --no-deps, pip would silently pick a version for a package that is not listed
    assert "--no-deps" in installs[0]
    assert installs[0].endswith("&& pip check")


@pytest.mark.parametrize("tool", TOOLS)
def test_tool_images_keep_the_package_versions_of_the_base_image(tool):
    base = dict(pins("forensics-base/requirements.txt"))
    changed = {name for name, version in pins(f"{tool}-tool/requirements.txt") if base.get(name, version) != version}
    # Plaso's version of opensearch-py does not support urllib3 2
    assert changed == ({"urllib3"} if tool == "log2timeline" else set())


@pytest.mark.parametrize("dockerfile", IMAGES)
def test_images_do_not_download_unverified_sources(dockerfile):
    fetches = [line for line in instructions(dockerfile) if re.search(r"https?://|\b(curl|wget|git) ", line)]
    assert [line for line in fetches if "sha256sum -c" not in line] == []


@pytest.fixture
def start_image(tmp_path):
    """
    Returns start(tool): runs the CI step that starts the built image, and returns its result.

    Docker is replaced by a script that runs the same command in a copy of the image's /app
    directory, `image / "app"`, with only the programs in `image / "bin"`.
    """
    app, programs = tmp_path / "app", tmp_path / "bin"
    programs.mkdir()
    (programs / "python").write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')
    (programs / "python").chmod(0o755)
    docker = tmp_path / "docker"
    docker.write_text(
        f"""#!{shutil.which("bash")}
        [ "$1 $2 $3 $4" = "run --rm --network none" ] || exit 125
        shift 4
        command=(python {app}/entrypoint.py)
        if [ "$1" = --entrypoint ]; then command=("$2"); shift 2; fi
        shift  # the name of the image
        cd {app} && PATH={programs} exec "${{command[@]}}" "$@"
        """
    )
    docker.chmod(0o755)

    jobs = yaml.safe_load((REPO / ".github/workflows/docker-build.yml").read_text())["jobs"]
    job = jobs["build-tools"]
    matrix = {entry["tool"]: entry for entry in job["strategy"]["matrix"]["include"]}
    [step] = [step for step in job["steps"] if step["name"] == "Start the tool image once"]

    def start(tool, break_image=lambda image: None):
        shutil.copytree(LAMBDA_PY / "forensics-base/src", app / "src")
        shutil.copy(LAMBDA_PY / "forensics-base/entrypoint.py", app)
        shutil.copytree(LAMBDA_PY / f"{tool}-tool/tools", app / "tools")
        for program in PROGRAMS[tool]:
            (programs / program).write_text(f'#!/bin/sh\n[ "$1" = --version ] && echo {program} 1.0\n')
            (programs / program).chmod(0o755)
        break_image(tmp_path)
        variables = {name: re.sub(r"\$\{\{ matrix\.(\w+) \}\}", lambda m: matrix[tool][m[1]], value)
                     for name, value in step["env"].items()}
        return subprocess.run(
            ["bash", "-e", "-c", step["run"]],
            cwd=tmp_path,
            env={**variables, "PATH": f"{tmp_path}:{os.environ['PATH']}", "TOOL_NAME": tool},
            capture_output=True,
            text=True,
        )

    return start


@pytest.mark.parametrize("tool", TOOLS)
def test_ci_accepts_an_image_that_starts(tool, start_image):
    result = start_image(tool)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("missing", ["app/entrypoint.py", "app/src/heartbeat.py", "bin/python"])
def test_ci_refuses_an_image_whose_entrypoint_does_not_start(missing, start_image):
    assert start_image("yara", lambda image: (image / missing).unlink()).returncode != 0


@pytest.mark.parametrize("tool", TOOLS)
def test_ci_refuses_an_image_without_the_tool(tool, start_image):
    assert start_image(tool, lambda image: shutil.rmtree(image / "app/tools")).returncode != 0


@pytest.mark.parametrize("tool, package", [("yara", "yara"), ("clamav", "pyclamd")])
def test_ci_refuses_an_image_without_a_python_package(tool, package, start_image):
    def remove(image):
        # Found first, and fails like a package that is not installed
        (image / f"app/{package}.py").write_text(f"raise ModuleNotFoundError('{package}')")

    result = start_image(tool, remove)
    assert result.returncode != 0
    assert "ModuleNotFoundError" in result.stderr


@pytest.mark.parametrize("tool, program", [(tool, program) for tool in TOOLS for program in PROGRAMS[tool]])
def test_ci_refuses_an_image_without_a_program(tool, program, start_image):
    assert start_image(tool, lambda image: (image / "bin" / program).unlink()).returncode != 0
