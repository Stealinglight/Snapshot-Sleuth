"""Directory entries chosen by an attacker must not stop a scan."""

import inspect
import json
import os
import shutil
import stat
import sys
import time
from pathlib import Path
import types

import pytest

from test_evidence_miner import damage, make_socket

from conftest import MARKER


@pytest.fixture
def low_recursion_limit():
    """macOS paths are too short to reach the real limit, so bring it closer."""
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(len(inspect.stack()) + 200)
    yield
    sys.setrecursionlimit(limit)


def test_deeply_nested_directories_do_not_abort_the_scan(yara_scan, disk, low_recursion_limit):
    (disk / "implant.sh").write_bytes(MARKER)
    deepest = disk
    for _ in range(300):
        deepest = deepest / "a"
        deepest.mkdir()
    (deepest / "deep.sh").write_bytes(MARKER)
    result = yara_scan()
    assert result.status == "success"
    assert len(result.findings) == 2


def test_a_timestamp_out_of_range_does_not_abort_the_walk(make_tool):
    reader = make_tool("yara")[0].reader
    stat = types.SimpleNamespace(
        st_size=1, st_mode=0o100644, st_uid=0, st_gid=0, st_ino=1, st_rdev=0, st_nlink=1,
        st_atime=0, st_mtime=1e14, st_ctime=0,
    )
    entry = reader._path_to_entry(types.SimpleNamespace(name="x", lstat=lambda: stat), "/")
    assert entry.mtime is None
    assert entry.is_file


def test_an_unreadable_directory_is_reported(yara_scan, disk):
    (disk / "implant.sh").write_bytes(MARKER)
    locked = disk / "locked"
    locked.mkdir(mode=0)
    try:
        result = yara_scan()
    finally:
        locked.chmod(0o700)
    assert len(result.findings) == 1
    assert result.status == "partial"
    assert result.errors_count == 1


@pytest.mark.parametrize("name", [".git", "run", "node_modules"])
def test_no_directory_name_is_a_hiding_place(yara_scan, disk, name):
    (disk / name).mkdir()
    (disk / name / "implant.sh").write_bytes(MARKER)
    assert len(yara_scan().findings) == 1


def test_names_that_are_not_utf8_can_be_reported(make_tool):
    _, module = make_tool("yara")
    ids = {module.create_finding_id("yara", "rule", f"/tmp/{name}") for name in ("\udcff", "\udcfe")}
    assert len(ids) == 2


def test_walk_stops_at_the_requested_depth(make_tool, disk):
    os.makedirs(disk / "a" / "b" / "c")
    reader = make_tool("yara")[0].reader
    assert [path for path, _, _ in reader.walk("/", max_depth=1)] == ["/", "/a"]


@pytest.mark.parametrize(
    "path",
    [
        "etc/ssh/sshd_config.d/x.conf",
        "etc",
        "root/.login",
        "root/.logout",
        "home/a/.aws/credentials",
        "home/a/.boto",
        "usr/lib/passwd",
        "var/lib/extrausers/passwd",
        "usr/share/systemd/user/x.service",
        "usr/local/share/systemd/user/x.service",
        "usr/lib/userdb/x.user",
        "usr/local/lib/userdb/x.user",
        "var/lib/systemd/home/x.identity",
        "var/spool/cron/a",
        "usr/lib/systemd/system/x.service",
        "home/a/.ssh/authorized_keys",
        "home/a/.ssh",
        "usr/etc/ssh/sshd_config",
        "usr/local/etc/sudoers",
        "var/spool/at/a0001",
        "home/a/.config/systemd/user/x.service",
        "var/log/auth.log",
        "var/log/journal/0123/system.journal",
        "root/.bash_history",
        "home/a/.zshrc",
        "home/a/.cshrc",
        "home/a/.ash_history",
        "home/a/.config/fish/config.fish",
        "home/a/.local/share/systemd/user/x.service",
        "usr/lib/pam.d/sshd",
        "usr/lib/udev/rules.d/x.rules",
        "usr/lib/tmpfiles.d/x.conf",
        "usr/lib/sysctl.d/x.conf",
        "usr/lib/modprobe.d/x.conf",
        "lib/modprobe.d/x.conf",
        "usr/lib/modules-load.d/x.conf",
        "usr/local/lib/tmpfiles.d/x.conf",
        "usr/local/lib/sysctl.d/x.conf",
        "usr/local/lib/udev/rules.d/x.rules",
        "usr/local/lib/modprobe.d/x.conf",
        "usr/local/lib/modules-load.d/x.conf",
        "home/a/.pam_environment",
        "root/.k5login",
        "usr/share/containers/systemd/x.container",
        "home/a/.config/containers/systemd/x.container",
        "usr/lib/environment.d/x.conf",
        "home/a/.config/environment.d/x.conf",
        "home/a/.config/autostart/x.desktop",
        "usr/lib/binfmt.d/x.conf",
        "usr/lib/sysusers.d/x.conf",
        "usr/local/lib/sysusers.d/x.conf",
        "usr/lib/credstore/ssh.authorized_keys.root",
        "usr/lib/NetworkManager/dispatcher.d/x",
        "usr/lib/kernel/install.d/x.install",
        "usr/share/polkit-1/rules.d/x.rules",
        "usr/local/share/dbus-1/system-services/x.service",
    ],
)
def test_a_pipe_in_place_of_settings_is_reported(yara_scan, disk, path, aws):
    (disk / "implant.sh").write_bytes(MARKER)
    (disk / path).parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(disk / path)
    result = yara_scan()
    assert (result.status, result.errors_count, len(result.findings)) == ("partial", 1, 1)
    listed = json.loads(aws.uploads["cases/case-1/yara/raw/not_scanned.json"])
    assert listed == [{"file": f"/{path}", "reason": "Not a regular file"}]


@pytest.mark.parametrize("path", ["dev/initctl", "var/spool/postfix/public/pickup", "etcetera/x", "home/a/.sshx"])
def test_a_pipe_of_an_ordinary_program_is_only_counted(yara_scan, disk, path):
    (disk / "clean").write_bytes(b"clean")
    (disk / path).parent.mkdir(parents=True)
    os.mkfifo(disk / path)
    result = yara_scan()
    assert (result.status, result.metadata["special_files"]) == ("success", 1)


@pytest.mark.parametrize(
    "path",
    [
        "home/a/.ssh/agent/s.Ab12.sshd.Cd34",  # OpenSSH 10.1 and later
        "home/a/.ssh/cm-git@github.com:22",  # A common ControlPath
        "var/log/lxd/vm1/qemu.monitor",  # Of a virtual machine
    ],
)
def test_a_socket_of_ssh_is_only_counted(yara_scan, disk, path):
    (disk / path).parent.mkdir(parents=True)
    (disk / "file").write_text("x")
    make_socket(disk / path)
    result = yara_scan()
    assert (result.status, result.metadata["special_files"]) == ("success", 1)


@pytest.mark.parametrize("name", [".ssh", ".ssh/authorized_keys", ".ssh/config", ".ssh/id_ed25519_sk", ".ssh/rc"])
def test_a_socket_in_place_of_what_ssh_reads_is_reported(yara_scan, disk, name):
    (disk / "home/a" / name).parent.mkdir(parents=True)
    (disk / "file").write_text("x")
    make_socket(disk / "home/a" / name)
    assert yara_scan().status == "partial"


@pytest.mark.parametrize(
    "path, status",
    [("var/lib/docker/overlay2/0a/diff/root/.ssh/id_rsa", "success"), ("root/.ssh/id_rsa", "partial")],
)
def test_a_file_that_a_container_layer_removed_is_only_counted(yara_scan, disk, monkeypatch, path, status):
    # overlayfs marks it with a character device, which only root can create
    (disk / path).parent.mkdir(parents=True)
    (disk / "file").write_text("x")
    os.mkfifo(disk / path)
    monkeypatch.setattr(stat, "S_ISCHR", lambda mode: stat.S_IFMT(mode) == stat.S_IFIFO)
    assert yara_scan().status == status


def test_only_the_device_0_marks_a_removed_file(make_tool, disk, monkeypatch):
    # Programs in a container may be able to make others, such as a copy of /dev/null
    path = "var/lib/docker/overlay2/0a/diff/root/.bash_history"
    (disk / path).parent.mkdir(parents=True)
    os.mkfifo(disk / path)
    reader = make_tool("yara")[0].reader
    monkeypatch.setattr(stat, "S_ISCHR", lambda mode: stat.S_IFMT(mode) == stat.S_IFIFO)
    assert reader.stat(f"/{path}").special_type == "removal_mark"
    lstat = Path.lstat

    def with_a_device_number(self):
        values = lstat(self)
        return os.stat_result(tuple(values), {"st_rdev": 259})

    monkeypatch.setattr(Path, "lstat", with_a_device_number)
    reader.files_to_scan(float("inf"))
    assert [path for path, _ in reader.walk_errors] == [f"/{path}"]


@pytest.mark.parametrize("kind", ["directory", "file", "etc", "chain", ".ssh", "through /run", "link below", "/var", ".config", ".local", "fish"])
def test_a_link_to_a_pipe_in_place_of_settings_is_reported(yara_scan, disk, aws, kind):
    for directory in ("etc/pam.d", "opt/p", "data", "home/a"):
        (disk / directory).mkdir(parents=True)
    (disk / "file").write_text("x")
    pipe = "/opt/p/sshd"
    if kind == "file":
        (disk / "etc/pam.d/sshd").symlink_to(pipe)
    elif kind == ".ssh":
        (disk / "home/a/.ssh").symlink_to("/opt/p")
    elif kind == "through /run":
        (disk / "run").mkdir()
        (disk / "etc/pam.d/sshd").symlink_to("/run/../opt/p/sshd")
    elif kind == "link below":
        (disk / "etc/pam.d").rmdir()
        (disk / "etc/pam.d").symlink_to("/data")
        (disk / "data/sshd").symlink_to("/opt/p/sshd")
    elif kind in (".config", ".local"):
        pipe = "/opt/p/systemd/user/x.service" if kind == ".config" else "/opt/p/share/systemd/user/x.service"
        (disk / pipe[1:]).parent.mkdir(parents=True)
        (disk / "home/a" / kind).symlink_to("/opt/p")
    elif kind == "fish":
        pipe = "/opt/p/fish/config.fish"
        (disk / "opt/p/fish").mkdir()
        (disk / "home/a/.config").symlink_to("/opt/p")
    elif kind == "/var":
        pipe = "/data/log/auth.log"
        (disk / "data/log").mkdir()
        (disk / "var").symlink_to("data")
    elif kind == "etc":
        shutil.rmtree(disk / "etc")
        (disk / "etc").symlink_to("data/etc")
        (disk / "data/etc").symlink_to("../opt/p")
    else:
        (disk / "etc/pam.d").rmdir()
        (disk / "etc/pam.d").symlink_to("/data/l" if kind == "chain" else "../opt/p")
        (disk / "data/l").symlink_to("/opt/p")
    os.mkfifo(disk / pipe[1:])
    result = yara_scan()
    assert (result.status, result.metadata["special_files"]) == ("partial", 1)
    not_scanned = json.loads(aws.uploads["cases/case-1/yara/raw/not_scanned.json"])
    assert not_scanned[-1] == {"file": pipe, "reason": "Not a regular file"}
    assert [e["file"] for e in not_scanned[:-1]] == (["/etc/pam.d/sshd"] if kind == "through /run" else [])


@pytest.mark.parametrize("link, socket, status", [
    ("var/log", "auth.log", "partial"),
    ("etc", "sudoers", "partial"),
    ("root/.ssh", "authorized_keys", "partial"),
    ("root/.ssh", "agent/s.1", "success"),
    ("etc/mysql", "mysql.sock", "success"),
])
def test_a_socket_behind_a_link_in_place_of_settings_is_reported(yara_scan, disk, link, socket, status):
    (disk / link).parent.mkdir(parents=True, exist_ok=True)
    (disk / "file").write_text("x")
    (disk / link).symlink_to("/d")
    (disk / "d" / socket).parent.mkdir(parents=True)
    make_socket(disk / "d" / socket)
    assert yara_scan().status == status


@pytest.mark.parametrize("target, status", [
    ("/run/lock/../../srv/p", "partial"),
    ("/dev/shm/../../srv/p", "partial"),
    ("../../var/run/lock/../../srv/p", "partial"),
    ("/proc/1/root/srv/p", "partial"),
    ("/data/link", "partial"),
    ("//run/lock/../../srv/p", "partial"),
    ("./../../run/lock/../../srv/p", "partial"),
    ("/usr/../run/lock/../../srv/p", "partial"),
    ("/memory/lock/../../srv/p", "partial"),
    ("/proc/1/task/1/root/srv/p", "partial"),
    ("/proc/1/fd/7/srv/p", "partial"),
    ("/dev/fd/7/srv/p", "partial"),
    ("/process/root/srv/p", "partial"),
    ("/proc/1/root", "partial"),
    ("/vol/d/../../srv/p", "partial"),
    ("/vol/x", "success"),
    ("/proc/self/fd/0", "success"),
    ("../../proc/self/mounts", "success"),
    ("/run/systemd/resolve/stub-resolv.conf", "success"),
    ("../../srv/run/a/../x", "success"),
])
def test_a_link_that_leaves_a_directory_in_memory_is_reported(yara_scan, disk, aws, target, status):
    # The disk does not have that directory, so where the link leads cannot be followed
    for directory in ("etc/cron.d", "srv/run/a", "data", "run", "proc", "usr"):
        (disk / directory).mkdir(parents=True)
    (disk / "memory").symlink_to("run")
    (disk / "process").symlink_to("/proc/1")
    (disk / "file").write_text("x")
    os.mkfifo(disk / "srv/p")
    (disk / "data/link").symlink_to("/proc/1/root/srv/p" if target == "/data/link" else "/file")
    (disk / "etc/cron.d/x").symlink_to(target)
    assert yara_scan().status == status


@pytest.mark.parametrize("link, target", [("etc/profile.d", "/"), ("etc/cron.d", ".."), ("home/a/.ssh", "/data/../")])
def test_a_link_to_the_root_directory_in_place_of_settings_does_not_hide_a_pipe(yara_scan, disk, link, target):
    for directory in ("etc", "data", "home/a"):
        (disk / directory).mkdir(parents=True)
    (disk / "file").write_text("x")
    (disk / link).symlink_to(target)
    os.mkfifo(disk / "data/p")
    assert yara_scan().status == "success"
    os.mkfifo(disk / "x.sh")
    assert yara_scan().status == "partial"


@pytest.mark.parametrize("links, pipe", [
    ({"etc/cron.d": "/", "x": "/srv/p"}, "srv/p"),
    ({"etc/cron.d": "/", "x": "/y", "y": "srv/p"}, "srv/p"),
    ({"root/.ssh": "/", "authorized_keys": "/srv/p"}, "srv/p"),
    ({"etc/profile.d": "/", "x.sh": "/proc/1/root/srv/p"}, "srv/p"),
    ({"etc/systemd": "/"}, "system/x.service"),
    ({"etc/systemd": "/", "system": "srv/units"}, "srv/units/x.service"),
    ({"etc": "/"}, "cron.d/x"),
    ({"var/log": "/"}, "audit/audit.log"),
    ({"home/a/.config": "/"}, "systemd/user/x.service"),
    ({"home/a/.config/systemd": "/"}, "user/x.service"),
    ({"home/a/.config/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"home/a/.local/share/systemd": "/"}, "user/x.service"),
    ({"home/a/.local/share/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"home/a/.config/fish": "/"}, "conf.d/x.fish"),
    ({"etc/ssh": "/"}, "sshd_config.d/x.conf"),
    ({"etc/systemd/system": "/"}, "ssh.service.d/x.conf"),
    ({"etc/systemd/user": "/"}, "x.wants/x.service"),
    ({"usr/lib/systemd/system": "/"}, "ssh.service.d/x.conf"),
    ({"usr/local/share/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"etc/xdg": "/"}, "systemd/user/x.service"),
    ({"etc/xdg/systemd": "/"}, "user/x.service"),
    ({"etc/xdg/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"etc/udev": "/"}, "rules.d/x.rules"),
    ({"etc/security": "/"}, "limits.d/x.conf"),
    ({"etc/rc.d": "/"}, "init.d/x"),
    ({"etc/apt": "/"}, "apt.conf.d/x"),
    ({"etc/X11": "/"}, "Xsession.d/x"),
    ({"etc/NetworkManager": "/"}, "dispatcher.d/x"),
    ({"var/log/journal": "/"}, "0123/system.journal"),
    ({"home/a/.config/containers": "/"}, "systemd/x.container"),
    ({"home/a/.config": "/"}, "containers/systemd/x.container"),
    ({"home/a/.config": "/srv/s", "srv/s/containers": "/"}, "systemd/x.container"),
    ({"etc/network": "/"}, "if-up.d/x"),
    ({"etc/polkit-1": "/"}, "rules.d/x.rules"),
    ({"etc/audit": "/"}, "rules.d/x.rules"),
    ({"etc/kernel": "/"}, "postinst.d/x"),
    ({"etc/ppp": "/"}, "ip-up.d/x"),
    ({"etc/fish": "/"}, "conf.d/x.fish"),
    ({"etc/dhcp": "/"}, "dhclient-exit-hooks.d/x"),
    ({"etc/systemd/system.control": "/"}, "x.service.d/x.conf"),
    ({"etc/systemd/system.attached": "/"}, "x.service.d/x.conf"),
    # The link to the root directory is behind another
    ({"etc/systemd": "/srv/s", "srv/s/system": "/"}, "ssh.service.d/x.conf"),
    ({"etc": "/srv/e", "srv/e/ssh": "/"}, "sshd_config.d/x.conf"),
    ({"etc": "/srv/e", "srv/e/systemd": "/"}, "system/x.service"),
    ({"var": "/srv/v", "srv/v/log/journal": "/"}, "0123/system.journal"),
    ({"home/a/.config/systemd": "/srv/s", "srv/s/user": "/"}, "x.service.d/x.conf"),
    ({"home/a/.config": "/srv/s", "srv/s/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"home/a/.local": "/srv/s", "srv/s/share/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"home/a/.local/share": "/srv/s", "srv/s/systemd/user": "/"}, "x.service.d/x.conf"),
    ({"home/a/.local/share/systemd": "/srv/s", "srv/s/user": "/"}, "x.service.d/x.conf"),
], ids=lambda value: str(value))
def test_a_pipe_behind_a_link_to_the_root_directory_is_reported(yara_scan, disk, links, pipe):
    for path in (*links, pipe):
        (disk / path).parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(disk / pipe)
    (disk / "x.sh.txt").write_text("x")
    for link, target in links.items():
        (disk / link).symlink_to(target)
    result = yara_scan()
    assert (result.status, result.metadata["special_files"]) == ("partial", 1)


@pytest.mark.parametrize("link", ["etc/cron.d/x", "etc/cron.d", "home/a/.ssh"])
def test_a_damaged_link_is_reported(yara_scan, disk, aws, monkeypatch, link):
    (disk / link).parent.mkdir(parents=True)
    (disk / "file").write_text("x")
    (disk / "opt").mkdir()
    os.mkfifo(disk / "opt/p")
    (disk / link).symlink_to("/opt/p" if link.endswith("/x") else "/opt")
    damage(monkeypatch, disk / link)
    result = yara_scan()
    monkeypatch.undo()
    assert result.status == "partial"
    listed = json.loads(aws.uploads["cases/case-1/yara/raw/not_scanned.json"])
    assert [e["file"] for e in listed] == [f"/{link}"]


def test_an_ordinary_link_to_the_root_directory_does_not_make_all_of_it_settings(yara_scan, disk):
    for directory in ("etc", "usr/lib", "srv", "run"):
        (disk / directory).mkdir(parents=True)
    (disk / "etc/root").symlink_to("/")
    (disk / "lib").symlink_to("usr/lib")
    (disk / "usr/lib/x").symlink_to("/proc/1/root/x")
    (disk / "file").write_text("x")
    os.mkfifo(disk / "srv/p")
    os.mkfifo(disk / "usr/lib/p")
    assert yara_scan().status == "success"


@pytest.mark.parametrize("order", [1, -1])
def test_the_order_of_links_does_not_hide_a_socket(make_tool, disk, order):
    links = ["/var/log/x/.ssh", "/root/.ssh"][::order]
    for link in links:
        (disk / link[1:]).parent.mkdir(parents=True)
        (disk / link[1:]).symlink_to("/d")
    (disk / "d").mkdir()
    reader = make_tool("yara")[0].reader
    reader.check_special_files({"/d/authorized_keys": "socket"}, links, float("inf"))
    assert [path for path, _ in reader.walk_errors] == ["/d/authorized_keys"]


def test_the_order_of_a_directory_does_not_hide_a_link_to_a_pipe(make_tool, disk):
    # On ext4 and XFS, the order of a directory is arbitrary
    links = ["/srv/b/c", "/srv/b/d", "/srv/b/e", "/srv/a/x", "/etc/cron.d"]
    for link in links:
        (disk / link[1:]).parent.mkdir(parents=True, exist_ok=True)
        target = {"/etc/cron.d": "/srv/a", "/srv/a/x": "/opt/p"}.get(link, "/file")
        (disk / link[1:]).symlink_to(target)
    (disk / "opt").mkdir()
    os.mkfifo(disk / "opt/p")
    reader = make_tool("yara")[0].reader
    reader.check_special_files({"/opt/p": "pipe"}, links, float("inf"))
    assert [path for path, _ in reader.walk_errors] == ["/opt/p"]


def test_links_in_place_of_settings_are_not_followed_after_the_deadline(make_tool, disk, monkeypatch):
    # Each can lead through many others, so that following a million of them takes hours
    (disk / "etc").mkdir()
    for number in range(9):
        (disk / "etc" / str(number)).symlink_to("/x")
    os.mkfifo(disk / "x")
    reader = make_tool("yara")[0].reader
    walk, follow = reader.walk, reader._follow
    clock = [0]
    followed = []

    def walk_until_the_deadline(path):
        yield from walk(path)
        clock[0] = 2

    reader.walk = walk_until_the_deadline
    reader._follow = lambda path, *args: followed.append(path) or follow(path, *args)
    monkeypatch.setattr(sys.modules[type(reader).__module__].time, "monotonic", lambda: clock[0])
    reader.files_to_scan(deadline=1)
    assert not any(path.startswith("/etc/") for path in followed)
    assert ["time limit" in reason for _, reason in reader.walk_errors] == [True]


def test_links_in_the_root_directory_are_not_followed_after_the_deadline(make_tool, disk, monkeypatch):
    (disk / "etc").mkdir()
    (disk / "etc/cron.d").symlink_to("/")
    for number in range(9):
        (disk / str(number)).symlink_to("/x")
    os.mkfifo(disk / "x")
    reader = make_tool("yara")[0].reader
    is_directory = reader.is_directory
    clock = [0]
    followed = []

    def follow_until_the_deadline(path):
        followed.append(path)
        clock[0] = 2
        return is_directory(path)

    reader.is_directory = follow_until_the_deadline
    monkeypatch.setattr(sys.modules[type(reader).__module__].time, "monotonic", lambda: clock[0])
    reader.check_special_files({"/x": "pipe"}, ["/etc/cron.d", *(f"/{n}" for n in range(9))], deadline=1)
    assert len(followed) == 1
    assert ["time limit" in reason for _, reason in reader.walk_errors] == [True]


@pytest.mark.parametrize("link", ["etc/x{}", "home/{}/.ssh"])
def test_many_links_to_many_sockets_do_not_take_long(make_tool, disk, link):
    # Hard links to one socket cost an attacker nothing
    (disk / "d").mkdir()
    make_socket(disk / "d/0")
    for number in range(4000):
        path = disk / link.format(number)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to("/d")
        if number:
            os.link(disk / "d/0", disk / "d" / str(number))
    reader = make_tool("yara")[0].reader
    started = time.monotonic()
    reader.files_to_scan(float("inf"))
    assert reader.special_files == 4000
    assert time.monotonic() - started < 1


def test_a_long_chain_of_links_does_not_take_the_time_of_the_scan(yara_scan, disk, monkeypatch):
    # Each link is found only after the one before it
    (disk / "etc").mkdir()
    (disk / "etc/a").symlink_to("/srv/0")
    for number in range(6000):
        (disk / f"srv/{number}").mkdir(parents=True)
        (disk / f"srv/{number}/a").symlink_to(f"/srv/{number + 1}")
    os.mkfifo(disk / "p")
    started = time.monotonic()
    assert yara_scan().status == "success"
    assert time.monotonic() - started < 3


def test_following_links_leaves_time_to_scan(make_tool, disk, monkeypatch):
    (disk / "etc").mkdir()
    (disk / "etc/a").symlink_to("/x")
    os.mkfifo(disk / "p")
    reader = make_tool("yara")[0].reader
    deadlines = []
    monkeypatch.setattr(reader, "check_special_files", lambda special, links, deadline: deadlines.append(deadline))
    now = time.monotonic()
    for deadline in (now + 100, now + 10_000, float("inf")):
        reader.files_to_scan(deadline)
    assert [round(deadline - now, -1) for deadline in deadlines] == [50, 300, 300]


def test_special_files_are_not_checked_after_the_deadline(make_tool, disk):
    os.mkfifo(disk / "x")
    reader = make_tool("yara")[0].reader
    reader.files_to_scan(deadline=float("-inf"))
    assert len(reader.walk_errors) == 1
    reader._follow_settings = lambda links, deadline: {}
    reader.walk_errors.clear()
    reader.check_special_files({"/x": "pipe", "/y": "pipe"}, [], deadline=float("-inf"))
    assert ["time limit" in reason for _, reason in reader.walk_errors] == [True]


def test_the_links_of_ordinary_settings_are_not_an_error(yara_scan, disk):
    for directory in ("etc/systemd/system", "dev", "opt", "run/systemd", "usr/share/zoneinfo"):
        (disk / directory).mkdir(parents=True)
    (disk / "file").write_text("x")
    os.mkfifo(disk / "dev/null")
    os.mkfifo(disk / "run/systemd/x")
    os.mkfifo(disk / "opt/pipe")
    (disk / "home/a/.ssh").mkdir(parents=True)
    make_socket(disk / "opt/agent")
    (disk / "home/a/.ssh/auth_sock").symlink_to("/opt/agent")
    (disk / "var/lib/mysql").mkdir(parents=True)
    make_socket(disk / "var/lib/mysql/mysql.sock")
    (disk / "etc/mysql").symlink_to("/var/lib/mysql")
    (disk / "etc/systemd/system/x.service").symlink_to("/dev/null")
    (disk / "etc/resolv.conf").symlink_to("../run/systemd/x")
    (disk / "etc/mtab").symlink_to("/proc/self/mounts")
    (disk / "etc/localtime").symlink_to("/usr/share/zoneinfo/UTC")
    (disk / "etc/loop").symlink_to("loop")
    (disk / "etc/root").symlink_to("/")
    assert yara_scan().status == "success"
