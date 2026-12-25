"""
Snapshot Reader - Storage access abstraction layer

Provides a strategy pattern interface for accessing EBS snapshot data.
Implementations:
- EBSMountReader: Primary approach using mounted EBS volumes (Phase 1)
- ColdSnapReader: Fallback for small snapshots (future)
- EBSDirectReader: Direct API access (Phase 3)
"""

import errno
import hashlib
import os
import re
import stat
import time
from abc import ABC, abstractmethod
from bisect import bisect_left
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from itertools import dropwhile
from pathlib import Path
from typing import Container, Iterable, Iterator, Optional, List, BinaryIO

import structlog

logger = structlog.get_logger(__name__)


# Longest path Linux accepts, so a longer one did not work on the live host either
MAX_PATH_BYTES = 4096

# Reason given for files that were not scanned because the tool ran out of time
TIME_IS_UP = "The time limit was reached"

# Reason given for a pipe, socket or device in place of settings or logs
NOT_REGULAR = "Not a regular file"

# Seconds that hash_files() may take. Files of any size cost an attacker nothing.
HASH_TIME_LIMIT = 600

LINK_TIME_LIMIT = 300  # The same for finding the links that lead to a pipe

# Linux gives up on a path after following this many symlinks
MAX_SYMLINKS = 40

# Directories at the root that a running host keeps in memory. Its programs never saw
# what the disk has there.
IN_MEMORY = {"dev", "proc", "run", "sys"}

# Where a running host has links to directories of the disk: /proc/1/root is the root directory
LINKS_IN_MEMORY = re.compile(r"/proc/(?:.*/)?(?:root|cwd)(?:/.*)?|/(?:proc/.*|dev)/fd/[^/]+/.*", re.DOTALL)

# Links that every ordinary system has into those directories
USUAL_LINKS_INTO_MEMORY = {"/var/run", "/var/lock"}

# Where a host has its settings, jobs, services and logs. Pipes, sockets and devices are
# ordinary in other places, but not in these.
SETTINGS_DIRECTORIES = (
    "/etc/",
    "/usr/etc/",
    "/usr/local/etc/",
    "/usr/lib/systemd/",
    "/usr/local/lib/systemd/",
    "/lib/systemd/",
    "/usr/lib/pam.d/",
    "/usr/lib/modprobe.d/",
    "/usr/local/lib/modprobe.d/",
    "/lib/modprobe.d/",
    "/usr/lib/modules-load.d/",
    "/usr/local/lib/modules-load.d/",
    "/usr/lib/sysctl.d/",
    "/usr/local/lib/sysctl.d/",
    "/usr/lib/tmpfiles.d/",
    "/usr/local/lib/tmpfiles.d/",
    "/usr/lib/udev/rules.d/",
    "/usr/local/lib/udev/rules.d/",
    "/lib/udev/rules.d/",
    "/usr/share/systemd/",
    "/usr/local/share/systemd/",
    *(
        f"{directory}/{name}/"
        for directory in ("/usr/lib", "/usr/local/lib")
        for name in ("binfmt.d", "credstore", "credstore.encrypted", "environment.d", "kernel", "NetworkManager", "sysusers.d")
    ),
    *(
        f"{directory}/{name}/"
        for directory in ("/usr/share", "/usr/local/share") for name in ("containers/systemd", "dbus-1", "polkit-1")
    ),
    "/usr/lib/passwd/",
    "/usr/lib/userdb/",
    "/usr/local/lib/userdb/",
    "/var/lib/extrausers/",
    "/var/lib/systemd/home/",
    "/var/log/",
    "/var/spool/at/",
    "/var/spool/atjobs/",
    "/var/spool/cron/",
)
# The same below any home
SETTINGS_IN_HOMES = re.compile(
    r"/\.(?:ssh|aws|boto|config/(?:autostart|containers|environment\.d|fish|systemd)|local/share/systemd|(?:\w+_)?history"
    r"|bashrc|bash_(?:login|logout|profile)|t?cshrc|k5login|kshrc|log(?:in|out)|pam_environment|profile|zlogin|zlogout|zprofile|zshenv|zshrc)/"
)
# Those that have directories with further settings. A link in place of any other, such as
# /etc/cron.d, puts only the files directly in its target there.
WITH_SUBDIRECTORIES = {directory.rstrip("/") for directory in SETTINGS_DIRECTORIES}
WITH_SUBDIRECTORIES.update(
    f"{directory}/{name}"
    for directory in ("/etc/systemd", "/etc/xdg/systemd", *WITH_SUBDIRECTORIES)
    if directory.endswith("/systemd") for name in ("system", "user")
)
WITH_SUBDIRECTORIES.update(
    f"/etc/{name}" for name in (
        "NetworkManager",
        "X11",
        "apparmor.d",
        "apt",
        "audit",
        "cloud",
        "containers",
        "dbus-1",
        "dhcp",
        "docker",
        "fish",
        "initramfs-tools",
        "kernel",
        "network",
        "networkd-dispatcher",
        "openvpn",
        "polkit-1",
        "ppp",
        "rc.d",
        "security",
        "selinux",
        "ssh",
        "sssd",
        "systemd",
        "systemd/system.attached",
        "systemd/system.control",
        "udev",
        "xdg",
        "xdg/systemd",
        "zsh",
    )
)
WITH_SUBDIRECTORIES.add("/var/log/journal")
WITH_SUBDIRECTORIES_IN_HOMES = (
    "/.config/containers",
    "/.config/containers/systemd",
    "/.config/fish",
    "/.config/systemd",
    "/.config/systemd/user",
    "/.local/share/systemd",
    "/.local/share/systemd/user",
)
# Links that can lead to such a directory by their own name, and what follows it
LINKS_TO_SETTINGS = (
    ("/.config", "autostart"),
    ("/.config", "containers"),
    ("/.config", "containers/systemd"),
    ("/.config", "environment.d"),
    ("/.config", "fish"),
    ("/.config", "systemd"),
    ("/.config", "systemd/user"),
    ("/.config/containers", "systemd"),
    ("/.config/systemd", "user"),
    ("/.local", "share/systemd"),
    ("/.local", "share/systemd/user"),
    ("/.local/share", "systemd"),
    ("/.local/share", "systemd/user"),
    ("/.local/share/systemd", "user"),
)

# What ssh and sshd read below a home. Sockets with other names are ordinary there: those of
# agents and shared connections. No program can read settings from one.
SSH_FILES = re.compile(r"\.ssh|authorized_keys2?|config|environment|id_\w+(?:-cert)?(?:\.pub)?|known_hosts2?|rc")
# Where container engines keep the layers of images. A device there marks a removed file.
CONTAINER_LAYER = re.compile(r"/(?:diff|fs)/")


def replaces_settings(path: str, special_type: str) -> bool:
    """
    Whether a pipe, socket or device is in place of settings, SSH keys, logs or a directory of them.

    Args:
        path: Path within the snapshot
        special_type: As in FileEntry.special_type
    """
    if f"{path}/".startswith(SETTINGS_DIRECTORIES):
        # Programs have sockets in directories below /var/log, but no logs of the system
        is_log = os.path.dirname(path) == "/var/log" or path.startswith(("/var/log/audit/", "/var/log/journal/"))
        return special_type != "socket" or is_log or not path.startswith("/var/log/")
    in_home = SETTINGS_IN_HOMES.search(f"{path}/")
    if not in_home:
        return False
    if special_type == "socket" and in_home[0] == "/.ssh/":
        return SSH_FILES.fullmatch(os.path.basename(path)) is not None
    return not (special_type == "removal_mark" and CONTAINER_LAYER.search(path, 0, in_home.start() + 1))


class SymlinkLoopError(OSError):
    """A path on the evidence disk follows too many symlinks."""

    def __init__(self, path: str):
        super().__init__(errno.ELOOP, os.strerror(errno.ELOOP), path)


def _check_length(path: str) -> None:
    """Refuse a path that is too long for Linux."""
    if len(os.fsencode(path)) > MAX_PATH_BYTES:
        raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG))


def _is_at_or_below(path: str, directories: Container[str]) -> bool:
    """Whether a path is one of the directories or inside of one."""
    while path not in directories:
        path = path.rpartition("/")[0]
        if not path:
            return False
    return True


def _links_to_directories(linked: dict[str, List[str]]) -> dict[str, List[str]]:
    """
    Return where the links in place of ~/.ssh or a whole directory of settings lead, with these links.

    All homes count as /root, since their names do not matter. Many links and many sockets would
    otherwise take very long.
    """
    directories = {}
    for target, links in linked.items():
        found = WITH_SUBDIRECTORIES.intersection(links)
        for name in ("/.ssh", *WITH_SUBDIRECTORIES_IN_HOMES):
            if any(link.endswith(name) for link in links):
                found.add(f"/root{name}")
        if found:
            directories[target] = sorted(found)
    return directories


def _names_in_settings(path: str, directories: dict[str, List[str]]) -> List[str]:
    """Return the names that a path has through the links of _links_to_directories()."""
    names = []
    directory = os.path.dirname(path)
    while directory != "/":
        names.extend(link + path[len(directory):] for link in directories.get(directory, ()))
        directory = os.path.dirname(directory)
    for link in directories.get("/", ()):
        if not link.endswith("/.ssh") or os.path.dirname(path) == "/":
            names.append(link + path)
    return names


def _to_datetime(timestamp: float) -> Optional[datetime]:
    """Convert a file timestamp, or return None for one that datetime cannot hold."""
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


class ReaderType(Enum):
    """Available snapshot reader implementations."""
    EBS_MOUNT = "ebs_mount"
    COLDSNAP = "coldsnap"
    EBS_DIRECT = "ebs_direct"


@dataclass
class AccessConfig:
    """Configuration for snapshot access."""
    snapshot_id: str
    region: str = "us-east-1"
    mount_path: str = "/mnt/evidence"
    read_only: bool = True
    timeout_seconds: int = 300
    # EBS Direct API specific (future)
    block_size: int = 512 * 1024  # 512KB blocks
    max_concurrent_reads: int = 10


@dataclass
class FileEntry:
    """Represents a file or directory entry."""
    path: str
    name: str
    size: int
    is_directory: bool
    is_file: bool
    is_symlink: bool
    mode: int
    uid: int
    gid: int
    atime: Optional[datetime] = None
    mtime: Optional[datetime] = None
    ctime: Optional[datetime] = None
    # Extended attributes
    inode: Optional[int] = None
    link_count: int = 1
    symlink_target: Optional[str] = None
    device_number: int = 0  # Of a device
    metadata: dict = field(default_factory=dict)

    @property
    def permissions(self) -> str:
        """Return human-readable permissions string."""
        return stat.filemode(self.mode)

    @property
    def special_type(self) -> Optional[str]:
        """
        Return what kind of pipe, socket or device this is, or None for anything else.

        No program can use the character device 0. Container engines mark a removed file with it.
        """
        if stat.S_ISCHR(self.mode) and self.device_number == 0:
            return "removal_mark"
        kinds = {
            "character_device": stat.S_ISCHR,
            "pipe": stat.S_ISFIFO,
            "socket": stat.S_ISSOCK,
            "block_device": stat.S_ISBLK,
        }
        return next((kind for kind, matches in kinds.items() if matches(self.mode)), None)

    @property
    def is_executable(self) -> bool:
        """Check if file has execute permission."""
        return bool(self.mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

    @property
    def is_setuid(self) -> bool:
        """Check if file has setuid bit."""
        return bool(self.mode & stat.S_ISUID)

    @property
    def is_setgid(self) -> bool:
        """Check if file has setgid bit."""
        return bool(self.mode & stat.S_ISGID)


class SnapshotReader(ABC):
    """
    Abstract base class for snapshot data access.

    Implements the strategy pattern to allow different access methods
    while maintaining a consistent interface for forensic tools.
    """

    def __init__(self, config: AccessConfig):
        self.config = config
        self._initialized = False
        self._logger = logger.bind(
            snapshot_id=config.snapshot_id,
            reader_type=self.reader_type.value
        )

    @property
    @abstractmethod
    def reader_type(self) -> ReaderType:
        """Return the type of this reader implementation."""
        pass

    @abstractmethod
    async def initialize(self) -> None:
        """
        Initialize the reader and prepare for access.

        This may involve mounting volumes, establishing connections,
        or other setup operations.
        """
        pass

    @abstractmethod
    def get_access_path(self) -> str:
        """
        Return the filesystem path where snapshot data is accessible.

        For mounted volumes, this is the mount point.
        For API-based access, this may be a virtual path.
        """
        pass

    @abstractmethod
    def read_file(self, path: str, max_bytes: int = -1) -> bytes:
        """
        Read file contents.

        Args:
            path: Relative path within the snapshot
            max_bytes: Read no more than this from the start of the file (-1 for all)

        Returns:
            File contents as bytes

        Raises:
            FileNotFoundError: If file doesn't exist
            PermissionError: If access is denied
            IOError: For other read errors
        """
        pass

    @abstractmethod
    def read_file_chunked(
        self,
        path: str,
        chunk_size: int = 1024 * 1024
    ) -> Iterator[bytes]:
        """
        Read file in chunks for memory-efficient processing.

        Args:
            path: Relative path within the snapshot
            chunk_size: Size of each chunk in bytes (default 1MB)

        Yields:
            File content chunks
        """
        pass

    @abstractmethod
    def open_file(self, path: str) -> BinaryIO:
        """
        Open file for reading and return file handle.

        Args:
            path: Relative path within the snapshot

        Returns:
            Binary file handle (caller must close)
        """
        pass

    @abstractmethod
    def list_directory(self, path: str = "/") -> List[FileEntry]:
        """
        List contents of a directory.

        Args:
            path: Relative path to directory

        Returns:
            List of FileEntry objects for directory contents
        """
        pass

    @abstractmethod
    def walk(
        self,
        path: str = "/",
        max_depth: Optional[int] = None
    ) -> Iterator[tuple[str, List[FileEntry], List[FileEntry]]]:
        """
        Walk directory tree recursively.

        Args:
            path: Starting path
            max_depth: Maximum recursion depth (None for unlimited)

        Yields:
            Tuples of (dirpath, directories, files)
        """
        pass

    @abstractmethod
    def stat(self, path: str) -> FileEntry:
        """
        Get file/directory metadata.

        Args:
            path: Relative path to file or directory

        Returns:
            FileEntry with metadata
        """
        pass

    @abstractmethod
    def exists(self, path: str) -> bool:
        """Check if path exists."""
        pass

    @abstractmethod
    def is_file(self, path: str) -> bool:
        """Check if path is a regular file."""
        pass

    @abstractmethod
    def is_directory(self, path: str) -> bool:
        """Check if path is a directory."""
        pass

    @abstractmethod
    async def cleanup(self) -> None:
        """
        Clean up resources.

        This should unmount volumes, close connections, and
        release any held resources.
        """
        pass

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - ensure cleanup."""
        import asyncio
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                loop.create_task(self.cleanup())
            else:
                loop.run_until_complete(self.cleanup())
        except RuntimeError:
            asyncio.run(self.cleanup())
        return False


class EBSMountReader(SnapshotReader):
    """
    SnapshotReader implementation using mounted EBS volumes.

    This is the primary access method for Phase 1 of the Fargate migration.
    The EBS volume is created from the snapshot and mounted read-only
    at the configured mount path.
    """

    def __init__(self, config: AccessConfig):
        super().__init__(config)
        #: (path, error) of entries that walk() and list_directory() could not read
        self.walk_errors: List[tuple[str, str]] = []
        #: How many pipes, sockets and devices files_to_scan() left out
        self.special_files = 0

    @property
    def reader_type(self) -> ReaderType:
        return ReaderType.EBS_MOUNT

    async def initialize(self) -> None:
        """
        Verify the EBS volume is mounted and accessible.

        Note: Actual volume creation and mounting is handled by
        the orchestration layer (Step Functions / ECS task definition).
        This method validates the mount is ready.
        """
        mount_path = Path(self.config.mount_path)

        if not mount_path.exists():
            raise RuntimeError(
                f"Mount path does not exist: {self.config.mount_path}"
            )

        if not mount_path.is_dir():
            raise RuntimeError(
                f"Mount path is not a directory: {self.config.mount_path}"
            )

        # Without its volume the container still has an empty directory here. Scanning
        # that would report a clean result for a snapshot nobody looked at.
        if not os.path.ismount(mount_path):
            raise RuntimeError(
                f"No evidence volume is mounted at: {self.config.mount_path}"
            )

        # Check if mount is accessible
        try:
            contents = {item.name for item in mount_path.iterdir()}
        except PermissionError as e:
            raise PermissionError(
                f"Cannot access mount path: {self.config.mount_path}"
            ) from e

        if not contents - {"lost+found"}:
            raise RuntimeError(
                f"Evidence volume is empty: {self.config.mount_path}"
            )

        self._initialized = True
        self._logger.info(
            "EBS mount reader initialized",
            mount_path=self.config.mount_path
        )

    def get_access_path(self) -> str:
        return self.config.mount_path

    def local_path(self, path: str) -> str:
        """
        Return where a snapshot file is in the container, for use by other programs.

        Joining the path to the mount point instead would let the program follow links
        on the container's filesystem.
        """
        return str(self._resolve_path(path))

    def leads_to_dev_null(self, path: str, link_directories: tuple[str, ...]) -> bool:
        """
        Return whether a path led to /dev/null on the running host.

        Every link must be in one of the given directories (or be /lib), and its target must not enter
        a directory and leave it again. The running host may have had another volume or a
        directory in memory at any other place, and so have ended up elsewhere.
        """
        resolved, links, _ = self._follow(path)
        if resolved != ["dev", "null"]:
            return False
        for link in links:
            steps = os.readlink(self.config.mount_path + link).split("/")
            entered = dropwhile(lambda step: step in ("", ".", ".."), steps)
            usual = os.path.dirname(link) in link_directories or link == "/lib"  # -> usr/lib
            if not usual or ".." in entered:
                return False
        return True

    def broken_link(
        self, path: str, is_directory: bool = False, may_be_empty: bool = False
    ) -> Optional[str]:
        """
        Return the link in a path whose target is not on this volume, if there is one.

        A target that should be a directory but is not counts as missing: the running
        host may have had another volume there. So does any target in a directory that
        a running host keeps in memory, whatever the disk has there. So does an empty
        directory, which may be where another volume was mounted.

        Args:
            path: Path within the snapshot
            is_directory: Whether the path should lead to a directory
            may_be_empty: Whether to accept a path that leads to an empty directory
        """
        _check_length(path)
        mount = self.config.mount_path
        real = "/"  # Where the part of the path read so far leads, without links
        seen = ""
        followed = 0
        parts = [part for part in path.split("/") if part not in ("", ".")]
        for position, part in enumerate(parts, start=1):
            seen = f"{seen}/{part}"
            if part == "..":
                real = os.path.dirname(real)
                continue

            step = os.path.join(real, part)
            local = mount + step
            if os.path.islink(local):
                try:
                    resolved, links, in_memory = self._follow(step)
                except FileNotFoundError:
                    return seen
                followed += len(links)
                if followed > MAX_SYMLINKS:
                    raise SymlinkLoopError(path)
                target = os.path.join(mount, *resolved)
                if in_memory and seen not in USUAL_LINKS_INTO_MEMORY:
                    return seen
                is_last = position == len(parts)
                found = os.path.isdir if is_directory or not is_last else os.path.exists
                if not found(target):
                    return seen
                if not in_memory and not (may_be_empty and is_last) and self._is_empty_directory(target):
                    return seen
                step = "/" + os.path.relpath(target, mount)
            elif not os.path.lexists(local):
                return None
            real = step
        return None

    @staticmethod
    def _is_empty_directory(local: str) -> bool:
        """Whether a path in the container is a directory with nothing in it."""
        try:
            with os.scandir(local) as entries:
                return next(entries, None) is None
        except OSError:  # Not a directory, or the caller's own access will tell
            return False

    def passes_elsewhere(self, path: str, may_end_in_memory: bool = False) -> bool:
        """
        Return whether a path leads through a directory that is missing or in memory.

        On the running host there may have been a link, so the path may have led anywhere
        on this volume.

        Args:
            path: Path within the snapshot
            may_end_in_memory: Whether to accept a path that ends in such a directory, like
                /run/sshd. One below /proc is not accepted: /proc/1/root is the root directory.
        """
        try:
            resolved, _, in_memory = self._follow(path)
        except FileNotFoundError:
            return True
        if may_end_in_memory and resolved and resolved[0] in IN_MEMORY:
            return in_memory > len(resolved) or (resolved[0] == "proc" and len(resolved) > 1)
        return in_memory > 0

    def files_to_scan(self, deadline: float) -> List[FileEntry]:
        """
        List every regular file that is not empty.

        What could not be listed is added to `walk_errors`, including when
        time.monotonic() passes the deadline. So is a pipe, socket or device in place of
        settings or logs: a program can use it, and the disk does not show what came through it.
        """
        files: List[FileEntry] = []
        special: dict[str, str] = {}
        links: List[str] = []
        for directory, _, entries in self.walk("/"):
            for entry in entries:
                if entry.is_file and entry.size > 0:
                    files.append(entry)
                elif entry.special_type:
                    special[entry.path] = entry.special_type
                elif entry.is_symlink:
                    links.append(entry.path)
            if time.monotonic() > deadline:
                self._record_walk_error(directory, TimeoutError(f"{TIME_IS_UP}: listing stopped here"))
                break

        now = time.monotonic()
        self.check_special_files(special, links, now + min(LINK_TIME_LIMIT, (deadline - now) / 2))
        return files

    def check_special_files(self, special: dict[str, str], links: List[str], deadline: float) -> None:
        """
        Add each pipe, socket or device in place of settings or logs to `walk_errors`.

        Args:
            special: Type of each on the disk by its path, as in FileEntry.special_type
            links: Paths of the links on the disk. One of them may lead to a special file.
            deadline: When time.monotonic() passes it, that is added to `walk_errors` too
        """
        self.special_files += len(special)
        if not special:
            return
        linked = self._follow_settings(links, deadline)
        directories = _links_to_directories(linked)
        at_root = {"/": directories.get("/", [])}
        for path, special_type in special.items():
            if self._time_is_up(path, deadline):
                return
            is_socket = special_type == "socket"
            names = linked.get(path, []) + _names_in_settings(path, directories if is_socket else at_root)
            # Sockets are ordinary in many directories. No program can read settings from one.
            # A link in /etc to the root directory is ordinary, and does not put all of it in /etc.
            is_linked = not is_socket and (
                _is_at_or_below(path, linked) or ("/" in linked and os.path.dirname(path) == "/")
            )
            if is_linked or any(replaces_settings(name, special_type) for name in (path, *names)):
                self._record_walk_error(path, OSError(NOT_REGULAR))

    def _time_is_up(self, path: str, deadline: float) -> bool:
        """Whether time.monotonic() passed the deadline, in which case that is noted once."""
        if time.monotonic() <= deadline:
            return False
        if not self.walk_errors or TIME_IS_UP not in self.walk_errors[-1][1]:
            self._record_walk_error(path, TimeoutError(f"{TIME_IS_UP}: following links stopped here"))
        return True

    def _follow_settings(self, links: List[str], deadline: float) -> dict[str, List[str]]:
        """
        Return where the links in place of settings lead, with the paths that lead there.

        These links include those in a directory to which another of them leads. The ones with
        a target that the disk does not show are added to `walk_errors`.
        """
        linked: dict[str, List[str]] = {}
        unknown: dict[str, None] = {}
        pending = sorted(WITH_SUBDIRECTORIES)  # /var can be a link
        others = []
        for link in links:
            for end, rest in LINKS_TO_SETTINGS:
                if link.endswith(end):
                    pending.append(f"{link}/{rest}")
            (pending if replaces_settings(link, "link") else others).append(link)
        others.sort()  # Then those below a directory are next to each other
        searched: set[str] = set()
        followed: set[str] = set()
        at_root: List[str] = []
        while pending:
            found: dict[str, None] = {}
            for path in pending:
                if self._time_is_up(path, deadline):
                    return linked
                try:
                    resolved, _, in_memory = self._follow(path)
                except FileNotFoundError:  # It leaves a directory that is not on the disk
                    unknown[path] = None
                    continue
                except OSError:  # A loop, or a link that walk() could not read either
                    continue
                target = "/" + "/".join(resolved)
                # A link that leads nowhere is ordinary in /etc, and so is one that ends in memory
                ends_in_memory = bool(resolved) and resolved[0] in IN_MEMORY
                if LINKS_IN_MEMORY.fullmatch(target) or (in_memory and not ends_in_memory):
                    unknown[path] = None
                if not ends_in_memory and target != path:
                    linked.setdefault(target, []).append(path)
                    if target != "/" and not _is_at_or_below(target, searched):
                        searched.add(target)
                        first, end = bisect_left(others, f"{target}/"), bisect_left(others, f"{target}0")
                        found.update(dict.fromkeys(others[first:end]))
            directories = _links_to_directories({"/": linked.get("/", [])}).get("/", [])
            if "/" in linked and (directories != at_root or "/" not in searched):
                searched.add("/")
                at_root = directories
                for link in others:
                    if self._time_is_up(link, deadline):
                        return linked
                    if any(replaces_settings(name, "link") for name in _names_in_settings(link, {"/": at_root})):
                        found[link] = None
                    elif os.path.dirname(link) == "/" and not self.is_directory(link):
                        found[link] = None
            pending = [link for link in found if link not in followed]
            followed.update(pending)
        for path in unknown:
            self._record_walk_error(path, OSError("Only the running host knew where this link leads"))
        return linked

    def hash_files(self, paths: Iterable[str], deadline: float, follow_links: bool) -> dict[str, dict]:
        """Hash each file once, within HASH_TIME_LIMIT. Returns hash_metadata() by path."""
        deadline = min(deadline, time.monotonic() + HASH_TIME_LIMIT)
        return {path: self.hash_metadata(path, deadline, follow_links) for path in dict.fromkeys(paths)}

    def hash_metadata(self, path: str, deadline: float, follow_links: bool = True) -> dict:
        """
        Hash a flagged file, for the metadata of its findings.

        A file that cannot be hashed, including before time.monotonic() passes the
        deadline, must not cost a finding. The metadata then gives the reason.
        """
        digest = hashlib.sha256()
        try:
            if time.monotonic() > deadline:
                raise TimeoutError(TIME_IS_UP)
            if not follow_links and not self.stat(path).is_file:
                raise OSError("Not a regular file")
            for chunk in self.read_file_chunked(path):
                if time.monotonic() > deadline:
                    raise TimeoutError(TIME_IS_UP)
                digest.update(chunk)
        except Exception as e:
            self._logger.warning("Could not hash file", path=path, error=str(e))
            return {"sha256": None, "sha256_error": str(e)}
        return {"sha256": digest.hexdigest()}

    def _resolve_path(self, path: str, follow_last: bool = True) -> Path:
        """
        Resolve a snapshot path to a path without symlinks inside the mount.

        Links are followed with the mount as the root directory, like chroot does.
        Following them on the container's filesystem would miss evidence behind
        absolute links and could read files that are not evidence.

        Args:
            path: Path within the snapshot
            follow_last: Whether to follow a link in the last component
        """
        return Path(self.config.mount_path).joinpath(*self._follow(path, follow_last)[0])

    def _follow(self, path: str, follow_last: bool = True) -> tuple[List[str], List[str], int]:
        """
        Follow the links in a snapshot path.

        Returns:
            The components of the path it leads to, the links that were followed (each
            by its real path), and how many steps were in directories that a running
            host keeps in memory
        """
        _check_length(path)
        mount = Path(self.config.mount_path)
        resolved: List[str] = []
        pending = path.split("/")[::-1]
        links: List[str] = []
        in_memory = 0

        while pending:
            part = pending.pop()
            if part in ("", "."):
                continue
            if part == "..":
                # Like Linux, leave only what is a directory. Without this check, a link
                # through a directory of another volume would lead to a file on this one.
                if not os.path.isdir(mount.joinpath(*resolved)):
                    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
                if resolved:
                    resolved.pop()
                continue
            if (resolved or [part])[0] in IN_MEMORY:
                in_memory += 1
            if pending or follow_last:
                try:
                    target = os.readlink(mount.joinpath(*resolved, part))
                except OSError as e:
                    # Not a link, or missing: the caller's own access will tell
                    if e.errno not in (errno.EINVAL, errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
                        raise
                else:
                    links.append("/" + "/".join([*resolved, part]))
                    if len(links) > MAX_SYMLINKS:
                        raise SymlinkLoopError(path)
                    if target.startswith("/"):
                        resolved = []
                    pending.extend(target.split("/")[::-1])
                    continue
            resolved.append(part)

        return resolved, links, in_memory

    def regular_file(self, path: str) -> str:
        """
        Return where a regular file is in the container.

        Raises an error for anything else, because opening a pipe or a device can wait
        forever, and an error that says why if the path cannot be examined.
        """
        local = self.local_path(path)
        if not stat.S_ISREG(os.lstat(local).st_mode):
            raise OSError(f"Not a regular file: {path}")
        return local

    def read_file(self, path: str, max_bytes: int = -1) -> bytes:
        with self.open_file(path) as f:
            return f.read(max_bytes)

    def read_file_chunked(
        self,
        path: str,
        chunk_size: int = 1024 * 1024
    ) -> Iterator[bytes]:
        with self.open_file(path) as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    def open_file(self, path: str) -> BinaryIO:
        return open(self.regular_file(path), "rb")

    def list_directory(self, path: str = "/") -> List[FileEntry]:
        dir_path = self._resolve_path(path)

        if not stat.S_ISDIR(os.stat(dir_path).st_mode):
            raise NotADirectoryError(f"Path is not a directory: {path}")

        entries = []
        for item in dir_path.iterdir():
            try:
                entries.append(self._path_to_entry(item, path))
            except OSError as e:
                self._record_walk_error(f"{path.rstrip('/')}/{item.name}", e)

        return entries

    def walk(
        self,
        path: str = "/",
        max_depth: Optional[int] = None
    ) -> Iterator[tuple[str, List[FileEntry], List[FileEntry]]]:
        """
        Walk directory tree with optional depth limit.

        Entries that cannot be read are added to `walk_errors`. Remove entries from
        the yielded directory list to skip them.
        """
        # An explicit stack, because os.walk recurses in Python 3.11 and a deeply
        # nested directory would abort the whole walk
        pending = [(self._resolve_path(path), "/" + path.strip("/"), 0)]

        while pending:
            directory, rel_path, depth = pending.pop()
            dir_entries: List[FileEntry] = []
            file_entries: List[FileEntry] = []

            try:
                for item in directory.iterdir():
                    try:
                        entry = self._path_to_entry(item, rel_path)
                    except OSError as e:
                        self._record_walk_error(f"{rel_path.rstrip('/')}/{item.name}", e)
                        continue
                    (dir_entries if entry.is_directory else file_entries).append(entry)
            except OSError as e:
                self._record_walk_error(rel_path, e)

            yield rel_path, dir_entries, file_entries

            if max_depth is None or depth < max_depth:
                pending.extend(
                    (directory / entry.name, entry.path, depth + 1)
                    for entry in reversed(dir_entries)
                )

    def _record_walk_error(self, path: str, error: OSError) -> None:
        self._logger.warning("Could not read entry", path=path, error=str(error))
        self.walk_errors.append((path, str(error)))

    def _path_to_entry(self, path: Path, parent: str) -> FileEntry:
        """Convert Path to FileEntry with full metadata."""
        st = path.lstat()  # lstat to not follow symlinks

        entry = FileEntry(
            path=f"{parent.rstrip('/')}/{path.name}",
            name=path.name,
            size=st.st_size,
            is_directory=stat.S_ISDIR(st.st_mode),
            is_file=stat.S_ISREG(st.st_mode),
            is_symlink=stat.S_ISLNK(st.st_mode),
            mode=st.st_mode,
            uid=st.st_uid,
            gid=st.st_gid,
            atime=_to_datetime(st.st_atime),
            mtime=_to_datetime(st.st_mtime),
            ctime=_to_datetime(st.st_ctime),
            inode=st.st_ino,
            link_count=st.st_nlink,
            device_number=st.st_rdev,
        )

        if entry.is_symlink:
            entry.symlink_target = os.readlink(path)

        return entry

    def stat(self, path: str) -> FileEntry:
        file_path = self._resolve_path(path, follow_last=False)
        parent = str(Path(path).parent)
        return self._path_to_entry(file_path, parent)

    def exists(self, path: str) -> bool:
        try:
            file_path = self._resolve_path(path)
            return file_path.exists()
        except (ValueError, OSError):
            return False

    def is_file(self, path: str) -> bool:
        try:
            file_path = self._resolve_path(path)
            return file_path.is_file()
        except (ValueError, OSError):
            return False

    def is_directory(self, path: str) -> bool:
        try:
            file_path = self._resolve_path(path)
            return file_path.is_dir()
        except (ValueError, OSError):
            return False

    async def cleanup(self) -> None:
        """
        Cleanup for EBS mount reader.

        Note: Actual volume unmounting and deletion is handled by
        the orchestration layer (Step Functions cleanup task).
        """
        self._initialized = False
        self._logger.info("EBS mount reader cleanup complete")


# Factory function for creating readers
def create_reader(
    reader_type: ReaderType,
    config: AccessConfig
) -> SnapshotReader:
    """
    Factory function to create appropriate SnapshotReader instance.

    Args:
        reader_type: Type of reader to create
        config: Access configuration

    Returns:
        SnapshotReader implementation

    Raises:
        ValueError: If reader type is not supported
    """
    readers = {
        ReaderType.EBS_MOUNT: EBSMountReader,
        # Future implementations:
        # ReaderType.COLDSNAP: ColdSnapReader,
        # ReaderType.EBS_DIRECT: EBSDirectReader,
    }

    reader_class = readers.get(reader_type)
    if reader_class is None:
        raise ValueError(f"Unsupported reader type: {reader_type}")

    return reader_class(config)
