"""
Evidence Miner Tool - Forensic artifact extraction and analysis

Extracts and analyzes forensic artifacts from mounted snapshots:
- User enumeration and password analysis
- Login history and session data
- SSH keys and configuration
- Shell histories, with or without times
- Service configurations (SSH, nginx, httpd)
- Cron jobs, services and other automated tasks
- Startup scripts and persistence mechanisms
- Accounts, libraries and setuid programs that give the rights of root
- IAM credentials and AWS configuration
- Hidden directories and suspicious files

Produces normalized findings for:
- Credential exposure
- Persistence mechanisms
- Privilege escalation opportunities
- Configuration issues
"""

import errno
import fnmatch
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import suppress
from datetime import datetime, timezone
from itertools import chain, islice
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

import structlog

# Import through the src package so the tool and entrypoint share one copy
from src.commands import MAX_SHOWN_CHARACTERS, find_attack, review_commands
from src.snapshot_reader import EBSMountReader, FileEntry, TIME_IS_UP, replaces_settings
from src.log_files import DECOMPRESSORS, login_records, read_log
from src.progress import ProgressReporter, PhaseInfo
from src.result_handler import (
    ResultHandler,
    NormalizedResult,
    Finding,
    FindingType,
    Severity,
    create_finding_id,
)

logger = structlog.get_logger(__name__)

# Home directories to look for. The evidence disk decides how many /etc/passwd names.
MAX_HOMES = 10_000

MAX_HOMES_IN_DIRECTORY = 1000  # In each directory of /home

# How much of one artifact to analyze, so that a crafted one cannot exhaust the memory
MAX_ARTIFACT_MB = 10
MAX_RECORDS = 50_000  # Lines of an account file or logins

LOGIN_HISTORY_NAMES = re.compile(r"wtmp(?:[-.]\d+)*(\.(?:gz|xz|bz2|zst))?")
MAX_LOGIN_RECORDS = 1_000_000  # Of each login history, how much to copy
LOGIN_TIME_LIMIT = 30  # Seconds to read each login history, and again to list it

# Logs that a system writes from its first start on, if its settings name them. Others only have
# the journal. The settings are in the first of these files, and in those of rsyslog.
LOGIN_LOG_SETTINGS = tuple(f"{directory}/tmpfiles.d/var.conf" for directory in ("/etc", "/usr/lib", "/lib"))
LOGIN_LOGS = re.compile(rb"^[^#\n]*/var/log/([wb]tmp)\s", re.MULTILINE)
SYSTEM_LOGS = re.compile(rb"^[^#\n]*/var/log/(auth\.log|syslog|messages|secure)(?![\w./-])", re.MULTILINE)
RSYSLOG = "/etc/systemd/system/rsyslog.service"

# Programs seldom need these, which any user can write to
MENTIONS_TEMPORARY = re.compile(r"(?<![\w./-])((?:/var)?/tmp|/dev/shm)/[^\n]*")
USUAL_UNIT_COMMAND = re.compile(r"/usr/s?bin/xfs_scrub(?: [\w-]+)* -M /tmp/scrub/ %f")  # Of Ubuntu and Debian
UNIT_LINE_END = re.compile("\n(?:\r\0?|\0\r?)?|\r(?:\n\0?|\0\n?)?|\0(?:\n\r?|\r\n?)?")  # Each character once
UNIT_COMMAND = re.compile(
    r"^[ \t]*Exec(?:Condition|Reload|Start(?:Pre|Post)?|Stop(?:Post)?)[ \t]*=[ \t]*(.+)", re.MULTILINE
)

# In sudoers, "#" and a number is a user ID. A backslash does not continue a comment. If a
# quote follows, the "#" may be part of a quoted name. It may also be after a continued line,
# where a name can go on. The groups keep that and "#include".
SUDO_COMMENT = re.compile(
    r"^((?:#include(?:dir)?[ \t]|[ \t!]*@include(?:dir)?)(?:[ \t]|\\[ \t]*\r?\n)*+(?:\"[^\"\n]*\"|[^ \t\r\n\v\f])*+)"
    r"|(\\[ \t]*+\r?\n[ \t]*+#)(?=[^\"\n]*(?:\"|\\[ \t]*+\r?$))"
    r"|^[ \t]*#(?!-?[0-9]).*|(?<=[ \t])#(?!-?[0-9])(?:([^\"\n]*\")|[^\"\n]*)",
    re.MULTILINE,
)
SUDO_CONTINUATION = re.compile(r"\\[ \t]*\r?\n")
SUDO_NOPASSWD = re.compile(r"NOPASSWD[ \t]*:")
SUDO_WITHOUT_PASSWORD = re.compile(r"Defaults.*![ \t]*authenticate(?!\w)", re.DOTALL)
SUDO_INCLUDE = re.compile(
    r"^(?:#include(dir)?[ \t]|[ \t!]*@include(dir)?)(?:[ \t]|\\[ \t]*\r?\n)*+"
    r"((?:\"[^\"\n]*\"|\\[ \t]|[^ \t\r\n\v\f])++)",
    re.MULTILINE,
)
SUDO_INCLUDED_NAMES = re.compile(r"[^.]*[^.~]")  # sudo ignores the others in a directory
MAX_SUDO_RULE_CHARACTERS = 500  # Of each rule, how much to put in the results



def sshd_setting(keyword: str) -> re.Pattern:
    """
    Return a pattern for a setting of sshd that names a file.

    sshd skips one "=" after a keyword without quotes. Any other belongs to the path. A quoted
    part of the keyword can begin at any letter, or be empty.
    """
    quoted = "|".join(f'{keyword[:n]}"{keyword[n:]}"' for n in range(len(keyword) + 1))
    return re.compile(
        rf"^[ \t\r=\"]*?(?:{quoted}|{keyword}(?![a-z])[ \t\r]*+=?)[ \t\r]*+(.*[^ \t\r\n\f])",
        re.IGNORECASE | re.MULTILINE,
    )


SSHD_INCLUDE = sshd_setting("Include")
SSHD_KEY_FILES = sshd_setting("AuthorizedKeysFile")
SSHD_TRUSTED_CA = sshd_setting("TrustedUserCAKeys")
SSHD_KEYS_COMMAND = sshd_setting("AuthorizedKeysCommand")
SSHD_WORD = re.compile(r"(?:\"[^\"]*\"|'[^']*'|[^ \t\"'])++")
# The commands of EC2 Instance Connect, of hosts that belong to a domain, of Google Cloud and of systemd
SSHD_USUAL_KEYS_COMMAND = re.compile(
    r"(?:(?:/opt/aws/bin|/usr/share/ec2-instance-connect)/eic_run_authorized_keys"
    r"|/usr/bin/(?:sss_ssh_authorizedkeys|google_authorized_keys))(?: .*)?"
    r"|/usr/bin/userdbctl ssh-authorized-keys %u|(?i:none)"
)
# Since version 10, the service of sshd can get keys from systemd
SSHD_KEYS_OF_SYSTEMD = r"\$\{CREDENTIALS_DIRECTORY\}/ssh\.ephemeral-authorized_keys-all"
SSHD_USUAL_KEY_FILES = re.compile(rf"(?:%h/)?\.ssh/authorized_keys2?|{SSHD_KEYS_OF_SYSTEMD}|(?i:none)")
CREDENTIAL_DIRECTORIES = tuple(
    f"{directory}/credstore{suffix}"
    for directory in ("/etc", "/usr/local/lib", "/usr/lib") for suffix in ("", ".encrypted")
)
CREDENTIALS_WITH_KEYS = re.compile(r"ssh\..*keys.*", re.DOTALL)
# Where the sockets of ssh agents are. The rest of a path can name a key on another volume.
SSH_AGENT = re.compile(
    r"/(?:tmp|run|var/run)/.*(?:agent|sock)[^/]*|/run/.*/ssh|.*(?:\.sock|/S\.gpg-agent\.ssh|/\.ssh/agent/s\.[^/]*)", re.DOTALL
)
SSHD_INCLUDED_NAMES = re.compile(r"(?!\.).*\.conf", re.DOTALL)  # What distributions include

# How sshd is started. Distributions do it in a few plain ways, with these variables and options.
# Any other command, option or variable that may belong to sshd is reported, not examined.
SSHD_VARIABLES = "OPTIONS|SSHD_OPTS|CRYPTO_POLICY"
SSHD_OPTIONS = (
    rf"(?:[ \t]++(?:-[46Ddeirt]++|-u0|-p[ \t]*+\d++|-f[ \t]*+/etc/ssh/sshd_config|\$(?:{SSHD_VARIABLES}|\{{(?:{SSHD_VARIABLES})\}})"
    r"|-o[ \t]*+(?:Ciphers|MACs|\w*(?:Algorithms|KeyTypes))=[\w@.,+-]*+"
    r"|-o[ \t]*+\"AuthorizedKeysCommand (?:/opt/aws/bin|/usr/share/ec2-instance-connect)/eic_run_authorized_keys %%u %%f\""
    r"|-o[ \t]*+\"AuthorizedKeysCommandUser [\w-]++\""
    rf"|-o[ \t]*+\"AuthorizedKeysFile {SSHD_KEYS_OF_SYSTEMD} \.ssh/authorized_keys\")(?!\S))*+[ \t]*+"
)
USUAL_SSHD_OPTIONS = re.compile(SSHD_OPTIONS)
USUAL_SSHD_COMMAND = re.compile(rf"[-:+!|]*+(?:/usr(?:/local)?)?/s?bin/sshd{SSHD_OPTIONS}")
SSHD_NAME = re.compile(r"(?<![\w.-])sshd(?![\w.-])")
# Programs whose name can become "sshd" by what systemd replaces, and other words that can
NAME_WITH_SPECIFIER = re.compile(
    r"(?:(?:^(?!\w++=)[-:+!|@]*+(?:\S*/)?|/s?bin/)(?=[shd]*+%)|(?<![\w.%-])(?=[shd]*+%)(?:%[a-zA-Z])*+[shd])"
    r"(?:[shd]|%[a-zA-Z])*+(?![^\s;&|()<>`$])"
)
# Commands that have the name in their arguments, but do not start it
HARMLESS_COMMAND = re.compile(
    r"[-:+!|]*+(?:(?:/usr)?/s?bin/)?(?:chmod|chown|echo|install|journalctl|killall|logger|mkdir|pgrep|pkill|rm|systemctl"
    r"|systemd-tmpfiles|test|touch|true)(?=[ \t]|$)[^;\\]*"
)

# Commands that set variables for all services that start later
SET_ENVIRONMENT = re.compile(r"(?<!un)(?:set|import)-environment|SetEnvironment")
PLAIN_SET_ENVIRONMENT = re.compile(
    r"[-:+!|]*+(?:(?:/usr)?/bin/)?systemctl(?:\s++--[a-z-]++)*+\s++(?:set|import)-environment"
    rf"(?:\s++(?!(?:{SSHD_VARIABLES}|CREDENTIALS_DIRECTORY)(?!\w))\w++(?:=(?!\S*sshd)[^\s%]*+)?)++\s*"
)
USUAL_SET_ENVIRONMENT = re.compile(  # Of MariaDB, and of Percona XtraDB Cluster
    r"/bin/sh -c (?:\[ ! -e /usr/bin/galera_recovery \] && VAR= \|\|\s+)?VAR=`(?:bash /usr/bin/mysql-systemd galera-recovery"
    r"|(?:cd /usr/bin/\.\.; )?/usr/bin/galera_recovery(?: --defaults-file=/etc/[\w./]+/my%I\.cnf)?)`;"
    r" \[ \$\? -eq 0 \]\s+&& systemctl set-environment _WSREP_START_POSITION(?:%I)?=\$VAR \|\| exit 1\s*"
)

# The files with options for services and for init scripts, and the services of distributions
SSHD_OPTION_FILES = ("/etc/default/ssh", "/etc/sysconfig/sshd", "/etc/sysconfig/ssh")
SSHD_UNITS = {"ssh.service", "sshd.service", "ssh@.service", "sshd@.service"}
UNIT_ENVIRONMENT = re.compile(r"^[ \t]*(?:Default)?Environment(File)?[ \t]*=[ \t]*(.*)", re.MULTILINE)
# With these, a service has other files or variables than those that are examined
UNIT_ISOLATION = re.compile(
    r"^[ \t]*(?:Bind(?:ReadOnly)?Paths|Root(?:Directory|Image)|(?:Mount|Extension)Images|ExtensionDirectories"
    r"|TemporaryFileSystem|PassEnvironment|(?:Load|Set|Import)Credential(?:Encrypted)?)[ \t]*=[ \t]*"
    r"(?!ssh\.ephemeral-authorized_keys-all[ \t]*$)\S", re.MULTILINE,
)
UNIT_INCLUDE = re.compile(r"^[ \t]*\.include[ \t]", re.MULTILINE)  # Up to version 239 of systemd
# Settings that may have one of the variables of sshd, and the plain way to write one
MENTIONS_SSHD_VARIABLE = re.compile(rf"(?<!\w)(?:{SSHD_VARIABLES}|CREDENTIALS_DIRECTORY)=|(?:^|\s)\w*%[\w%]*=")
SSHD_VARIABLE = re.compile(rf"([\"']?)(?:{SSHD_VARIABLES})=([\"']?)([^\"']*+)\2\1[ \t]*+")
FILE_VARIABLE = re.compile(
    r"[ \t]*+(?:export[ \t]++)?\w++=(?:\"[^\"\\$`\0]*+\"|'[^'\\\0]*+'|[^\s\"'\\$`;&|<>()\0]*+)[ \t]*+"
)
SYSTEM_SETTINGS = tuple(f"{directory}/systemd/system.conf" for directory in ("/etc", "/usr/local/lib", "/usr/lib", "/lib"))

# Distributions include these directories even if they are empty or missing
USUAL_INCLUDE_DIRECTORIES = {f"{etc}/{name}" for etc in ("/etc", "/usr/etc") for name in ("sudoers.d", "ssh/sshd_config.d")}

# Include directives to follow. Each can list a large directory.
MAX_INCLUDES = 100
# The paths to follow. sudo and sshd read any other in their own way, and may replace parts of
# it with what only the running host knew. The tool could then find a decoy instead.
PLAIN_PATH = re.compile(r"[\w./#@+,= -]{1,4096}", re.ASCII)
MAX_SHOWN_PATH_CHARACTERS = 500  # Of any other, how much to put in the results

# A line of rc.local that does something: none of those that distributions ship, and no
# comment, unless the first line names an unusual interpreter
STARTUP_COMMAND = re.compile(
    r"\A#!(?![ \t]*(?:/usr)?/bin/(?:ba|da)?sh(?:[ \t]+-\w+)?[ \t\r]*$)"
    r"|^(?![ \t\r]*(?:#|exit 0[ \t\r]*$|touch /var/lock/subsys/local[ \t\r]*$|$))",
    re.MULTILINE,
)

# Shells of accounts that cannot log in
NO_LOGIN = {f"{bin}/{name}" for bin in ("/bin", "/sbin", "/usr/bin", "/usr/sbin") for name in ("nologin", "false")}
NO_LOGIN.add("/dev/null")

# Systems that are updated as a whole have accounts in the others too
ACCOUNT_LISTS = ("/etc/passwd", "/usr/lib/passwd", "/var/lib/extrausers/passwd")
PASSWORD_LISTS = {"/etc/passwd": "/etc/shadow", "/var/lib/extrausers/passwd": "/var/lib/extrausers/shadow"}

# (name, user ID, home) of an account that has a shell and an empty home on SUSE 15
SUSE_NOBODY = ("nobody", "65534", "/var/lib/nobody")

USER_ID_OF_ROOT = re.compile(r"\s*[+-]?0+")
PRELOADED = re.compile(r"^[ \t]*([^\s#].*)", re.MULTILINE)

# Where to look for setuid programs, without subdirectories. Users can write to the last ones.
PROGRAM_DIRECTORIES = tuple(
    f"{directory}/{name}" for directory in ("/usr", "/usr/local", "") for name in ("bin", "sbin")
)
OTHER_DIRECTORIES = ("/", "/etc", "/opt", "/srv", "/usr/lib", "/usr/local", "/usr/share", "/var", "/var/lib", "/var/www")
TEMPORARY_DIRECTORIES = ("/tmp", "/var/tmp", "/dev/shm")
MAX_OPEN_DIRECTORIES = 10_000  # In each of the temporary ones
SHELL_PROGRAMS = tuple(f"/bin/{name}" for name in ("bash", "dash", "sh", "zsh", "ksh", "busybox"))
# Shells, and programs that start one if asked. No distribution makes any of them setuid, but
# every one does so for chsh.
STARTS_SHELL = re.compile(
    r"(?:.*(?:ba|da|[akz]|tc)sh|(?:.*[\W\d_])?c?sh|busybox|find|env|vim?|view|[gm]?awk|(?:python|perl|php|ruby|node|lua)[\d.]*|nmap)(?:[\d._-]*|\..*)", re.DOTALL
)

SYSTEMD_DIRECTORIES = (
    "/etc/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
)
# systemd also loads units from these, but only its own programs write there. They never
# mask a unit, so a link from here to /dev/null is reported.
SYSTEMD_MANAGED_DIRECTORIES = ("/etc/systemd/system.control", "/etc/systemd/system.attached")


# Services of users. Every account can also have some in its home.
SYSTEMD_USER_DIRECTORIES = (
    "/etc/systemd/user",
    "/etc/xdg/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/local/share/systemd/user",
    "/usr/lib/systemd/user",
    "/usr/share/systemd/user",
)
SYSTEMD_USER_DIRECTORIES_IN_HOMES = (".config/systemd/user", ".config/systemd/user.control", ".local/share/systemd/user")

SHELL_HISTORIES = (
    ".bash_history", ".zsh_history", ".sh_history", ".ash_history", ".local/share/fish/fish_history",
)

# What is examined in a home, and what else most homes have
EXAMINED_IN_HOMES = (".ssh", ".aws", ".boto", *SHELL_HISTORIES, *SYSTEMD_USER_DIRECTORIES_IN_HOMES)
USUAL_IN_HOMES = {".bashrc", ".bash_profile", ".bash_history", ".profile", ".zshrc", ".ssh", ".config", ".cache"}

SERVICE_NAMES = re.compile(r".*\.service", re.DOTALL)
SERVICE_DROP_INS = re.compile(r"(?:.*\.)?service\.d", re.DOTALL)  # Directories of files that change a service
WANTED_SERVICES = re.compile(r".*\.(?:wants|requires)", re.DOTALL)  # Directories of links to services

# In other places, a directory where a file is expected is reported
CRON_SUBDIRECTORIES = {
    "/var/spool/cron": re.compile("crontabs|tabs|atjobs|atspool|lastrun"),
    "/var/spool/at": re.compile("spool"),
    "/var/spool/atjobs": re.compile("spool"),
    "/var/spool/cron/atjobs": re.compile("spool"),
}
# What is before the command in a line of a crontab. The files of the system also name a user.
SCHEDULE = r"^[ \t]*(?:@\w+|[\w*,/~-]+(?:[ \t]+[\w*,/~-]+){4})[ \t]+"
CRON_SCHEDULES = (
    (re.compile(r"/etc/(?:crontab|cron\.d/.*)", re.DOTALL), re.compile(rf"{SCHEDULE}(?:[\w.-]+\$?[ \t]+)?", re.MULTILINE)),
    (re.compile(r"/etc/anacrontab"), re.compile(r"^[ \t]*(?:@\w+|\d+)[ \t]+\d+[ \t]+\S+[ \t]+", re.MULTILINE)),
    (re.compile(r"/var/spool/cron/(?!atjobs/).*", re.DOTALL), re.compile(SCHEDULE, re.MULTILINE)),
)
COMMAND_LINE = re.compile(r"^[ \t]*([^\s#].*)", re.MULTILINE)
END_OF_JOB = re.compile(r"(?<!\\)\\++\r?$", re.MULTILINE)  # A backslash does not continue it
# at writes all variables of the user into each job, which can be secrets
JOBS_OF_AT = re.compile(r"/var/spool/(?:at|atjobs|cron/atjobs)/.*", re.DOTALL)
VARIABLE_OF_AT = re.compile(r"(\w++)=(?:[^\s;$`|&()\\]|\\.)*+; export \1")
MAX_REVIEWED_JOBS = 1000  # Of each crontab, how many to look at one by one. More are looked at together.

# Other files that start programs at a boot, at a login or when a device appears. In the first
# directories, which belong to the administrator, any such program is noted.
UDEV_DIRECTORIES = tuple(f"{directory}/udev/rules.d" for directory in ("/etc", "/usr/local/lib", "/usr/lib", "/lib"))
GENERATOR_DIRECTORIES = tuple(
    f"{directory}/systemd/{kind}-generators"
    for directory in ("/etc", "/usr/local/lib", "/usr/lib", "/lib")
    for kind in ("system", "user", "system-environment", "user-environment")
)
INIT_SCRIPT_DIRECTORIES = ("/etc/init.d", "/etc/rc.d/init.d")
OF_ADMINISTRATOR = ("/etc/", "/usr/local/")
UDEV_COMMENT = re.compile(r"^[ \t]*#.*(?:\n|\Z)", re.MULTILINE)  # It may be between lines that belong together
UDEV_CONTINUATION = re.compile(r"\\\r?\n[ \t]*")
UDEV_COMMAND = re.compile(
    r"(?<!\w)(?:RUN(?:\{program\})?|PROGRAM|IMPORT\{program\})[ \t]*[+:=!]?=[ \t]*e?\"((?:[^\"\\]|\\.)*+)\""
)
USUAL_UDEV_COMMAND = re.compile(  # Of snapd, of the images of Debian and of Amazon Linux 2
    r"/usr/lib(?:exec)?/snapd/snap-device-helper .*|/etc/udev/cloud-ifupdown-helper"
    r"|(?:/usr)?/s?bin/(?:ec2udev-vbd|ec2nvme-nsid|ebsnvme-id)(?: .*)?|/etc/sysconfig/network-scripts/ec2net\.hotplug"
)
USUAL_MOTD_SCRIPTS = re.compile(  # Of Ubuntu, Debian and Amazon Linux
    r"\d\d-(?:header|help-text|uname|banner|motd-news|contract-ua-esm-status|unattended-upgrades|(?:available-)?updates(?:-available)?"
    r"|landscape-sysinfo|fwupd|release-upgrade|hwe-eol|overlayroot|fsck-at-reboot|reboot-required|livepatch|esm-announce|cloudguest)"
)

# How many commands of automation to put in the results, and how much of each
MAX_LISTED_COMMANDS = 10_000
MAX_LISTED_COMMANDS_OF_FILE = 100
MAX_LISTED_COMMAND_CHARACTERS = 500

SSH_SUBDIRECTORIES = re.compile("(?!(?:authorized_keys2?|id_rsa|id_ed25519|id_ecdsa|id_dsa)$).*", re.DOTALL)


class EvidenceMinerTool:
    """
    Evidence Miner forensic artifact extraction tool.

    Analyzes mounted snapshot for security-relevant artifacts and
    produces normalized findings.
    """

    # Paths to exclude from hidden directory analysis
    EXCLUDED_HIDDEN_PATHS = {
        ".cargo", ".npm", ".cache", ".rustup", ".config",
        ".local", ".mozilla", ".gnupg", ".pki",
        ".snapshots", ".build-id", ".git", ".svn",
        ".X11-unix", ".font-unix", ".XIM-unix", ".ICE-unix",
    }

    # AWS credential patterns
    AWS_ACCESS_KEY_PATTERN = re.compile(r'AKIA[0-9A-Z]{16}')
    AWS_SECRET_KEY_PATTERN = re.compile(r'[A-Za-z0-9/+=]{40}')

    def __init__(
        self,
        config,
        reader: EBSMountReader,
        progress: ProgressReporter,
        result_handler: ResultHandler,
    ):
        self.config = config
        self.reader = reader
        self.progress = progress
        self.result_handler = result_handler
        self._logger = logger.bind(tool="evidence-miner", case_id=config.case_id)

        # Analysis results
        self._users: list[dict] = []
        self._homes: dict[str, str] = {}  # path on the volume -> user name
        self._password_hashes: list = []
        self._sudoers: list = []
        self._login_history: list = []
        self._ssh_keys: dict[str, list[str]] = {}  # user name -> paths
        self._services: dict = {}
        self._cron_jobs: list[dict] = []
        self._systemd_services: list[dict] = []
        self._other_automation: list[dict] = []
        self._setuid_programs: list[str] = []  # paths
        self._commands_to_list = MAX_LISTED_COMMANDS
        self._startup_scripts: list[dict] = []
        self._iam_credentials: list[str] = []  # paths
        self._hidden_dirs: list = []
        self._instance_id: str = "unknown"
        self._not_analyzed: list[tuple[str, str]] = []  # (path, reason)
        self._reported: set[str] = set()  # The paths in _not_analyzed
        self._links_elsewhere: set[str] = set()
        self._sources_of_keys: set[tuple[str, str]] = set()  # (rule, path)

    def run(self) -> NormalizedResult:
        """Execute evidence mining on the mounted snapshot."""
        start_time = datetime.now(timezone.utc)
        findings: list[Finding] = []
        failed_phases = 0

        # Define processing phases
        self.progress.define_phases([
            PhaseInfo("users", weight=0.15, description="Enumerating users"),
            PhaseInfo("logins", weight=0.10, description="Analyzing login history"),
            PhaseInfo("ssh", weight=0.15, description="Extracting SSH artifacts"),
            PhaseInfo("history", weight=0.05, description="Reading shell histories"),
            PhaseInfo("services", weight=0.05, description="Reviewing services"),
            PhaseInfo("automation", weight=0.15, description="Finding automation/persistence"),
            PhaseInfo("privileges", weight=0.05, description="Finding ways to the rights of root"),
            PhaseInfo("credentials", weight=0.10, description="Searching for credentials"),
            PhaseInfo("hidden", weight=0.10, description="Finding hidden directories"),
            PhaseInfo("upload", weight=0.10, description="Uploading results"),
        ])

        self._get_instance_id()
        self._check_not_empty("/var", "/var/log")
        self._check_not_empty("/var", "/var/spool")
        self._check_not_empty("/etc/ssh", may_be_missing=True)
        self._check_not_empty("/usr", may_be_missing=True)

        phases = [
            ("users", self._enumerate_users),
            ("logins", self._analyze_login_history),
            ("ssh", self._extract_ssh_artifacts),
            ("history", self._read_shell_histories),
            ("services", self._review_services),
            ("automation", self._find_automation),
            ("privileges", self._find_privileges),
            ("credentials", self._search_credentials),
            ("hidden", self._find_hidden_directories),
        ]

        # Run every phase even if one fails, so that a crafted artifact cannot
        # suppress the findings of the others
        for name, analyze in phases:
            try:
                with self.progress.phase(name):
                    findings.extend(analyze())
            except Exception as e:
                self._record_error(f"({name} phase)", e)
                failed_phases += 1

        # What a link leads to is what was analyzed
        paths = [finding.file_path for finding in findings]
        hashes = self.reader.hash_files(paths, self.config.scan_deadline, follow_links=True)
        for finding in findings:
            finding.metadata.update(hashes[finding.file_path])

        self._not_analyzed.extend(self.reader.walk_errors)
        errors_count = len(self._not_analyzed)

        if errors_count == 0:
            status = "success"
        elif failed_phases < len(phases):
            status = "partial"
        else:
            status = "failed"

        try:
            with self.progress.phase("upload"):
                self._upload_raw_results()
        except Exception as e:
            self._logger.error("Could not upload raw results", error=str(e))
            status = "failed"
            errors_count += 1

        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        return NormalizedResult(
            tool_name="evidence-miner",
            case_id=self.config.case_id,
            snapshot_id=self.config.snapshot_id,
            status=status,
            started_at=start_time,
            completed_at=end_time,
            duration_seconds=duration,
            findings=findings,
            files_scanned=0,  # Not applicable for artifact extraction
            bytes_scanned=0,
            errors_count=errors_count,
            tool_version="2.0.0",
            metadata={
                "instance_id": self._instance_id,
                "users_found": len(self._users),
                "ssh_keys_found": sum(len(keys) for keys in self._ssh_keys.values()),
                "cron_jobs_found": len(self._cron_jobs),
                "artifacts_not_analyzed": len(self._not_analyzed),
            },
        )

    def _record_error(self, path: str, error: Exception) -> None:
        """Note an artifact that is present but could not be analyzed."""
        self._logger.warning("Could not analyze artifact", path=path, error=str(error))
        self._not_analyzed.append((path, str(error)))
        self._reported.add(path)
        self.progress.increment_errors()

    def _time_is_up(self, path: str) -> bool:
        """
        Whether the time limit was reached, in which case the artifact is noted as left.

        Many links to one large file cost the attacker nothing, but each is read.
        """
        if time.monotonic() <= self.config.scan_deadline:
            return False
        self._not_analyzed.append((path, TIME_IS_UP))
        self._reported.add(path)
        return True

    def _record_if_elsewhere(self, path: str, is_directory: bool = False, may_be_empty: bool = False) -> bool:
        """
        Note an artifact that a link puts on another volume or in memory.

        The disk may still have something at the target, but the running host used
        something else. Returns whether there is such a link.
        """
        link = self.reader.broken_link(path, is_directory, may_be_empty)
        if link and link not in self._links_elsewhere:
            self._links_elsewhere.add(link)
            self._record_error(link, FileNotFoundError("The target of this link is not on this volume"))
        return link is not None

    def _is_present(self, path: str) -> bool:
        """Whether there is a file. Raises an error if there is something else, or it is not known."""
        try:
            self.reader.regular_file(path)
        except FileNotFoundError:
            return False
        return True

    def _read_text(self, path: str) -> Optional[str]:
        """Read the start of a file, or return None if it is absent or could not be read."""
        if self._time_is_up(path):
            return None
        max_bytes = MAX_ARTIFACT_MB * 1024 * 1024
        is_elsewhere = False
        try:
            is_elsewhere = self._record_if_elsewhere(path)
            data = self.reader.read_file(path, max_bytes + 1)
            if len(data) > max_bytes:
                self._record_error(path, RuntimeError(f"Only the first {MAX_ARTIFACT_MB} MB were analyzed"))
            # Keeps bytes that are not UTF-8, which may be part of a path
            return data[:max_bytes].decode("utf-8", errors="surrogateescape")
        except FileNotFoundError:
            return None
        except Exception as e:
            if not is_elsewhere and path not in self._reported:
                self._record_error(path, e)
            return None

    def _read_records(self, path: str) -> list[str]:
        """
        Read the lines of an account file.

        Only a newline ends a record in these files; splitlines() also splits at
        characters that may appear inside one.
        """
        records = (self._read_text(path) or "").split("\n", MAX_RECORDS)
        if len(records) > MAX_RECORDS and records.pop():
            self._record_error(path, RuntimeError(f"Only the first {MAX_RECORDS} records were analyzed"))
        return records

    def _list_directory(self, path: str, may_be_empty: bool = False) -> list[FileEntry]:
        """
        List a directory, or return nothing if it is absent or could not be read.

        Args:
            path: Path within the snapshot
            may_be_empty: Whether a link to an empty directory is ordinary here
        """
        if self._time_is_up(path):
            return []
        is_elsewhere = False
        try:
            is_elsewhere = self._record_if_elsewhere(path, is_directory=True, may_be_empty=may_be_empty)
            return self.reader.list_directory(path)
        except FileNotFoundError:
            return []
        except Exception as e:
            if not is_elsewhere and path not in self._reported:
                self._record_error(path, e)
            return []

    def _files_in(
        self,
        directory: str,
        names: Optional[re.Pattern] = None,
        subdirectories: Optional[re.Pattern] = None,
    ) -> list[FileEntry]:
        """
        List the files in a directory and all links, wherever they lead.

        Reading a link to anything but a file fails, which reports it. The disk may hold
        a directory or a pipe where the running host had a file on another volume.
        Anything else that is not a file is reported here: a program can read its settings
        from a pipe, and the disk does not show what came through it.

        Args:
            directory: Path within the snapshot
            names: Pattern for the names to list. The others are ignored.
            subdirectories: Pattern for the names that ordinary directories have here
        """
        files = []
        for entry in self._list_directory(directory):
            # Like sudo and sshd, compare bytes, so that "?" stands for one of them
            name = os.fsencode(entry.name).decode("latin-1")
            if names and not names.fullmatch(name):
                continue
            if directory.endswith("/.ssh") and entry.is_symlink and self._is_agent_link(entry):
                continue
            if entry.is_file or entry.is_symlink:
                files.append(entry)
            elif directory.endswith("/.ssh") and entry.special_type == "socket":
                if replaces_settings(entry.path, "socket"):
                    self._record_error(entry.path, OSError("Not a regular file"))
            elif not (entry.is_directory and subdirectories and subdirectories.fullmatch(name)):
                self._record_error(entry.path, OSError("Not a regular file"))
        return files

    def _is_agent_link(self, entry: FileEntry) -> bool:
        """
        Whether a link in ~/.ssh leads to the socket of an agent, or is a mark of Emacs.

        Both are ordinary and often lead nowhere, and neither has a name that ssh reads.
        """
        if replaces_settings(entry.path, "socket"):
            return False
        try:
            if not stat.S_ISSOCK(os.stat(self.reader.local_path(entry.path)).st_mode):
                return False
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:  # Reading it reports the error
            return False
        if entry.name.startswith(".#") and "/" not in (entry.symlink_target or ""):
            return True
        with suppress(OSError):  # Reading it reports the error
            directory = self.reader.local_path(os.path.dirname(entry.path))
            directory = directory[len(str(Path(self.reader.get_access_path()))):]
            target = os.path.normpath(os.path.join(directory, entry.symlink_target or ""))
            return SSH_AGENT.fullmatch(target) is not None
        return False

    def _artifact_files(self, files: list[str], directories: list[str]) -> Iterator[str]:
        """Return the paths of the given files and of the files in the given directories."""
        yield from files
        for directory in directories:
            for entry in self._files_in(directory, subdirectories=CRON_SUBDIRECTORIES.get(directory)):
                yield entry.path

    def _config_files(
        self,
        sources: list[tuple[str, Optional[re.Pattern]]],
        read: Callable[[str], str],
        find_includes: Callable[[str], Iterator[tuple[str, Optional[re.Pattern]]]],
        examined: set[str],
    ) -> Iterator[tuple[str, str]]:
        """
        Return the path and text of the files of a configuration, with all that they include.

        A source is a file, or a directory and a pattern for the names in it. `find_includes`
        returns those that the text of a file names. The files in `examined` are skipped, and
        the others are added to it.
        """
        known = set(sources)
        included_by: dict[tuple, str] = {}  # source -> the file that names it
        relative: dict[str, dict] = {}  # file on the volume -> what it includes by a relative path
        includes = 0
        for source, names in sources:  # The list grows during the loop
            files = [entry.path for entry in self._files_in(source, names)] if names else [source]
            if not files and (source, names) in included_by:
                self._check_empty_include(included_by[source, names], source)
            for path in files:
                if self._was_examined(path, examined):
                    # A relative path starts at the directory by which the file is opened now
                    found = list(relative.get(self.reader.local_path(path), ()))
                else:
                    text = read(path)
                    yield path, text
                    found = find_includes(text)
                for include, included_names in found:
                    if PLAIN_PATH.fullmatch(include) and not include.startswith("/"):
                        relative.setdefault(self.reader.local_path(path), {})[include, included_names] = True
                    new_source = (os.path.join(os.path.dirname(path), include), included_names)
                    if new_source in known:
                        continue
                    if includes == MAX_INCLUDES:
                        error = RuntimeError(f"Only the first {MAX_INCLUDES} includes were followed, up to this file")
                        self._record_error(path, error)
                        break
                    includes += 1
                    if self._check_include(path, *new_source):
                        sources.append(new_source)
                        known.add(new_source)
                        included_by[new_source] = path

    def _check_include(self, path: str, include: str, names: Optional[re.Pattern]) -> bool:
        """
        Note what a file includes if the running host may have read something else there.

        Returns whether it can be examined.
        """
        if not PLAIN_PATH.fullmatch(include):
            error = RuntimeError(f"Included by {path}, but this path is not supported")
            self._record_error(include[:MAX_SHOWN_PATH_CHARACTERS], error)
            return False
        with suppress(OSError):  # Reading it reports the error
            if self._record_if_elsewhere(include, is_directory=names is not None):
                return True
            if self.reader.passes_elsewhere(include) or (names is None and not self.reader.exists(include)):
                self._record_error(include, FileNotFoundError(f"Included by {path}, but not on this volume"))
        return True

    def _check_empty_include(self, path: str, directory: str) -> None:
        """Note a directory from which a file includes something, but which has nothing of it here."""
        if directory in USUAL_INCLUDE_DIRECTORIES or directory in self._reported:
            return
        with suppress(OSError):  # Listing it reported the error
            if not self._record_if_elsewhere(directory, is_directory=True):
                # sudo and sshd accept this, but another volume may have been mounted there
                error = FileNotFoundError(f"Included by {path}, but nothing of it is on this volume")
                self._record_error(directory, error)

    def _check_not_empty(self, *directories: str, may_be_missing: bool = False) -> None:
        """
        Note the first of the directories that has nothing in it.

        Every ordinary system has something there, so another volume was mounted at that place.
        """
        for directory in directories:
            try:
                if self._record_if_elsewhere(directory, is_directory=True):
                    return
                with os.scandir(self.reader.local_path(directory)) as entries:
                    is_empty = next(entries, None) is None
            except FileNotFoundError:
                is_empty = not may_be_missing
            except Exception as e:
                is_empty = False
                if directory not in self._reported:
                    self._record_error(directory, e)
            if is_empty and directory not in self._reported:
                self._record_error(directory, FileNotFoundError("The files of this directory are not on this volume"))
            if directory in self._reported:
                return

    def _was_examined(
        self, path: str, examined: set[str], is_directory: bool = False, may_be_empty: bool = False
    ) -> bool:
        """Whether a path leads to one of those examined before. If not, it is added to them."""
        with suppress(OSError):  # Reading it reports the error
            local = self.reader.local_path(path)
            if local in examined:
                self._record_if_elsewhere(path, is_directory, may_be_empty)
                return True
            examined.add(local)
        return False

    def _is_masked(self, unit: str) -> bool:
        """Whether a systemd unit is disabled, which is done by linking it to /dev/null."""
        directories = SYSTEMD_DIRECTORIES
        try:
            if not unit.startswith(SYSTEMD_MANAGED_DIRECTORIES):
                mount = str(Path(self.reader.get_access_path()))
                directories += (self.reader.local_path(os.path.dirname(unit))[len(mount):],)
            return self.reader.leads_to_dev_null(unit, directories)
        except OSError:
            return False

    def _installed_unit_directories(self) -> set[str]:
        """Return where on the volume the services of packages are, if there are any."""
        installed = set()
        for directory in SYSTEMD_DIRECTORIES + SYSTEMD_USER_DIRECTORIES:
            with suppress(OSError):  # Listing it reports the error
                local = self.reader.local_path(directory)
                if any(SERVICE_NAMES.fullmatch(name) for name in os.listdir(local)):
                    installed.add(local)
        return installed

    def _is_removed(self, unit: str, installed: set[str]) -> bool:
        """
        Whether a link leads to a service that a package no longer has.

        Some packages leave such links when they are removed, and so does an administrator
        who deletes a service that is wanted. systemd ignores them.
        """
        with suppress(OSError):  # Reading it reports the error
            if not self.reader.exists(unit) and not self.reader.passes_elsewhere(unit):
                target = os.path.dirname(self.reader.local_path(unit))
                directory = os.path.dirname(unit)
                if WANTED_SERVICES.fullmatch(directory):
                    return target in installed or target == self.reader.local_path(os.path.dirname(directory))
                return target in installed
        return False

    def _service_files(self) -> Iterator[FileEntry]:
        """Return the systemd services, and the files that change them."""
        examined: set[str] = set()
        # (home, "user" for all of them or "system"; name) -> path
        known: dict[tuple[str, str], str] = {}
        wanted: list[tuple[str, FileEntry]] = []
        directories = [("system", name) for name in SYSTEMD_DIRECTORIES + SYSTEMD_MANAGED_DIRECTORIES]
        directories += [("user", name) for name in SYSTEMD_USER_DIRECTORIES]
        in_homes = ((home, f"{home}/{name}") for home in self._homes for name in SYSTEMD_USER_DIRECTORIES_IN_HOMES)
        for owner, directory in chain(directories, in_homes):
            # On most systems, /lib is a link to /usr/lib. The link /etc/xdg/systemd/user leads to
            # /etc/systemd/user, which is often empty.
            is_usual = directory == "/etc/xdg/systemd/user"
            if self._was_examined(directory, examined, is_directory=True, may_be_empty=is_usual):
                continue
            # Not every version of systemd reads these
            may_be_ignored = directory in SYSTEMD_MANAGED_DIRECTORIES or directory.endswith(".control")
            for entry in self._files_in(directory, SERVICE_NAMES):
                # systemd ignores a link that leads nowhere
                if not may_be_ignored and (
                    not entry.is_symlink or self.reader.exists(entry.path) or self._is_masked(entry.path)
                ):
                    known.setdefault((owner, entry.name), entry.path)
                yield entry
            for entry in self._list_directory(directory):
                if SERVICE_DROP_INS.fullmatch(entry.name):
                    yield from self._files_in(entry.path, re.compile(r".*\.conf", re.DOTALL))
                elif WANTED_SERVICES.fullmatch(entry.name) and not self._time_is_up(entry.path):
                    links = self._list_directory(entry.path)
                    wanted.extend((owner, link) for link in links if SERVICE_NAMES.fullmatch(link.name))

        # Up to version 239, systemd also starts a service that is only in one of these. It
        # prefers the target of the link to a template of another name.
        for owner, entry in wanted:
            template = re.sub("@.*", "@.service", entry.name, flags=re.DOTALL)
            owners = {owner} if owner in ("system", "user") else {owner, "user"}
            if any((name, entry.name) in known for name in owners):
                continue
            templates = [known[name, template] for name in owners if (name, template) in known]
            if not any(self._is_same_file(entry.path, path) for path in templates):
                yield entry

    def _is_same_file(self, path: str, other: str) -> bool:
        """Whether two paths lead to the same place."""
        with suppress(OSError):  # Reading it reports the error
            return self.reader.local_path(path) == self.reader.local_path(other)
        return False

    def _get_instance_id(self) -> None:
        """Try to determine EC2 instance ID from cloud-init."""
        for entry in self._list_directory("/var/lib/cloud/instances"):
            if not entry.name.startswith("i-"):
                continue
            if entry.is_directory:
                self._instance_id = entry.name
                self._logger.info("Found instance ID", instance_id=self._instance_id)
                return
            self._record_error(entry.path, NotADirectoryError("Not a directory"))

    def _enumerate_users(self) -> list[Finding]:
        """Enumerate users from passwd/shadow files."""
        findings = []

        owners = {"/root": "root"}  # Checked even if /etc/passwd does not name it

        # Every Linux system has this file. Without it, the homes to examine are not known.
        with suppress(OSError):  # Reading it reports the error
            if not self._record_if_elsewhere("/etc/passwd") and not self._is_present("/etc/passwd"):
                self._record_error("/etc/passwd", FileNotFoundError("This volume has no list of accounts"))

        has_accounts = has_nul = False
        roots: set[tuple[str, str]] = set()
        with_shadow: set[str] = set()  # The lists that refer to another one for the passwords
        for path, line in ((path, line) for path in ACCOUNT_LISTS for line in self._read_records(path)):
            line, nul, _ = line.partition("\0")  # Linux ignores the rest
            has_nul = has_nul or bool(nul)
            parts = line.split(":")
            # Linux accepts an entry that ends after the group, and several entries for one name
            if len(parts) >= 4:
                username, password, uid, gid, _, home, shell = (parts + [""] * 3)[:7]
                is_comment = line.lstrip().startswith("#")
                if path == "/etc/passwd":
                    has_accounts = has_accounts or not is_comment
                if password == "x":
                    with_shadow.add(path)
                owners.setdefault(home, username)
                if USER_ID_OF_ROOT.fullmatch(uid) and username != "root" and not is_comment and (path, username) not in roots:
                    roots.add((path, username))
                    findings.append(Finding(
                        id=create_finding_id("evidence-miner", "root-account", f"{path}:{username}"),
                        type=FindingType.PERSISTENCE,
                        severity=Severity.HIGH,
                        title="Another account has the rights of root",
                        description=f"The account '{username}' has the user ID 0, as root has",
                        file_path=path,
                        tool_name="evidence-miner",
                        rule_name="root-account",
                        mitre_tactic="TA0003",
                        mitre_technique="T1136.001",
                    ))
                # Skip system accounts with nologin shells, and comments
                if shell not in NO_LOGIN and not is_comment:
                    self._users.append({
                        "username": username,
                        "uid": uid,
                        "gid": gid,
                        "home": home,
                        "shell": shell,
                    })

        if "/etc/passwd" not in self._reported:
            if not has_accounts:
                self._record_error("/etc/passwd", ValueError("Does not list any account"))
            elif has_nul:
                self._record_error("/etc/passwd", ValueError("Contains a NUL character, which can hide settings"))

        for directory in ("/etc/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb", "/var/lib/systemd/home", "/var/db", "/var/lib/misc"):
            files = self._files_in(directory, re.compile(r".*\.(?:user|identity)|passwd\.db", re.DOTALL))
            for entry in files:
                self._record_error(entry.path, RuntimeError("Accounts of this kind are not supported"))

        # A server can know more accounts, and a deleted one may have left its home. A directory
        # can also have the homes of a domain, but these must not displace the others.
        in_home = []
        for directory in ("/home", "/var/home"):
            for entry in self._list_directory(directory):
                if entry.name == ".ecryptfs":
                    for home in self._list_directory(entry.path):
                        self._record_error(home.path, RuntimeError("This home is encrypted"))
                elif entry.is_directory or entry.is_symlink:
                    owners.setdefault(entry.path, entry.name)
                    in_home.append(entry.path)
                elif entry.name.endswith(".home"):
                    self._record_error(entry.path, RuntimeError("This home is encrypted, or in a disk image"))

        for directory in in_home:
            for name in self._homes_of_domain(directory):
                owners.setdefault(f"{directory}/{name}", name)

        self._homes = self._locate_homes(owners)

        # Look for password hashes
        for accounts, path in PASSWORD_LISTS.items():
            shadow = self._read_records(path)
            if accounts in with_shadow and not any(shadow) and path not in self._reported:
                error = FileNotFoundError(f"The passwords that {accounts} refers to are not on this volume")
                if not self._record_if_elsewhere(path):
                    self._record_error(path, error)
            findings.extend(self._passwords(path, shadow))

        # Parse sudoers
        for position, (path, rule) in enumerate(self._sudo_rules()):
            if position == MAX_RECORDS:
                error = RuntimeError(f"Only the first {MAX_RECORDS} sudo rules were analyzed, up to this file")
                self._record_error(path, error)
                break
            shown = rule[:MAX_SUDO_RULE_CHARACTERS]
            self._sudoers.append(shown)

            # Finding: Sudoers entry
            if SUDO_NOPASSWD.search(rule) or SUDO_WITHOUT_PASSWORD.match(rule):
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "sudoers-nopasswd", f"{path}:{rule}"),
                    type=FindingType.PRIVILEGE_ESCALATION,
                    severity=Severity.MEDIUM,
                    title="NOPASSWD sudo access configured",
                    description=f"Passwordless sudo access found: {shown}",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="sudoers-nopasswd",
                    mitre_tactic="TA0004",
                    mitre_technique="T1548.003",
                ))

        self._logger.info("Users enumerated", count=len(self._users))
        return findings

    def _passwords(self, path: str, shadow: list[str]) -> Iterator[Finding]:
        """Return a finding for each account that has a password."""
        for line in shadow:
            parts = line.split(":")
            if len(parts) >= 2:
                username = parts[0]
                password_hash = parts[1]

                # Check for set passwords (not locked/disabled)
                if password_hash and password_hash[0] not in ["!", "*", "x"]:
                    self._password_hashes.append(username)

                    # Finding: User has password set
                    yield Finding(
                        id=create_finding_id("evidence-miner", "password-set", f"{path}:{username}"),
                        type=FindingType.CREDENTIAL,
                        severity=Severity.INFO,
                        title=f"User '{username}' has password authentication enabled",
                        description=f"The user account '{username}' has a password hash set in {path}",
                        file_path=path,
                        tool_name="evidence-miner",
                        rule_name="password-set",
                        metadata={"username": username},
                    )

    def _homes_of_domain(self, directory: str) -> Iterator[str]:
        """
        Return the names of the homes in a directory of /home.

        Hosts that belong to a domain can have one for each domain, with the homes in it. If it
        is a home itself, it can have millions of files, so it is not listed as a whole.
        """
        if not self.reader.is_directory(directory):  # Locating the homes reports it
            return
        count = 0
        try:
            local = self.reader.local_path(directory)
            is_home = any(os.path.lexists(os.path.join(local, name)) for name in USUAL_IN_HOMES)
            with os.scandir(local) as entries:
                for entry in entries:
                    if self._time_is_up(directory):
                        return
                    if not entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                        continue
                    if self._is_home_of_domain(f"{directory}/{entry.name}", entry.is_symlink(), is_home):
                        count += 1
                        if count > MAX_HOMES_IN_DIRECTORY:
                            raise RuntimeError(f"Only the first {MAX_HOMES_IN_DIRECTORY} homes in it were examined")
                        yield entry.name
        except (OSError, RuntimeError) as e:
            self._record_error(directory, e)

    def _is_home_of_domain(self, home: str, is_link: bool, in_home: bool) -> bool:
        """
        Whether a directory or a link in a directory of /home is a home with anything to examine.

        Args:
            home: Path within the snapshot
            is_link: Whether it is a link
            in_home: Whether it is in a home, where links to other volumes are usual
        """
        try:
            if not stat.S_ISDIR(os.stat(self.reader.local_path(home)).st_mode):
                return False
        except (FileNotFoundError, NotADirectoryError):
            return is_link and not in_home and not self._is_deleted_below_home(home)
        except OSError as e:  # Reading it reports the error
            return not (in_home and e.errno == errno.ELOOP)
        for name in EXAMINED_IN_HOMES:
            path = f"{home}/{name}"
            try:
                if self.reader.broken_link(path) or os.lstat(self.reader.local_path(path)):
                    return True
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:  # Reading it reports the error
                return True
        return False

    def _is_deleted_below_home(self, link: str) -> bool:
        """Whether the target of a link is missing in a directory of /home that has other files."""
        with suppress(OSError):
            if not self.reader.passes_elsewhere(link):
                directory = os.path.dirname(self.reader.local_path(link))
                homes = [self.reader.local_path(home) for home in ("/home", "/var/home")]
                return any(f"{directory}/".startswith(f"{home}/") for home in homes) and bool(os.listdir(directory))
        return False

    def _sudo_rules(self) -> Iterator[tuple[str, str]]:
        """Return each sudo rule, with the path of its file."""
        sources = [
            ("/etc/sudoers", None),
            ("/etc/sudoers.d", SUDO_INCLUDED_NAMES),
            ("/etc/sudoers-rs", None),  # sudo-rs prefers it to the first
            ("/usr/etc/sudoers", None),  # SUSE uses it if /etc has none
            ("/usr/etc/sudoers.d", SUDO_INCLUDED_NAMES),
        ]
        for path, text in self._config_files(sources, self._read_sudoers, self._sudo_includes, set()):
            for line in re.finditer("[^\n]+", SUDO_CONTINUATION.sub(" ", text)):
                if rule := line[0].strip():
                    yield path, rule

    def _read_sudoers(self, path: str) -> str:
        """Read a sudoers file, without comments."""
        return SUDO_COMMENT.sub(r"\1\2\3", self._read_text(path) or "")

    def _sudo_includes(self, text: str) -> Iterator[tuple[str, Optional[re.Pattern]]]:
        """Return the sources that a sudoers file includes."""
        for include in SUDO_INCLUDE.finditer(text):
            path = re.sub('^"([^"]*)"$', r"\1", include[3])
            if include[1] or include[2]:
                yield path.rstrip("/") or "/", SUDO_INCLUDED_NAMES
            else:
                yield path, None

    def _read_sshd_config(self, path: str) -> str:
        """Read an sshd configuration file, with the lines that sshd sees."""
        text = self._read_text(path) or ""
        if "\0" in text:
            self._record_error(path, RuntimeError("Contains a NUL character, which can hide settings"))
            # sshd ignores the rest of the line and its end, which joins the next line to it
            # without the blanks at its start
            text = re.sub("\0[^\n]*\n?[ \t\r]*", "", text)
        return text

    @staticmethod
    def _sshd_words(value: str, has_comments: bool = True) -> Iterator[str]:
        """
        Return the words of a setting of sshd, without quotes.

        Args:
            value: What follows the keyword
            has_comments: Whether to leave out a comment at the end. Up to version 8, sshd took
                its words as further values.
        """
        for word in SSHD_WORD.finditer(value):
            if has_comments and word[0].startswith("#"):
                return
            yield re.sub("\"([^\"]*)\"|'([^']*)'", r"\1\2", word[0])

    def _sshd_includes(self, text: str) -> Iterator[tuple[str, Optional[re.Pattern]]]:
        """Return the sources that an sshd configuration file includes."""
        for include in SSHD_INCLUDE.finditer(text):
            for word in self._sshd_words(include[1]):
                source = os.path.join("/etc/ssh", word)
                directory, name = os.path.split(source)
                if set("*?") & set(name) and PLAIN_PATH.fullmatch(re.sub("[*?]", "x", name)):
                    # Like sshd, only match a hidden file if the pattern begins with a dot
                    visible = "" if name.startswith(".") else r"(?!\.)"
                    yield directory, re.compile(visible + fnmatch.translate(name))
                else:
                    yield source, None

    def _locate_homes(self, owners: dict[str, str]) -> dict[str, str]:
        """
        Return the home directories that exist, by their real path on the volume.

        That way a directory is examined once, however many ways /etc/passwd spells it.
        """
        mount = str(Path(self.reader.get_access_path()))
        homes: dict[str, str] = {}
        login_homes = {
            user["home"]
            for user in self._users
            if (user["username"], user["uid"], user["home"]) != SUSE_NOBODY
        }
        for home, username in islice(owners.items(), MAX_HOMES):
            if self._time_is_up(home):
                continue
            can_log_in = home in login_homes
            is_elsewhere = False
            try:
                # Service accounts often have their home in memory, but they cannot log in
                is_elsewhere = self._record_if_elsewhere(home, is_directory=True, may_be_empty=not can_log_in)
                if not is_elsewhere and self.reader.passes_elsewhere(home, may_end_in_memory=not can_log_in):
                    self._record_error(home, FileNotFoundError("Only the running host knew where this path leads"))
                    is_elsewhere = True
                is_empty = True
                with suppress(FileNotFoundError):  # Many service accounts have no home
                    local = self.reader.local_path(home)
                    if stat.S_ISDIR(os.stat(local).st_mode):
                        homes.setdefault(local[len(mount):], username)
                        self._open_first_file(local)
                        with os.scandir(local) as entries:  # Reads only the first of many
                            is_empty = next(entries, None) is None
                    elif not can_log_in and not is_elsewhere and not self.reader.passes_elsewhere(home):
                        self._record_error(home, NotADirectoryError("Not a directory"))
                if can_log_in and is_empty and not is_elsewhere:
                    # An empty directory may be where another volume was mounted
                    self._record_error(home, FileNotFoundError("The files of this home are not on this volume"))
            except Exception as e:
                if not is_elsewhere and home not in self._reported:
                    self._record_error(home, e)

        if len(owners) > MAX_HOMES:
            error = RuntimeError(f"Only the first {MAX_HOMES} home directories were examined")
            self._record_error("/etc/passwd", error)
        return homes

    @staticmethod
    def _open_first_file(directory: str) -> None:
        """Open one of the first files in a home, which fails if it is encrypted."""
        with os.scandir(directory) as entries:
            for entry in islice(entries, 100):
                if entry.is_file(follow_symlinks=False):
                    os.close(os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK))
                    return

    @staticmethod
    def _until(deadline: float, chunks: Iterator[bytes]) -> Iterator[bytes]:
        """Return the parts of a file that can be read in time."""
        for chunk in chunks:
            if time.monotonic() > deadline:
                raise TimeoutError("Too large to be read completely")
            yield chunk

    def _copy_logins(self, path: str, compression: Optional[str], copy: str) -> None:
        """
        Copy the login records of a history to a file that `last` can read.

        `last` would stop at a block that it cannot read, garble damaged records and those of
        an ARM processor, and say nothing about it.
        """
        deadline = time.monotonic() + LOGIN_TIME_LIMIT
        if compression is None:
            chunks = self._until(deadline, self.reader.read_file_chunked(path, 4096))  # A read error costs a whole part
        elif compression in DECOMPRESSORS:
            chunks = (chunk for _, chunk in read_log(self.reader.regular_file(path), compression, deadline))
        else:
            raise ValueError("This compression is not supported")
        with open(copy, "wb") as records:
            for count, record in enumerate(login_records(chunks)):
                if count == MAX_LOGIN_RECORDS:
                    raise RuntimeError(f"Only the first {MAX_LOGIN_RECORDS} login records were analyzed")
                records.write(record)

    def _list_logins(self, path: str, compression: Optional[str]) -> list[str]:
        """Return the logins in a history, or in the part of it that can be read."""
        try:
            if self._record_if_elsewhere(path):
                self._reported.add(path)
            with tempfile.TemporaryDirectory() as directory:
                copy = os.path.join(directory, "wtmp")
                try:
                    self._copy_logins(path, compression, copy)
                except Exception as e:
                    if path not in self._reported:
                        self._record_error(path, e)
                    if not os.path.exists(copy):
                        return []
                result = subprocess.run(
                    # The default format has no year and no time zone
                    ["last", "--time-format", "iso", "-f", copy, "-n", str(MAX_RECORDS)],
                    env={**os.environ, "TZ": "UTC"},
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=LOGIN_TIME_LIMIT,
                )
            if result.returncode != 0:
                raise RuntimeError(f"last failed: {result.stderr.strip()}")
            if result.stderr.strip() and path not in self._reported:
                self._record_error(path, RuntimeError(result.stderr.strip()[:500]))
        except Exception as e:
            if path not in self._reported:
                self._record_error(path, e)
            return []
        # The last line says when the file begins
        return [line for line in result.stdout.splitlines() if line][:-1]

    def _analyze_login_history(self) -> list[Finding]:
        """Analyze login history from wtmp, and from the files that it was rotated to."""
        self._check_logs()
        findings = []
        logins: list[tuple[str, str]] = []  # (path, line)
        for entry in self._files_in("/var/log", LOGIN_HISTORY_NAMES):
            if self._time_is_up(entry.path):
                continue
            compression = LOGIN_HISTORY_NAMES.fullmatch(entry.name)[1]
            lines = self._list_logins(entry.path, compression)
            if len(logins) + len(lines) >= MAX_RECORDS:
                self._record_error(entry.path, RuntimeError(f"Only {MAX_RECORDS} logins were analyzed"))
            logins.extend((entry.path, line) for line in lines[:MAX_RECORDS - len(logins)])
        self._login_history = [line for _, line in logins]

        # Look for suspicious patterns
        for path, line in logins:
            # Root login from remote
            if line.startswith("root") and "pts/" in line:
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "root-remote-login", f"{path}:{line}"),
                    type=FindingType.SUSPICIOUS_FILE,
                    severity=Severity.MEDIUM,
                    title="Root login from remote session",
                    description=f"Root user logged in via pseudo-terminal: {line}",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="root-remote-login",
                    mitre_tactic="TA0001",
                    mitre_technique="T1078",
                ))

        return findings

    def _peek(self, path: str, max_bytes: int = MAX_ARTIFACT_MB * 1024 * 1024) -> Optional[bytes]:
        """Read the start of a file that only helps to understand others, so no error is noted."""
        with suppress(OSError):
            return self.reader.read_file(path, max_bytes)
        return None

    def _expected_logs(self) -> set[str]:
        """Return the names of the logs that this system writes, as its settings say."""
        settings = next(filter(None, map(self._peek, LOGIN_LOG_SETTINGS)), b"")
        names = set(LOGIN_LOGS.findall(settings))
        if self.reader.exists("/usr/sbin/rsyslogd"):
            paths = ["/etc/rsyslog.conf"]
            with suppress(OSError):
                entries = self.reader.list_directory("/etc/rsyslog.d")
                paths.extend(entry.path for entry in entries[:MAX_INCLUDES] if entry.name.endswith(".conf"))
            for path in paths:
                names.update(SYSTEM_LOGS.findall(self._peek(path) or b""))
        return {name.decode() for name in names}

    def _check_logs(self) -> None:
        """Note the logs that this system writes, but which are missing or were emptied."""
        machine_id = self._peek("/etc/machine-id")
        if machine_id is not None and machine_id.strip() in (b"", b"uninitialized"):
            return  # An image that was never started
        if "/var/log" in self._reported:
            return
        with suppress(OSError):
            entries = self.reader.list_directory("/var/log")
            has_failed_logins = has_gap = False
            for name in sorted(self._expected_logs(), key=lambda name: (name == "btmp", name)):
                path = f"/var/log/{name}"
                rotated = [e for e in entries if re.match(rf"{re.escape(name)}[-.]\d", e.name) and e.is_file]
                has_older = any(e.size for e in rotated)
                try:
                    if self._record_if_elsewhere(path):
                        continue
                    content = self.reader.read_file(path, MAX_ARTIFACT_MB * 1024 * 1024)
                    has_failed_logins = has_failed_logins or b"Failed password" in content
                    if content.strip(b"\0 \t\r\n"):
                        continue
                    if name == "btmp" and not has_failed_logins and not has_gap:
                        continue
                    # After a rotation, a log is empty until something happens. The new file is made at
                    # the time when the old one gets its new name, so a later change is another one.
                    # An old one that is empty only counts if it was renamed, not emptied, at that time.
                    stats = [os.stat(self.reader.local_path(e.path)) for e in rotated]
                    times = [s.st_ctime for s in stats if s.st_size or s.st_ctime - s.st_mtime > 3600]
                    if has_older and os.stat(self.reader.local_path(path)).st_mtime < max(times) + 3600:
                        continue
                    error = "This log is empty, although this system writes to it. It may have been cleared"
                except FileNotFoundError:
                    error = "This log is missing, although this system writes it. It may have been deleted"
                    if not has_older and not name.endswith("tmp") and self._is_masked(RSYSLOG):
                        error = "This log is missing. rsyslog is switched off, so it was deleted, or was never written"
                except OSError as e:
                    error = str(e)
                has_gap = True
                if path not in self._reported:
                    self._record_error(path, RuntimeError(error))

    def _extract_ssh_artifacts(self) -> list[Finding]:
        """Extract SSH keys and configuration."""
        findings = []

        # Check each user's .ssh directory
        for home, username in self._homes.items():

            for entry in self._files_in(f"{home}/.ssh", subdirectories=SSH_SUBDIRECTORIES):
                content = self._read_text(entry.path)
                if content is None:
                    continue
                self._ssh_keys.setdefault(username, []).append(entry.path)

                # Finding: Private key without passphrase
                if entry.name in ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]:
                    if "ENCRYPTED" not in content:
                        findings.append(Finding(
                            id=create_finding_id("evidence-miner", "unencrypted-key", entry.path),
                            type=FindingType.CREDENTIAL,
                            severity=Severity.HIGH,
                            title=f"Unencrypted SSH private key for '{username}'",
                            description=f"SSH private key without passphrase protection found at {entry.path}",
                            file_path=entry.path,
                            tool_name="evidence-miner",
                            rule_name="unencrypted-ssh-key",
                            mitre_tactic="TA0006",
                            mitre_technique="T1552.004",
                        ))

                # Finding: Authorized keys
                if entry.name in ("authorized_keys", "authorized_keys2"):
                    key_count = len([l for l in content.splitlines() if l.strip() and not l.startswith("#")])
                    findings.append(Finding(
                        id=create_finding_id("evidence-miner", "authorized-keys", entry.path),
                        type=FindingType.PERSISTENCE,
                        severity=Severity.INFO,
                        title=f"SSH {entry.name} for '{username}' ({key_count} keys)",
                        description=f"Found {key_count} authorized SSH keys for user {username}",
                        file_path=entry.path,
                        tool_name="evidence-miner",
                        rule_name="authorized-keys",
                        metadata={"key_count": key_count},
                    ))

        for directory in CREDENTIAL_DIRECTORIES:
            for entry in self._files_in(directory, CREDENTIALS_WITH_KEYS):
                self._record_error(entry.path, RuntimeError("The keys that systemd gives to sshd were not analyzed"))

        # Check global SSH config
        sources = [
            (f"{etc}/ssh/{name}", names)
            for etc in ("/etc", "/usr/etc")  # SUSE uses the second if /etc has none
            for name, names in (("sshd_config", None), ("sshd_config.d", SSHD_INCLUDED_NAMES))
        ]
        for path, text in self._config_files(sources, self._read_sshd_config, self._sshd_includes, set()):
            findings.extend(self._sshd_text_findings(path, text))
        return findings

    def _sshd_text_findings(self, path: str, text: str) -> list[Finding]:
        """Check settings of sshd that a file has."""
        findings = []
        if text:
            # Check for insecure settings. sshd ignores case, and accepts "=" and quotes in
            # many places. The patterns stay within a line: with \s, every blank line would
            # start a search through all that follow it.
            sshd_config = re.sub("[\"']", "", text)
            flags = re.IGNORECASE | re.MULTILINE

            # Only the keys in ~/.ssh are examined
            settings = SSHD_KEY_FILES.finditer(text)
            named = (name for setting in settings for name in self._sshd_words(setting[1], has_comments=False))
            other = next((name for name in named if not SSHD_USUAL_KEY_FILES.fullmatch(name)), None)
            if other and other[:MAX_SHOWN_PATH_CHARACTERS] not in self._reported:
                error = RuntimeError(f"{path} names this file of SSH keys, which was not analyzed")
                self._record_error(other[:MAX_SHOWN_PATH_CHARACTERS], error)

            # sshd also accepts the keys that a program prints, or that a trusted key has signed
            for setting, usual, rule, title, severity in (
                (SSHD_KEYS_COMMAND, SSHD_USUAL_KEYS_COMMAND, "sshd-keys-command",
                 "SSH keys come from an unusual program", Severity.MEDIUM),
                (SSHD_TRUSTED_CA, re.compile("none", re.IGNORECASE), "sshd-trusted-ca",
                 "SSH accepts every key that a trusted key has signed", Severity.INFO),
            ):
                for match in setting.finditer(text):
                    words = list(self._sshd_words(match[1])) or ["none"]
                    source = words[0]
                    if usual.fullmatch(" ".join(words)) or (rule, source) in self._sources_of_keys:
                        continue
                    if len(self._sources_of_keys) == MAX_INCLUDES:
                        if path not in self._reported:
                            error = RuntimeError(f"Only the first {MAX_INCLUDES} sources of SSH keys were noted")
                            self._record_error(path, error)
                        break
                    self._sources_of_keys.add((rule, source))
                    self._check_include(path, source, None)
                    if not self.reader.exists(source):
                        continue
                    findings.append(Finding(
                        id=create_finding_id("evidence-miner", rule, source),
                        type=FindingType.PERSISTENCE,
                        severity=severity,
                        title=title,
                        description=f"{path} names {source}, with which others can log in",
                        file_path=source,
                        tool_name="evidence-miner",
                        rule_name=rule,
                        mitre_tactic="TA0003",
                        mitre_technique="T1098.004",
                    ))

            if re.search(r"^[ \t\r=]*PermitRootLogin[ \t\r=]*yes", sshd_config, flags):
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "sshd-root-login", path),
                    type=FindingType.CONFIGURATION_ISSUE,
                    severity=Severity.MEDIUM,
                    title="SSH root login enabled",
                    description="SSH daemon configured to allow direct root login",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="sshd-root-login",
                ))

            if re.search(r"^[ \t\r=]*PasswordAuthentication[ \t\r=]*yes", sshd_config, flags):
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "sshd-password-auth", path),
                    type=FindingType.CONFIGURATION_ISSUE,
                    severity=Severity.LOW,
                    title="SSH password authentication enabled",
                    description="SSH daemon configured to allow password authentication",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="sshd-password-auth",
                ))

        return findings

    @staticmethod
    def _unit_text(content: str) -> str:
        """Return the text of a systemd unit without comments, and with each setting in one line."""
        lines = []
        start_of_line = ""
        for line in UNIT_LINE_END.split(content):
            line = line.lstrip(" \t")
            if line.startswith(("#", ";")):  # Also between the parts of a line
                continue
            backslashes = len(line) - len(line.rstrip("\\"))
            if backslashes % 2:
                lines.append(start_of_line + line[:-1])
                start_of_line = " "
            else:
                lines.append(f"{start_of_line}{line}\n")
                start_of_line = ""
        return "".join(lines)

    @staticmethod
    def _without_escapes(text: str) -> str:
        """Return a text of a unit without quotes, and with the characters that its escapes stand for."""
        text = re.sub(
            r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U0*([0-9a-fA-F]{2}))",
            lambda escape: chr(int(escape[1] or escape[2] or escape[3], 16)), text,
        )
        text = re.sub(r"\\([0-7]{3})", lambda escape: chr(int(escape[1], 8)), text)
        return re.sub("[\"'\\\\]", "", re.sub(r"\\[stnrabfv]", " ", text))

    @staticmethod
    def _unit_name(path: str) -> str:
        """Return the name of the unit that a file defines or changes."""
        directory, name = os.path.split(path)
        return name if SERVICE_NAMES.fullmatch(name) else os.path.basename(directory).removesuffix(".d")

    @classmethod
    def _unit_or_template(cls, path: str) -> str:
        """Return the name of the unit of a file, or of the template that it is made from."""
        return re.sub("@.*", "@.service", cls._unit_name(path), flags=re.DOTALL)

    def _may_name_sshd(self, path: str, text: str) -> bool:
        """Whether a text of a unit has the name of sshd, or can have it once the unit has its own name."""
        plain = self._without_escapes(text)
        stem = self._unit_name(path).removesuffix(".service")
        prefix, _, instance = stem.partition("@")
        known = {"%": "%", "N": stem, "n": f"{stem}.service", "p": prefix, "j": prefix.rpartition("-")[2], "i": instance or "%i"}
        for escaped, unescaped in ("pP", "jJ", "iI"):
            known[unescaped] = self._without_escapes(known[escaped].replace("-", "/"))
        # The unit can also have other names, or one that only the running host knew
        return bool(
            SSHD_NAME.search(re.sub("%(.)", lambda specifier: known.get(specifier[1], specifier[0]), plain))
            or NAME_WITH_SPECIFIER.search(plain.replace("%%", "\0"))
        )

    def _sets_variables(self, path: str, command: str) -> bool:
        """Whether a command of a service may set variables of sshd, or in a way that is not known."""
        plain = self._without_escapes(command)
        if not SET_ENVIRONMENT.search(plain):
            return False
        if "/systemd/user" in path and "--system" not in plain:
            # Without --user, the services of users also ask the systemd of the host
            programs = len(re.findall(r"(?:system|bus)ctl(?![\w-])", plain))
            if programs == len(re.findall(r"(?:system|bus)ctl\s+--user\s", plain)) and (programs or "--session" in plain):
                return False
        return not (PLAIN_SET_ENVIRONMENT.fullmatch(plain) or USUAL_SET_ENVIRONMENT.fullmatch(plain))

    def _record_sshd_options(self, path: str) -> None:
        """Note a file with options of sshd that were not examined."""
        if path not in self._reported:
            self._record_error(path, RuntimeError("This may start sshd with options that were not analyzed"))

    def _starts_sshd(self, path: str, commands: list[str]) -> bool:
        """Whether a service may start sshd. Unless it does so in a usual way, the file is noted."""
        others = [command for command in commands if not USUAL_SSHD_COMMAND.fullmatch(command)]
        usual = len(others) < len(commands)
        unusual = any(
            self._may_name_sshd(path, command) and not HARMLESS_COMMAND.fullmatch(command) for command in others
        )
        # Many places can set the variables of a user, or change a service through a part of its name
        is_drop_in = not SERVICE_NAMES.fullmatch(os.path.basename(path))
        if usual and ("/systemd/user" in path or (is_drop_in and self._unit_name(path) not in SSHD_UNITS)):
            unusual = True
        if unusual:
            self._record_sshd_options(path)
        return unusual or usual

    @staticmethod
    def _is_usual_variable(text: str) -> bool:
        """Whether a setting of a unit gives no variable to sshd, or only one with usual options."""
        variable = SSHD_VARIABLE.fullmatch(text)
        return variable is not None and USUAL_SSHD_OPTIONS.fullmatch(f" {variable[3]}") is not None

    def _check_sshd_environment(self, paths: list[str]) -> None:
        """Note what may give unusual options to sshd: files of services, of systemd, or with variables."""
        settings_of_system = []
        examined: set[str] = set()  # On most systems, /lib is a link to /usr/lib
        for path in SYSTEM_SETTINGS:
            if not self._was_examined(path, examined):
                settings_of_system.append(path)
            if not self._was_examined(f"{path}.d", examined, is_directory=True):
                files = self._files_in(f"{path}.d", re.compile(r".*\.conf", re.DOTALL))
                settings_of_system.extend(entry.path for entry in files)

        environment_files = dict.fromkeys(SSHD_OPTION_FILES)  # A dictionary keeps the order
        for path in chain(paths, settings_of_system):
            content = self._unit_text(self._read_text(path) or "")
            settings = UNIT_ENVIRONMENT.findall(content)
            for text in (value for is_file, value in settings if not is_file):
                is_mentioned = MENTIONS_SSHD_VARIABLE.search(self._without_escapes(text))
                if self._may_name_sshd(path, text) or (is_mentioned and not self._is_usual_variable(text)):
                    self._record_sshd_options(path)
            if UNIT_ISOLATION.search(content) and path not in self._reported:
                self._record_error(path, RuntimeError("The files or variables that this gives to sshd were not analyzed"))
            for is_file, value in settings:
                if is_file and value.strip():
                    self._add_environment_file(path, value.strip().removeprefix("-"), environment_files)

        for path in environment_files:
            for line in re.split("[\r\n]+", self._read_text(path) or ""):
                line = line.strip(" \t").removeprefix("export ")
                # Only a shell, which reads the usual files, does something with a line without "="
                if not line or line[0] in "#;" or ("=" not in line and path not in SSHD_OPTION_FILES):
                    continue
                is_mentioned = MENTIONS_SSHD_VARIABLE.search(line)
                is_usual = FILE_VARIABLE.fullmatch(line) and not SSHD_NAME.search(line)
                if not is_usual or (is_mentioned and not self._is_usual_variable(line)):
                    self._record_sshd_options(path)

    def _add_environment_file(self, unit: str, path: str, environment_files: dict[str, None]) -> None:
        """Note a file with variables of sshd, or report it if the running host may have had it elsewhere."""
        if path in environment_files:
            return
        if len(environment_files) == MAX_INCLUDES:
            self._record_sshd_options(unit)
            return
        environment_files[path] = None
        with suppress(OSError):  # Reading it reports the error
            is_plain = PLAIN_PATH.fullmatch(path) is not None
            if not is_plain or not self.reader.is_directory(os.path.dirname(path)) or self.reader.passes_elsewhere(path):
                error = FileNotFoundError(f"Named by {unit}, but not on this volume")
                self._record_error(path[:MAX_SHOWN_PATH_CHARACTERS], error)

    def _read_shell_histories(self) -> list[Finding]:
        """Look for the commands of an attacker in the shell histories of all homes."""
        findings = []
        for path in (f"{home}/{name}" for home in self._homes for name in SHELL_HISTORIES):
            attack = find_attack(self._read_text(path) or "")
            if attack:
                reason, command = attack
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "shell-history-attack", path),
                    type=FindingType.SUSPICIOUS_FILE,
                    severity=Severity.HIGH,
                    title=f"Shell history has a command that {reason}",
                    description=f"The first such command: {command}",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="shell-history-attack",
                    mitre_tactic="TA0002",
                    mitre_technique="T1059.004",
                ))
        return findings

    def _review_services(self) -> list[Finding]:
        """Review service configurations."""
        findings = []

        for service, path in (
            ("nginx", "/etc/nginx/nginx.conf"),
            ("httpd", "/etc/httpd/conf/httpd.conf"),
            ("apache2", "/etc/apache2/apache2.conf"),  # Debian
            ("apache2", "/etc/apache2/httpd.conf"),  # SUSE
        ):
            if self._read_text(path) is not None:
                self._services[service] = True

        return findings

    def _list_commands(self, path: str, commands: Iterable[str]) -> dict:
        """Return the commands of a file for the raw results."""
        commands = iter(commands)
        listed = [
            command.strip()[:MAX_LISTED_COMMAND_CHARACTERS]
            for command in islice(commands, min(self._commands_to_list, MAX_LISTED_COMMANDS_OF_FILE))
        ]
        self._commands_to_list -= len(listed)
        return {"path": path, "commands": listed, "commands_not_listed": sum(1 for _ in commands)}

    @staticmethod
    def _jobs(path: str, content: str) -> list[str]:
        """Return the commands of a crontab without their schedules, or a script as a whole."""
        for paths, schedule in CRON_SCHEDULES:
            if paths.fullmatch(path):
                content = END_OF_JOB.sub("", schedule.sub("", content))
                jobs = [line[1] for line in islice(COMMAND_LINE.finditer(content), MAX_REVIEWED_JOBS + 1)]
                return jobs if len(jobs) <= MAX_REVIEWED_JOBS else [content]
        return [content]

    @staticmethod
    def _review(texts: Iterable[str]) -> Optional[tuple[Severity, str, str]]:
        """Return the most suspicious thing that some commands do."""
        reviews = filter(None, map(review_commands, texts))
        return min(reviews, key=lambda review: review[0] != Severity.HIGH, default=None)

    def _find_automation(self) -> list[Finding]:
        """Find cron jobs, systemd services, and startup scripts."""
        findings = []

        # System crontabs
        crontabs = ["/etc/crontab", "/etc/anacrontab"]
        crontab_directories = [
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/var/spool/cron",
            "/var/spool/cron/crontabs",
            "/var/spool/cron/tabs",
            # Jobs of at, on Red Hat, SUSE and Debian systems
            "/var/spool/at",
            "/var/spool/atjobs",
            "/var/spool/cron/atjobs",
        ]

        for path in self._artifact_files(crontabs, crontab_directories):
            content = self._read_text(path)
            if content is None:
                continue
            lines = (line[1] for line in COMMAND_LINE.finditer(content))
            if JOBS_OF_AT.fullmatch(path):
                lines = (line for line in lines if not VARIABLE_OF_AT.fullmatch(line))
            self._cron_jobs.append(self._list_commands(path, lines))

            review = self._review(self._jobs(path, content))
            if review:
                severity, reason, command = review
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "suspicious-cron", path),
                    type=FindingType.PERSISTENCE,
                    severity=severity,
                    title=f"{'Suspicious cron job' if severity == Severity.HIGH else 'Cron job'}: {Path(path).name}",
                    description=f"Cron job {reason}: {command}",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="suspicious-cron",
                    mitre_tactic="TA0003",
                    mitre_technique="T1053.003",
                ))

        # Systemd services
        installed = self._installed_unit_directories()
        sshd_units = set(SSHD_UNITS)
        known_units: set[str] = set()  # Those of the system whose own file was read
        aliases: dict[str, set[str]] = {}  # Name of a unit -> names of links to it, and of what it leads to
        with_environment = []
        for entry in self._service_files():
            if self._time_is_up(entry.path):
                continue
            unit = self._unit_or_template(entry.path)
            is_unit_of_system = "/systemd/user" not in entry.path and SERVICE_NAMES.fullmatch(entry.name)
            if self._is_masked(entry.path):
                if is_unit_of_system:
                    known_units.add(unit)
                continue
            if entry.symlink_target:  # systemd only takes the name of what it leads to
                target = self._unit_or_template(entry.symlink_target)
                aliases.setdefault(target, set()).add(unit)
                aliases.setdefault(unit, set()).add(target)
            if entry.is_symlink and self._is_removed(entry.path, installed):
                continue
            text = self._read_text(entry.path)
            if text is not None and is_unit_of_system:
                known_units.add(unit)
            content = self._unit_text(text or "")
            if UNIT_INCLUDE.search(content):
                self._record_error(entry.path, RuntimeError("Includes another file, which was not analyzed"))
            if UNIT_ENVIRONMENT.search(content) or UNIT_ISOLATION.search(content):
                with_environment.append(entry.path)

            variables = "\n".join(value for is_file, value in UNIT_ENVIRONMENT.findall(content) if not is_file)
            commands = UNIT_COMMAND.findall(content)
            if self._may_name_sshd(entry.path, variables) or any(self._sets_variables(entry.path, c) for c in commands):
                self._record_sshd_options(entry.path)
            if self._starts_sshd(entry.path, commands):
                sshd_units.add(unit)

            if commands:
                self._systemd_services.append(self._list_commands(entry.path, commands))

            # Look for suspicious commands. A unit can have several.
            settings = "\n".join([variables, *(c for c in commands if not USUAL_UNIT_COMMAND.fullmatch(c.strip()))])
            settings = settings.replace("%T", "/tmp").replace("%V", "/var/tmp")
            review = self._review(dict.fromkeys([settings, self._without_escapes(settings)]))
            if not review and (temporary := MENTIONS_TEMPORARY.search(settings)):
                review = Severity.LOW, "uses a temporary place", temporary[0][:MAX_SHOWN_CHARACTERS]
            if review:
                severity, reason, command = review
                directory, name = os.path.split(entry.path)
                service = name if SERVICE_NAMES.fullmatch(name) else f"{os.path.basename(directory)}/{name}"
                is_suspicious = severity == Severity.HIGH
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "suspicious-service", entry.path),
                    type=FindingType.PERSISTENCE,
                    severity=severity,
                    title=f"{'Suspicious systemd service' if is_suspicious else 'Systemd service'}: {service}",
                    description=f"Service {reason}: {command}",
                    file_path=entry.path,
                    tool_name="evidence-miner",
                    rule_name="suspicious-systemd-service",
                    mitre_tactic="TA0003",
                    mitre_technique="T1543.002",
                ))

        pending = list(sshd_units)
        while pending:
            names = aliases.pop(pending.pop(), set())
            sshd_units.update(names)
            pending.extend(names)
        # What changes a service can be below any of its names, also below a part of one. It is left
        # out only if it surely belongs to another service. The variables of users were noted above.
        self._check_sshd_environment([
            path for path in with_environment
            if "/systemd/user" not in path and (
                (unit := self._unit_or_template(path)) in sshd_units or not (
                    SERVICE_NAMES.fullmatch(os.path.basename(path))
                    or (unit in known_units and not re.search(r"-@?\.service$", unit))
                )
            )
        ])

        # rc.local and init scripts
        startup_paths = ["/etc/rc.local", "/etc/rc.d/rc.local"]
        examined: set[str] = set()
        for startup_path in startup_paths:
            if self._was_examined(startup_path, examined):
                continue  # On Red Hat systems, one is a link to the other
            content = self._read_text(startup_path)
            if content is None:
                continue
            lines = (line[1] for line in COMMAND_LINE.finditer(content))
            self._startup_scripts.append(self._list_commands(startup_path, lines))

            # Check for non-default content
            if STARTUP_COMMAND.search(content):
                severity, description = Severity.MEDIUM, "The rc.local startup script contains custom commands"
                review = self._review([content])
                if review and review[0] == Severity.HIGH:
                    severity, reason, command = review
                    description = f"The rc.local startup script {reason}: {command}"
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "rc-local-modified", startup_path),
                    type=FindingType.PERSISTENCE,
                    severity=severity,
                    title="Modified rc.local startup script",
                    description=description,
                    file_path=startup_path,
                    tool_name="evidence-miner",
                    rule_name="rc-local-modified",
                    mitre_tactic="TA0003",
                    mitre_technique="T1037.004",
                ))

        findings.extend(self._review_other_automation())
        return findings

    def _other_scripts(self) -> Iterator[tuple[str, str, str, Optional[Severity]]]:
        """Return the rule, path and commands of other automation, and how unusual it is at all."""
        examined: set[str] = set()
        for directory in UDEV_DIRECTORIES:
            if self._was_examined(directory, examined, is_directory=True, may_be_empty=True):
                continue
            for entry in self._files_in(directory, re.compile(r".*\.rules", re.DOTALL)):
                if entry.is_symlink and self._is_masked(entry.path):
                    continue
                text = UDEV_CONTINUATION.sub("", UDEV_COMMENT.sub("", self._read_text(entry.path) or ""))
                commands = [command.replace('\\"', '"') for command in UDEV_COMMAND.findall(text)]
                is_usual = all(map(USUAL_UDEV_COMMAND.fullmatch, commands)) or not directory.startswith(OF_ADMINISTRATOR)
                yield "udev-rule", entry.path, "\n".join(commands), None if is_usual else Severity.MEDIUM

        for directory in INIT_SCRIPT_DIRECTORIES:
            if self._was_examined(directory, examined, is_directory=True, may_be_empty=True):
                continue
            for entry in self._files_in(directory, subdirectories=re.compile(".*", re.DOTALL)):
                if not (entry.is_symlink and self._is_masked(entry.path)):
                    yield "init-script", entry.path, self._read_text(entry.path) or "", None

        for entry in self._files_in("/etc/update-motd.d"):
            is_usual = USUAL_MOTD_SCRIPTS.fullmatch(entry.name)
            yield "motd-script", entry.path, self._read_text(entry.path) or "", None if is_usual else Severity.LOW

        for directory in GENERATOR_DIRECTORIES:
            if self._was_examined(directory, examined, is_directory=True, may_be_empty=True):
                continue
            for entry in self._files_in(directory):
                if entry.is_symlink and self._is_masked(entry.path):
                    continue
                is_text = self._peek(entry.path, 4) != b"\x7fELF"
                text = self._read_text(entry.path) or "" if is_text else ""
                severity = Severity.MEDIUM if directory.startswith(OF_ADMINISTRATOR) else None
                yield "systemd-generator", entry.path, text, severity

    def _review_other_automation(self) -> list[Finding]:
        """Find suspicious programs that udev, a login or systemd starts."""
        kinds = {
            "udev-rule": ("Rule of udev", "runs when a device appears", "T1546.017"),
            "init-script": ("Init script", "runs as root at every boot", "T1037.004"),
            "motd-script": ("Script of the login message", "runs as root at every login", "T1546"),
            "systemd-generator": ("Generator of systemd", "runs early in every boot", "T1543.002"),
        }
        findings = []
        for rule, path, commands, severity in self._other_scripts():
            listed = self._list_commands(path, (line[1] for line in COMMAND_LINE.finditer(commands)))
            if rule != "udev-rule" or commands:
                self._other_automation.append(listed)
            kind, when, technique = kinds[rule]
            description = f"This is not one of the usual programs here. It {when}"
            review = self._review([commands])
            if review and review[0] == Severity.HIGH:
                severity, reason, command = review
                description = f"It {when}, and {reason}: {command}"
            if severity:
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", rule, path),
                    type=FindingType.PERSISTENCE,
                    severity=severity,
                    title=f"{kind}: {os.path.basename(path)}",
                    description=description,
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name=rule,
                    mitre_tactic="TA0003",
                    mitre_technique=technique,
                ))
        return findings

    def _setuid_files(self) -> Iterator[tuple[str, int, bool]]:
        """Return the path and size of setuid programs in usual places, and whether users can write there."""
        homes = [home for home in self._homes if home == "/root" or home.startswith(("/home/", "/var/home/"))]
        pending = [(directory, False) for directory in (*PROGRAM_DIRECTORIES, *OTHER_DIRECTORIES)]
        pending += [(directory, True) for directory in (*TEMPORARY_DIRECTORIES, *homes)]
        examined: set[str] = set()
        for directory, is_open in pending:
            try:
                local = self.reader.local_path(directory)
                if local in examined:  # /bin is often a link
                    continue
                examined.add(local)
                below = 0
                with os.scandir(local) as entries:  # There can be millions
                    for entry in entries:
                        if self._time_is_up(directory):
                            return
                        path = f"{directory.rstrip('/')}/{entry.name}"
                        if entry.is_dir(follow_symlinks=False):
                            if directory in TEMPORARY_DIRECTORIES:
                                below += 1
                                if below <= MAX_OPEN_DIRECTORIES:
                                    pending.append((path, True))  # The loop goes on with these
                        elif entry.is_file(follow_symlinks=False):
                            status = entry.stat(follow_symlinks=False)
                            if status.st_mode & stat.S_ISUID:
                                yield path, status.st_size, is_open
                if below > MAX_OPEN_DIRECTORIES:
                    error = f"Only the first {MAX_OPEN_DIRECTORIES} directories were searched for setuid programs"
                    self._record_error(directory, RuntimeError(error))
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as e:
                if directory not in self._reported:
                    self._record_error(directory, e)

    def _is_copy_of_shell(self, path: str, size: int) -> bool:
        """Whether a program is the same as one of the shells."""
        for shell in SHELL_PROGRAMS:
            with suppress(OSError):
                if os.path.getsize(self.reader.local_path(shell)) == size:
                    max_bytes = MAX_ARTIFACT_MB * 1024 * 1024
                    if self.reader.read_file(shell, max_bytes) == self.reader.read_file(path, max_bytes):
                        return True
        return False

    def _find_privileges(self) -> list[Finding]:
        """Find what gives the rights of root to every user or program."""
        findings = []

        libraries = PRELOADED.findall(self._read_text("/etc/ld.so.preload") or "")
        if libraries:
            findings.append(Finding(
                id=create_finding_id("evidence-miner", "ld-so-preload", "/etc/ld.so.preload"),
                type=FindingType.PERSISTENCE,
                severity=Severity.HIGH,
                title="All programs load an additional library",
                description=f"The first line of /etc/ld.so.preload: {libraries[0][:MAX_LISTED_COMMAND_CHARACTERS]}",
                file_path="/etc/ld.so.preload",
                tool_name="evidence-miner",
                rule_name="ld-so-preload",
                mitre_tactic="TA0003",
                mitre_technique="T1574.006",
            ))

        for path, size, is_open in self._setuid_files():
            if len(self._setuid_programs) == MAX_RECORDS:
                self._record_error(path, RuntimeError(f"Only the first {MAX_RECORDS} setuid programs were analyzed"))
                break
            self._setuid_programs.append(path)
            name = os.path.basename(path)
            if is_open or STARTS_SHELL.fullmatch(name) or self._is_copy_of_shell(path, size):
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "setuid-shell", path),
                    type=FindingType.PRIVILEGE_ESCALATION,
                    severity=Severity.HIGH,
                    title=f"Setuid program: {name}",
                    description=(
                        "Every user can run this program with the rights of its owner. "
                        "It is a shell, can start one, or is where users can write"
                    ),
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="setuid-shell",
                    mitre_tactic="TA0004",
                    mitre_technique="T1548.001",
                ))

        return findings

    def _search_credentials(self) -> list[Finding]:
        """Search for AWS credentials and other sensitive data."""
        findings = []

        # Check common credential locations
        credential_paths = []
        for home in self._homes:
            credential_paths.extend([
                f"{home}/.aws/credentials",
                f"{home}/.aws/config",
                f"{home}/.boto",
            ])

        for cred_path in credential_paths:
            # Look for access keys
            access_keys = self.AWS_ACCESS_KEY_PATTERN.findall(self._read_text(cred_path) or "")

            if access_keys:
                self._iam_credentials.append(cred_path)

                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "aws-credentials", cred_path),
                    type=FindingType.CREDENTIAL,
                    severity=Severity.CRITICAL,
                    title=f"AWS credentials found: {cred_path}",
                    description=f"Found {len(access_keys)} AWS access key(s) in credential file",
                    file_path=cred_path,
                    tool_name="evidence-miner",
                    rule_name="aws-credentials",
                    indicators=[f"Access Key: {k[:8]}..." for k in access_keys[:10]],
                    mitre_tactic="TA0006",
                    mitre_technique="T1552.001",
                ))

        # Search for hardcoded credentials in common config files
        for path in self._artifact_files(["/etc/environment", "/etc/profile"], ["/etc/profile.d"]):
            # AWS access keys
            if self.AWS_ACCESS_KEY_PATTERN.search(self._read_text(path) or ""):
                findings.append(Finding(
                    id=create_finding_id("evidence-miner", "hardcoded-aws-key", path),
                    type=FindingType.CREDENTIAL,
                    severity=Severity.CRITICAL,
                    title=f"Hardcoded AWS key in {Path(path).name}",
                    description="AWS access key found in configuration file",
                    file_path=path,
                    tool_name="evidence-miner",
                    rule_name="hardcoded-aws-key",
                    mitre_tactic="TA0006",
                    mitre_technique="T1552.001",
                ))

        return findings

    def _find_hidden_directories(self) -> list[Finding]:
        """Find hidden directories that might indicate compromise."""
        findings = []

        suspicious_locations = ["/tmp", "/var/tmp", "/dev/shm", "/root"]

        for location in suspicious_locations:
            for entry in self._list_directory(location, may_be_empty=True):  # /var/tmp can be a link to /tmp
                if not (entry.is_directory and entry.name.startswith(".")):
                    continue

                # Skip known safe directories
                if entry.name in self.EXCLUDED_HIDDEN_PATHS:
                    continue

                self._hidden_dirs.append(entry.path)

                # Hidden directory in /tmp or /dev/shm is more suspicious
                if location in ["/tmp", "/dev/shm", "/var/tmp"]:
                    findings.append(Finding(
                        id=create_finding_id("evidence-miner", "hidden-dir", entry.path),
                        type=FindingType.SUSPICIOUS_FILE,
                        severity=Severity.MEDIUM,
                        title=f"Hidden directory in {location}",
                        description=f"Found hidden directory '{entry.name}' in temporary location",
                        file_path=entry.path,
                        tool_name="evidence-miner",
                        rule_name="hidden-directory",
                        mitre_tactic="TA0005",
                        mitre_technique="T1564.001",
                    ))

        return findings

    def _upload_raw_results(self) -> None:
        """Upload raw evidence miner output."""
        import json

        raw_data = {
            "instance_id": self._instance_id,
            "users": self._users,
            "password_hashes_users": self._password_hashes,
            "sudoers": self._sudoers,
            "login_history": self._login_history,
            "ssh_keys": self._ssh_keys,
            "services": self._services,
            "cron_jobs": self._cron_jobs,
            "systemd_services": self._systemd_services,
            "other_automation": self._other_automation,
            "setuid_programs": self._setuid_programs,
            "startup_scripts": self._startup_scripts,
            "iam_credential_locations": self._iam_credentials,
            "hidden_directories": self._hidden_dirs,
            "not_analyzed": [{"path": path, "reason": reason} for path, reason in self._not_analyzed],
        }

        self.result_handler.upload_raw_output(
            json.dumps(raw_data, indent=2).encode("utf-8"),
            "artifacts.json",
            "application/json"
        )

        self._logger.info("Raw results uploaded")
