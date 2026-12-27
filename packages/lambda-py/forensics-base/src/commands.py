"""
What commands of attackers look like - one set of rules for all places that have commands

The patterns are simple, so an attacker who knows them can avoid them. They look at a
limited number of characters after a match, so that crafted text does not take long.
"""

import re
from typing import Iterator, Optional

from .result_handler import Severity

SHELL_NAME = r"(?:ba|da|z|k|a|c|tc)?sh(?![\w.-])"
SHELL = rf"(?:[\w./-]{{0,100}}/)?{SHELL_NAME}"  # With or without its directory
# After "|" and before the program that reads from it, but not after "||"
PIPE = (
    r"(?<!\|)\|\s{0,10}(?:(?:/usr/bin/)?(?:sudo|doas|env|nohup)\s(?:-\S{1,20}\s(?:[\w-]{1,32}\s)??){0,3})?\{?"
)
INTERPRETER = (
    rf"(?:[\w./-]{{0,100}}/)?(?:{SHELL_NAME}|(?:python[\d.]*|perl|php|ruby)(?:\s-)?\s{{0,10}}(?=$|[;&|)\"'`<>\n]))"
)
NETCAT = r"(?<![\w.-])(?:nc|ncat|netcat)(?:\.\w{1,20})?\s"

NETCAT_WITH_PROGRAM = re.compile(
    rf"{NETCAT}[^\n;|&]{{0,200}}?(?<=\s)(?:-\w{{0,10}}e(?![\w-])|-\w{{0,10}}c\s{{0,10}}[\"']?{SHELL}|--(?:sh-)?exec(?!\w))",
    re.IGNORECASE,
)
DEV_TCP = r"/dev/(?:tcp|udp)/"
REVERSE_SHELL = re.compile(
    r"/inet/(?:tcp|udp)/"
    # Others only check if a port is open. A shell reads from the connection, or runs what comes from it.
    rf"|(?<![\w.-]){SHELL_NAME}[^\n;|&\"']{{0,50}}&?[<>]&?\s{{0,3}}{DEV_TCP}"
    rf"|{DEV_TCP}[^\n]{{0,300}}?(?:(?<!\d)0[<>]&|{PIPE}{INTERPRETER})"
    rf"|(?:\b(?:eval|source)|(?<!\S)\.|(?<![\w.-]){SHELL_NAME}\s-\w{{0,5}}c)\s[\"']{{0,2}}(?:(?:\$\(|`|<\()[^\n]{{0,100}}?)?{DEV_TCP}"
    rf"|{DEV_TCP}(?s:.){{0,300}}?(?:(?<![\w.-])(?:{SHELL_NAME}|python[\d.]*|perl|php|ruby)[^\n;|]{{0,20}}?<&\s?\d"
    rf"|<&\s?\d{{1,3}}\s?{PIPE}{SHELL}|\bdo\s(?:[\"']?\$\w|eval\s|{SHELL}\s-\w{{0,5}}c\s))"
    rf"|{NETCAT_WITH_PROGRAM.pattern}"
    r"|(?<![\w.-])(?:ba|da|z|k|a)?sh\s{1,10}-i\s{0,10}\d?[<>]"
    rf"|\bmk(?:fifo|nod)\s[^\n]{{0,300}}?(?:{NETCAT}|\b(?:telnet|s_client)\s)"
    rf"|\bsocat\s[^\n]{{0,300}}?\b(?:exec|system):[\"']?{SHELL}"
    # In a line of Python, Perl, PHP or Ruby
    r"|(?:(?:socket|fsockopen|create_connection)\s?\(|TCPSocket|Socket::INET)"
    r"[^\n]{0,300}?(?:dup2|fdopen|exec|system|/bin/)"
    r"|\b(?:spawn|exec|system)\s?\([^\n]{0,300}?(?:TCPSocket|fsockopen)"
    rf"|\btelnet\s[^\n|]{{0,200}}{PIPE}{SHELL}"
    r"|\bpty\.spawn\s?\(",
    re.IGNORECASE | re.MULTILINE,
)
DECODE = r"\bbase64[\s,]{1,10}-(?:\w{0,10}d|-decode)(?!\w)"
DECODED = re.compile(
    rf"{DECODE}[^\n]{{0,200}}?{PIPE}{INTERPRETER}"
    rf"|(?:\beval|(?<![\w.-]){SHELL_NAME}\s-\w{{0,5}}c)\s[\"']{{0,2}}(?:\$\(|`)[^\n]{{0,300}}?{DECODE}"
    rf"|(?<![\w.-]){SHELL_NAME}\s<\([^\n]{{0,300}}?{DECODE}",
    re.IGNORECASE | re.MULTILINE,
)
# The shell itself can also send files, or get a program
FILES_OVER_DEV_TCP = re.compile(
    r"(?<![\w.-])(?:(?:tar|zip|gzip|bzip2|xz|zstd|dd|base64|mysqldump|pg_dump)\s|cat\s(?!\s{0,10}(?:[<>;&|]|/dev/null)))"
    rf"[^\n;&]{{0,200}}?>\s?{DEV_TCP}"
    rf"|<\s?{DEV_TCP}[^\s;&|<>]{{1,200}}+\s{{0,5}}>\s{{0,5}}[\"']?(?P<file>(?!/dev/null)[^\s\"'`;|&<>]{{1,200}}+)(?s:.){{0,300}}?"
    rf"(?:(?<![\w.-])(?:{SHELL_NAME}|source|python[\d.]*|perl|chmod)\s(?:[\w+-]{{1,10}}\s)?|[;&\n]\s{{0,3}})[\"']?(?P=file)(?![\w./-])",
    re.IGNORECASE,
)

# No ordinary system or user has such commands, wherever they are
ATTACKS = (
    ("opens a shell to the network", REVERSE_SHELL),
    ("runs encoded text in a shell", DECODED),
    ("sends files or gets a program over a connection of the shell", FILES_OVER_DEV_TCP),
)

# The other rules are for commands that a system runs by itself. Users often have such commands.
DOWNLOAD = r"(?<![\w.-])(?:(?:curl|wget)(?![\w.-])|(?:nc|ncat|netcat)\s+(?!-(?-i:\w{0,10}U)))"  # With -U, it is a local socket
DATA_FILE = r"[^\s;&|]{1,200}\.(?:dat|txt|json|csv|xml|html?|conf|ya?ml|log|gz|tgz|xz|bz2|zip|mmdb)(?![\w.])"
DOWNLOAD_AND_RUN = re.compile(
    rf"{DOWNLOAD}[^\n]{{0,300}}?{PIPE}{INTERPRETER}"
    rf"|(?:\b(?:eval|source|python[\d.]*)|(?<!\S)\.|(?<![\w.-]){SHELL_NAME})\s(?:-\w{{1,10}}\s)?[\"']?(?:<\(|\$\(|`)\s?{DOWNLOAD}"
    r"|\bexec\s?\([^\n]{0,200}?(?:urlopen|requests\.get)\s?\("
    # Then a shell runs a file of this directory, or any file is made a program
    rf"|{DOWNLOAD}(?s:.){{0,300}}?(?:[;&]\s{{0,10}}{SHELL}\s(?:-(?!\w{{0,9}}c)\w{{1,10}}\s)?[\"']?(?:\./)?\w"
    rf"|\bchmod\s(?:[0-7]?7[0-7]{{2}}\s(?!{DATA_FILE})|[augo]{{0,3}}\+\w?x))"
    # Or the file that was written is run
    rf"|{DOWNLOAD}(?>[^\n;|&]{{0,300}}?(?:\s-\w{{0,10}}o|\s--output(?:-document)?|(?<![\d&])>)[\s=]?[\"']?"
    r"(?P<file>[^\s\"'`;|&<>]{1,200}+))(?s:.){0,500}?"
    rf"(?:(?<![\w.-])(?:{SHELL_NAME}|source|python[\d.]*|perl)\s(?:-\w{{1,10}}\s)?|[;&\n]\s{{0,3}})[\"']?(?P=file)(?![\w./-])"
    # Or one that has the name from the address
    rf"|{DOWNLOAD}(?>[^\n;|&]{{0,300}}?://[^\s\"'`;|&<>]{{0,300}}/(?P<name>[\w.-]{{1,100}}+))(?s:.){{0,500}}?"
    rf"(?:(?<![\w.-]){SHELL_NAME}\s(?:-\w{{1,10}}\s)?|(?:[;&\n]|(?<![\w.-])(?:nohup|setsid|sudo|exec)\s)\s{{0,3}})"
    r"[\"']?[^\s\"'`;|&<>]{0,200}/(?P=name)(?![\w./-])",
    re.IGNORECASE | re.MULTILINE,
)
ACCESS = re.compile(
    r"\bchmod\s(?:-\w{1,10}\s)?(?:(?:[go]{0,2}[ua][augo]{0,3})?[+=][rwxXt]{0,4}s|0?[46][0-7]{3}(?!\w))"
    r"|>\s{0,10}[\"']?[^\s\"'`;|&<>]{0,200}/authorized_keys"
)
NETWORK = re.compile(rf"{DOWNLOAD}|(?<![\w.-])(?:socat|telnet|tftp)\s|{DEV_TCP}", re.IGNORECASE)

PLACE = r"(?:~|\.{1,2}|\$\{?\w{1,50}\}?|%h)?/[^\s\"'`;|&(){}<>*?]{1,500}"
PROGRAM_IN_VARIABLE = r"(?:SHELL|LD_PRELOAD|BASH_ENV)="
# Where a command begins: at the start of a line (which is not a pattern of "case"), after what
# ends another, or after a program that runs others. Files that a command only reads, writes or
# deletes are not in such a place. Commands have single spaces here.
COMMAND = re.compile(
    r"(?:^(?! ?[^\s;&(]{1,300}\)) ?[-@:+!|]{0,10}|(?<!>)[;&|(`!]"
    rf"|(?:^|[\s;&|(`])\. |(?<![\w.])(?:{PROGRAM_IN_VARIABLE}|--exec=)"
    rf"|(?:(?<![\w.])--?exec|(?<![\w.-])(?:{SHELL_NAME}|python[\d.]*|perl|php|ruby|node|java|then|do|else|if|while|source"
    r"|exec(?: -a [^\s;|&]{1,50})?|nohup|setsid|sudo|doas|env|nice|ionice|timeout|time|command|xargs|run-parts|insmod"
    r"|screen(?: -\w{1,10}){0,3}?(?: -\w{0,5}S [^\s;|&]{1,50})?|tmux new(?:-session)?|systemd-run(?: --unit [^\s;|&]{1,50})?"
    r"|taskset|chrt|stdbuf|runuser|crontab|chroot [^\s;|&]{1,500}"
    r"|(?:su|runuser)(?: [^\s;|&]{1,100}){1,6}? -c|flock(?: (?:-\w{1,20}|\d{1,10})){0,4} (?!-)[^\s;|&]{1,500}))"
    rf"(?: (?:-[ugsk] [\w.-]{{1,50}}|-[^\s\"']{{0,200}}|\d[\da-fx,.-]{{0,20}}[smhd]?|(?!{PROGRAM_IN_VARIABLE})\w{{1,50}}=[^\s\"']{{0,500}})){{0,8}} )"
    rf" ?[\"']?(?=({PLACE}))",
    re.MULTILINE,
)
COMMAND_IN_DIRECTORY = re.compile(  # Up to a "cd" that leaves it, which one after "||" may not do
    rf"\bcd [\"']?({PLACE})(?:(?!(?<!\|\| )(?<!\|\|)\bcd [\"']?[/~$;&|-])(?s:.)){{0,300}}?[\s;&|](?:\./|(?:{SHELL}|python[\d.]*|perl) )\w"
)
# Files with commands that a shell reads
COMMANDS_IN_FILE = re.compile(
    rf"(?:(?<![^\s<\"'])(?={PLACE}[\"']? ?{PIPE}{INTERPRETER})|(?<![\w.-]){SHELL_NAME}(?: -\w{{1,10}}){{0,3}} ?< ?[\"']?)(?=({PLACE}))",
    re.MULTILINE,
)
READS_SETTINGS = re.compile(r"(?:\.|source) [\"']?$")
SETTINGS = {".bash_aliases", ".bash_profile", ".bashrc", ".cshrc", ".env", ".kshrc", ".profile", ".zprofile", ".zshenv", ".zshrc"}
TEMPORARY = re.compile(r"(?:/var)?/tmp/|/dev/shm/|(?:/var)?/run/shm/")
# Hidden directories in which users ordinarily have programs
USUAL_HIDDEN = {
    ".acme.sh", ".asdf", ".bun", ".cargo", ".composer", ".conda", ".deno", ".dotnet", ".fnm", ".gem", ".ghcup", ".krew",
    ".linuxbrew", ".local", ".next", ".nix-profile", ".npm", ".npm-global", ".nvm", ".opam", ".output", ".pm2", ".pnpm",
    ".poetry", ".pyenv", ".rbenv", ".rustup", ".rvm", ".sdkman", ".venv", ".virtualenv", ".virtualenvs", ".volta", ".yarn",
}
REMARK = re.compile(r"(?<=\s)#.*")  # A backslash at its end does not continue it
# After a line that goes on, "#" may not begin a comment
COMMENT = re.compile(r"(?<!\\\n)(?<!\\\r\n)^[ \t]*#(?!!).*", re.MULTILINE)
CONTINUATION = re.compile(r"\\\r?\n")
BLANKS = re.compile(r"(?:[ \t\0]++|\$IFS(?!\w)|\$\{IFS\})++")

MAX_SHOWN_CHARACTERS = 200


def _shown(text: str, match: re.Match) -> str:
    """Return the part of a line that matched, with some of what is around it."""
    start = max(text.rfind("\n", 0, match.start()) + 1, match.start() - 60)
    end = text.find("\n", match.start())
    return text[start:len(text) if end < 0 else end][:MAX_SHOWN_CHARACTERS]


def find_attack(text: str) -> Optional[tuple[str, str]]:
    """Return what the first command does that only an attacker uses, and the command."""
    for reason, pattern in ATTACKS:
        if match := pattern.search(text):
            return reason, _shown(text, match)
    return None


def _place(path: str, has_settings: bool) -> Optional[Severity]:
    """Return how suspicious it is that a program is there, or a file that may only have settings of a shell."""
    path = path.replace("/.config/composer/", "/.composer/")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if TEMPORARY.match(f"/{'/'.join(parts)}/") and path.startswith("/"):
        return Severity.HIGH
    hidden = [part for part in parts if part.startswith(".") and part != ".."]
    if hidden:
        is_settings = has_settings and hidden == parts[-1:] and hidden[0] in SETTINGS
        return Severity.LOW if is_settings or USUAL_HIDDEN.issuperset(hidden) else Severity.HIGH
    return None


def _places(text: str) -> Iterator[tuple[Severity, re.Match]]:
    """Return the commands in a temporary or hidden place."""
    for pattern in (COMMAND, COMMAND_IN_DIRECTORY, COMMANDS_IN_FILE):
        for match in pattern.finditer(text):
            if severity := _place(match[1], bool(READS_SETTINGS.search(match[0]))):
                yield severity, match


def review_commands(text: str) -> Optional[tuple[Severity, str, str]]:
    """
    Return the most suspicious thing that commands do which a system runs by itself.

    Args:
        text: A command, or a script

    Returns:
        How suspicious it is, what it does, and the command
    """
    text = REMARK.sub(lambda remark: remark[0].rstrip("\\\r"), text)
    text = BLANKS.sub(" ", CONTINUATION.sub(" ", COMMENT.sub("", text)))
    if attack := find_attack(text):
        return Severity.HIGH, *attack
    for reason, pattern in (
        ("downloads and runs a program", DOWNLOAD_AND_RUN),
        ("gives access to an account", ACCESS),
    ):
        if match := pattern.search(text):
            return Severity.HIGH, reason, _shown(text, match)
    usual = None
    for severity, match in _places(text):
        if severity == Severity.HIGH:
            return severity, "runs a program from a temporary or hidden place", _shown(text, match)
        usual = usual or match
    if match := NETWORK.search(text):
        return Severity.LOW, "uses the network", _shown(text, match)
    if usual:
        return Severity.LOW, "runs a program or reads settings from a hidden place", _shown(text, usual)
    return None
