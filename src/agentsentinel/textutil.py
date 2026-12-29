"""Paths, times and hosts."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from urllib.parse import urlsplit

from wcmatch import fnmatch, glob


# --- time -----------------------------------------------------------------------------------------
def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace(" ", "T")
    # Python accepts at most microseconds; Sysmon and Go emit up to nanoseconds.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, OverflowError):
        return None


_EARLIEST = datetime(2015, 1, 1, tzinfo=UTC)


def fmt_ts(value: datetime) -> str:
    """Fixed-width UTC form, so string order equals time order."""
    value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def norm_ts(value: str | None) -> str | None:
    """None also for times that no record of an agent session can have, such as year 1 or next year."""
    parsed = parse_ts(value) if isinstance(value, str) else None
    if parsed is None or not _EARLIEST <= parsed <= datetime.now(UTC) + timedelta(days=2):
        return None
    return fmt_ts(parsed)


def shift(value: str, seconds: float) -> str:
    return fmt_ts(parse_ts(value) + timedelta(seconds=seconds))


def now_ts() -> str:
    return fmt_ts(datetime.now(UTC))


# --- paths ----------------------------------------------------------------------------------------
@lru_cache(maxsize=65536)
def norm_path(path: str | None) -> str | None:
    """Comparable form: forward slashes, lower case, Git Bash /c/x as c:/x, dot segments resolved."""
    if not path:
        return None
    p = path.strip().strip("'\"").replace("\\", "/")
    p = re.sub(r"\$\{([\w:]+)\}", r"$\1", p.removeprefix("//?/"))
    if match := re.match(r"^/(?:mnt/)?([a-zA-Z])(/|$)", p):
        p = f"{match.group(1)}:/{p[match.end() :]}"
    parts: list[str] = []
    for part in p.split("/"):
        if part == ".":
            continue
        if part == ".." and parts and parts[-1] not in ("", "..") and not parts[-1].endswith(":"):
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts).lower().rstrip("/") or "/"


def is_absolute(path: str) -> bool:
    p = path.replace("\\", "/")
    return p.startswith(("/", "~", "$")) or bool(re.match(r"^[a-zA-Z]:", p))


def outside_project(path: str | None, project: str | None) -> bool | None:
    """True or False when it can be decided, None when either side is unknown."""
    if not path or not project:
        return None
    if not is_absolute(path):
        path = project.rstrip("/\\") + "/" + path
    root, target = norm_path(project), norm_path(path)
    return not (target == root or target.startswith(root.rstrip("/") + "/"))


MAX_PATTERNS = 5000
_GLOB = glob.GLOBSTAR | glob.DOTGLOB | glob.IGNORECASE | glob.FORCEUNIX | glob.BRACE
_HOMES = (
    "~",
    "?:/users/*",
    "/home/*",
    "/users/*",
    "/root",
    "$home",
    "$userprofile",
    "$env:userprofile",
    "%userprofile%",
)


def path_matches(path: str, patterns: list[str]) -> bool:
    """wcmatch globs on normalized paths. A leading ~ stands for any user's home directory."""
    return _path_matches(path, tuple(patterns))


@lru_cache(maxsize=65536)
def _path_matches(path: str, patterns: tuple[str, ...]) -> bool:
    return _path_matcher(patterns).match(norm_path(path))


@lru_cache(maxsize=1024)
def _path_matcher(patterns: tuple[str, ...]):
    expanded: list[str] = []
    for pattern in patterns:
        p = pattern.replace("\\", "/").lower()
        expanded += [home + p[1:] for home in _HOMES] if p == "~" or p.startswith("~/") else [p]
    try:
        return glob.compile(expanded, flags=_GLOB, limit=MAX_PATTERNS)
    except Exception as error:  # noqa: BLE001 - wcmatch keeps its limit exception private
        raise ValueError(f"unusable path patterns ({type(error).__name__})") from None


_FN = fnmatch.IGNORECASE | fnmatch.FORCEUNIX | fnmatch.DOTMATCH


def text_matches(text: str, patterns: list[str]) -> bool:
    patterns = tuple(patterns)
    heads, longest = _heads(patterns)
    # Nearly every pair fails at its first letters. Letters outside ASCII can equal others when case is ignored.
    if heads and text.isascii() and not text[:longest].lower().startswith(heads):
        return False
    return _text_matcher(patterns).match(text)


@lru_cache(maxsize=4096)
def _heads(patterns: tuple[str, ...]) -> tuple[tuple[str, ...], int]:
    """The fixed beginning of each pattern, or nothing if one of them can begin with anything."""
    _text_matcher(patterns)  # an unusable pattern must fail here too, not only for a text that gets past this test
    heads = tuple(re.split(r"[*?\[\]\\!]", p, maxsplit=1)[0].lower() for p in patterns)
    return (heads, max(map(len, heads))) if heads and all(heads) else ((), 0)


@lru_cache(maxsize=4096)
def _text_matcher(patterns: tuple[str, ...]):
    try:
        return fnmatch.compile(patterns, flags=_FN, limit=MAX_PATTERNS)
    except Exception as error:  # noqa: BLE001 - see _path_matcher
        raise ValueError(f"unusable text patterns ({type(error).__name__})") from None


def ident(value: str | None, limit: int = 160) -> str | None:
    """Identifiers appear next to text that AgentSentinel wrote. Restricting their characters keeps a
    forged record from placing prose there."""
    return None if value is None else re.sub(r"[^\w.:#@/+-]", "_", str(value)[:limit], flags=re.ASCII)


# --- hosts ----------------------------------------------------------------------------------------
_URL = re.compile(
    r"\b(?:https?|wss?|s?ftps?|ssh|scp|rsync|git|telnet|postgres(?:ql)?|mysql|mongodb|rediss?|amqps?|ldaps?|smtps?)"
    r"(?:\+\w+)?://[^\s'\"<>|)`]+",
    re.IGNORECASE,
)
_SCP = re.compile(r"(?<![\w.@/:-])[\w.-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+):(?!\d+\b)", re.IGNORECASE)


def norm_host(host: str | None) -> str | None:
    if not host:
        return None
    host = host.strip().rstrip(".").lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode()
        except UnicodeError:
            return None
    return host if re.fullmatch(r"[a-z0-9_.:-]{1,253}", host) else None


def norm_ip(value: str | None) -> str | None:
    """One spelling per address; an IPv4 address mapped into IPv6 becomes plain IPv4."""
    try:
        ip = ipaddress.ip_address((value or "").strip().strip("[]"))
    except ValueError:
        return None
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def is_loopback(host: str | None) -> bool:
    ip = norm_ip(host)
    return host == "localhost" or bool(ip and ipaddress.ip_address(ip).is_loopback)


_NAME = re.compile(r"(?<![\w-])(?:[\w-]{1,63}\.){1,10}[^\W\d][\w-]{1,62}(?![\w-])")


def names_in_text(text: str) -> list[str]:
    """Everything shaped like a host name, wherever it stands. File names match too, which is harmless:
    the list only answers whether a text mentions a host."""
    found = {norm_host(m.group(0)) for m in _NAME.finditer(text)}
    return sorted(h for h in found if h)


def host_of(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return norm_host(urlsplit(url).hostname)
    except ValueError:
        return None


# Endings that are no top-level domain. `.md`, `.py`, `.sh` and `.zip` are, so those stay.
_NO_HOST = re.compile(
    r"\.(?:\d+|jar|go|js|ts|json|txt|log|csv|html?|xml|ya?ml|toml|png|jpe?g|gif|svg|pdf|docx?|xlsx?|pptx?|exe|dll|whl|gz)$"
)
_HOST_ARGUMENT = re.compile(
    r"(?:[^\s/@]+@)?(\[[0-9a-f:.]+\]|[\w-]+(?:\.[\w-]+)+\.?|localhost)(?::\d+)?(?:[/?#]\S*)?", re.IGNORECASE
)


def host_argument(word: str) -> str | None:
    """The host in an argument such as `user@api.x.test:443/v1`, where a program expects one."""
    match = _HOST_ARGUMENT.fullmatch(word)
    host = norm_host(match.group(1).strip("[]")) if match else None
    if host and norm_ip(host) is None and _NO_HOST.search(host):
        return None  # a version such as 2.2.1, or a file
    return host


def hosts_in_text(text: str) -> list[str]:
    text = text.replace("[redacted]@", "")  # a masked user name must not hide the host behind it
    found = [host_of(m.group(0)) for m in _URL.finditer(text)]
    found += [norm_host(m.group(1)) for m in re.finditer(r"/dev/(?:tcp|udp)/([^\s/]{1,253})/", text)]
    found += [norm_host(m.group(1)) for m in _SCP.finditer(text)]
    return list(dict.fromkeys(h for h in found if h))
