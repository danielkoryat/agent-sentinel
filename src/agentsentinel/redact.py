"""Best-effort secret masking, applied before anything is persisted.

Token formats come from Yelp's detect-secrets. Its entropy detectors are left out on purpose: they
flag commit hashes and file digests, which are useful evidence. `_mask_random` covers long generated
words instead. The patterns below add assignment
and header forms. Numbat has already masked what it exports; this pass also covers sources Numbat
never sees, such as Sysmon command lines. Pattern matching cannot recognise every secret.
"""

from __future__ import annotations

import re
from functools import cache, lru_cache
from itertools import pairwise

MASK = "[redacted]"

_WHOLE = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{30,}"),
    # detect-secrets recognises npm tokens only inside an .npmrc line.
    re.compile(r"\b(?:npm|hf)_[A-Za-z0-9]{30,}\b"),
]
_WORDS = (
    r"password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential"
    r"|connectionstring|authorization|pswd|cookie|(?<![a-z])(?:pw|jwt)(?![a-z])"
    r"|(?<![a-z])(?:basic)?_?auth(?![a-z])|(?<!by)(?<!com)(?<!tres)(?<!sur)pass(?![a-z])"
)
_SECRET_WORD = re.compile(rf"(?i:{_WORDS})|\b(?:[A-Z0-9]+_)*KEY\b")
_COUNT = re.compile(r"tokens?[_-]?(?:count|limit)?$|max|limit|count|num|len", re.IGNORECASE)
_SECRET_FLAG = re.compile(rf"--?(?!no-)[\w-]{{0,40}}?(?:{_WORDS}|bearer)(?:[_-]?key)?", re.IGNORECASE)
# A value ends at its closing quote or, without quotes, where a shell would end the word.
_VALUE = r"""(?:\\+"[^"\n]*?\\+"|"[^"\n]*"|'[^'\n]*'|\\*["']?[^\s"'`;&|<>]+)"""
# Not masked already, and not a reference to a variable. Single quotes make `$` an ordinary character.
_LITERAL = r"""(?!\\*["']?\[redacted\]|\\*"?(?:\$[\w{(]|%\w+%))"""
# `key=value`, `key = value` or `key: value`. After `key= ` comes another word, not a value.
_KEY = re.compile(r"""(?<![\w.-])([\w.-]{1,200}+)\\*["']?\}?(?:=|\s{1,20}=\s{1,20}|\s{0,20}:\s{0,20})""")
_KEY_VALUE = re.compile(_LITERAL + _VALUE)
_AFTER_PREFIX = [
    re.compile(p + _LITERAL + _VALUE, re.IGNORECASE)
    for p in (
        r"""(\bauthorization\\*["']?\s{0,5}:\s{0,5}(?:\\*["'])?(?:[a-z]{1,20}\s{1,5})?+)""",
        r"(\b(?:bearer|basic)\s{1,5})(?=\S{6})",
        r"((?<![^\s\"'])" + _SECRET_FLAG.pattern + r"(?:\s{1,5}|=))(?!-)",
        r"""(\b(?:curl|wget)(?:\.exe)?\s[^;|&\n]{0,1000}?(?<!\S)(?:-u|--user)(?:\s{1,5}|=)?["']?[^\s:"']{1,200}:)""",
        r"""((?<!\S)--proxy-user(?:\s{1,5}|=)["']?[^\s:"']{1,200}:)""",
        r"(\bsshpass\s{1,5}-p\s{0,5})",
        r"(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^;|&\n]{0,300}?\s-p)(?=\S)",
        # SQL, a .netrc entry, and pairs such as ('API_KEY', 'x') or h['X-Api-Key'] = 'x'
        r"(\b(?:password|identified\s{1,5}by)\s{1,5})(?=['\"])",
        r"(\bmachine\s{1,5}\S{1,200}\s{1,5}login\s{1,5}\S{1,200}\s{1,5}password\s{1,5})",
        rf"""(['"][\w.-]{{0,60}}(?:{_WORDS})[\w.-]{{0,60}}['"]\s{{0,5}}(?:,|\]\s{{0,5}}=)\s{{0,5}})(?=['"])""",
        r"""(credential['"]?\]?(?:::new)?\s{0,5}\(\s{0,5}['"][^'"\n]{0,200}['"]\s{0,5},\s{0,5})(?=['"])""",
        r"(\bconvertto-securestring\s{1,5}(?:-string\s{1,5})?)(?!-)",
    )
]
# Inside quotes a header value may contain `|`.
_QUOTED_HEADER = re.compile(
    r"""((["'])(?:proxy-)?authorization\s{0,5}:\s{0,5}(?:[a-z]{1,20}\s{1,5})?+)[^\s"';&]+(?=\2)""", re.IGNORECASE
)
# Numbat masks a quoted value only up to its first separator and drops the opening quote. What is left of
# the secret then stands between the mask and a closing quote that nothing opened.
_REMAINDER = re.compile(re.escape(MASK) + r"""(?:\][^'"\n]{0,200}|[^\s'"]{1,200})(["'])(?=[\s;&|)]|\Z)""")
_IN_URL = [
    re.compile(r"(\bhttps?://)(?!\[redacted\])[^\s/:@'\"]+(?=@)", re.IGNORECASE),
    re.compile(r"(\b[a-z][a-z0-9+.-]{0,20}://[^\s/:@'\"]{0,200}:)(?!\[redacted\])[^\s@/'\"]+(?=@)", re.IGNORECASE),
    re.compile(
        r"([?&](?:[\w.-]{0,60}(?:password|secret|token|key|credential)[\w.-]{0,60}|sig|signature|code|auth|pwd)=)"
        r"(?!\[redacted\])[^&\s'\"#;|<>()]+",
        re.IGNORECASE,
    ),
]


def join_split_mask(text: str) -> str:
    """Finish what Numbat's masking left of a quoted secret (see _REMAINDER)."""

    def rest(match: re.Match[str]) -> str:
        quote = match.group(1)
        orphan = text.count(quote, 0, match.start()) % 2 == 0 and text.count(quote) % 2 == 1
        return MASK if orphan else match.group(0)

    return _REMAINDER.sub(rest, text) if MASK in text else text


_VARIABLE = re.compile(r"""("?)(?:\$\w+|\$\{[^}]*\}|\$\(.*\)|\$env:\w+|%\w+%|\$null)\1""", re.DOTALL)
_SETS = {"aws", "npm", "pnpm", "yarn", "gcloud", "az", "heroku", "firebase", "poetry", "pip", "dotnet", "rclone", "wg",
         "git"}  # fmt: skip
_SEARCH = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "findstr", "sed", "awk", "select-string", "sls", "find"}
_LOGIN = {("vault", "login"), ("cargo", "login"), ("ngrok", "authtoken"), ("ngrok", "add-authtoken"), ("snyk", "auth"),
          ("nuget", "setapikey")}  # fmt: skip
_MYSQL = {"mysql", "mysqldump", "mysqladmin", "mariadb"}
_DASH_P = ("podman", "az", "twine", "mongosh", "mongo", "mongodump", "mongorestore")
_SECRET_OPTION = {
    "sshpass": ("-p",), "docker": ("-p",), "redis-cli": ("-a",), "zip": ("-P",), "unzip": ("-P",), "sqlcmd": ("-P",),
    "openssl": ("-k",), "ldapsearch": ("-w",), "vercel": ("-t",), "doctl": ("-t",), "npx": ("--auth",),
    **dict.fromkeys(_DASH_P, ("-p",)),
}  # fmt: skip


def secret_follows(program: str, words: list[str], i: int) -> bool | str:
    """Whether word `i` of this command is a secret because of its position, or "after colon"."""
    if i == 0:
        return False
    word, previous = words[i], words[i - 1]
    if program == "convertto-securestring":
        return not word.startswith("-")
    if word.startswith("-"):
        return False
    if _SECRET_FLAG.fullmatch(previous):
        return True
    # `password: x` and `password = x`, spread over several words
    if program in _SEARCH:
        return False  # `grep password: .env` names a file, not a secret
    label = words[i - 2] if previous in ("=", ":") and i > 1 else previous[:-1] if previous.endswith(":") else ""
    if label and _SECRET_WORD.search(label):
        return word.lower() not in ("bearer", "basic")
    if previous.lower() in ("bearer", "basic"):
        return len(word) >= 6
    if previous in _SECRET_OPTION.get(program, ()):
        return program not in ("docker", "podman") or "login" in words
    if program in ("curl", "wget") and re.fullmatch(r"-[A-Za-z]{0,6}[uU]|--user|--proxy-user", previous):
        return "after colon"
    if program in ("http", "https") and previous in ("-a", "--auth"):
        return "after colon"
    if program in ("curl", "wget") and previous in ("-H", "--header") or previous.lower() == "-headers":
        return "header"
    if program == "curl" and previous in ("-b", "--cookie"):
        return "=" in word
    if (program, previous.lower()) in _LOGIN:
        return True
    if program in ("set-item", "new-item", "si", "ni") and (previous.lower() == "-value" or i == 2):
        return any(re.match(r"env:", w, re.IGNORECASE) and _SECRET_WORD.search(w) for w in words[:i])
    if program in ("dotnet", "nuget") and "push" in words[:3]:
        return previous in ("-k", "--api-key")
    if program == "gh":
        return "secret" in words[:3] and previous in ("-b", "--body")
    named = _SECRET_WORD.search(previous) is not None and re.fullmatch(r"[\w./:@-]+", previous) is not None
    if program == "setx":
        return named and i == 2
    return program in _SETS and named and not {"set", "config", "create"}.isdisjoint(words[: i - 1])


def mask_word(raw: str, program: str = "", secret: bool | str = False) -> str:
    """Mask the secret in one word of a command line. `raw` is the word as written, with its quotes; the
    result keeps them, so nothing outside this word can change."""
    if len(raw) < 3 or MASK in raw and len(raw) < 14:
        return raw
    if secret == "after colon":
        user, colon, password = raw.partition(":")
        return raw if not colon or _VARIABLE.fullmatch(password.rstrip("\"'")) else user + colon + MASK
    if secret == "header":
        match = re.match(
            r"""(["']?([\w-]+)\s*:\s*(?:(?:bearer|basic|token|digest)\s+)?)(.+?)(["']?)$""", raw, re.IGNORECASE
        )
        if match and re.search(rf"auth|key|{_WORDS}", match.group(2), re.IGNORECASE):
            return raw if _VARIABLE.fullmatch(match.group(3)) else match.group(1) + MASK + match.group(4)
        return redact(raw)[0]
    if secret:
        return raw if _VARIABLE.fullmatch(raw) else MASK
    if program in ("curl", "wget") and (
        match := re.match(r"""(-[A-Za-z]{0,6}u["']?[^\s:"'/]{1,200}:)(?!//)(.+)$""", raw)
    ):
        return match.group(1) + MASK
    if program in (*_MYSQL, *_DASH_P, "docker", "sshpass", "7z") and re.match(r"-p=?[^\s$=]", raw):
        # `docker run -p 80:80` publishes a port.
        return raw if program == "docker" and not re.match(r"-p=?[A-Za-z]", raw) else "-p" + MASK
    if (
        program in ("sqlcmd", "unzip", "zip")
        and re.match(r"-P[^\s$]", raw)
        or program == "gh"
        and re.match(r"-b[^\s$]", raw)
    ):
        return raw[:2] + MASK
    if program == "vault" and (match := re.match(r"([\w-]+=)[^@]", raw)):
        return match.group(1) + MASK
    if match := re.match(r"(--from-literal=[^=]+=)(.+)$", raw):
        return match.group(1) + MASK
    # A password in a connection string may contain `/` and `@`.
    if match := re.match(
        r"""(.{0,200}?\b[a-z][\w+.-]{0,20}://[^\s/:@'"]{0,200}:)(?!\d+(?:/|$))([^\s'"]+)(@[^@\s]+)$""", raw
    ):
        return match.group(1) + MASK + match.group(3)
    quoted = raw[0] in "'\""
    if not (quoted and re.search(r"\s", raw)):
        # A whole `NAME=value` word: everything after the sign belongs to the value.
        match = re.match(r"""(["']?(?:--?|\$env:)?[\w.:/@-]{1,200}?)(=|(?<=[A-Za-z]):(?!//))(.+)$""", raw, re.DOTALL)
        if match and _SECRET_WORD.search(match.group(1)):
            key, sign, value = match.groups()
            end = raw[0] if quoted and value.endswith(raw[0]) else ""
            value = value.removesuffix(end) if end else value
            return key + sign + _mask_value(key, value) + end
    return redact(raw)[0]


def _mask_value(key: str, value: str) -> str:
    bare = value.strip("'\"")
    if len(bare) < 3 or MASK in value and len(value) < 14 or _VARIABLE.fullmatch(value):
        return value
    if bare.isdigit() and _COUNT.search(key):
        return value
    if match := re.match(
        r"""["']?(https?://)(?:[^\s/@]*@)?([\w.:-]+)(?:[/?#].*)?$""", value, re.DOTALL | re.IGNORECASE
    ):
        # The host of a token endpoint is evidence. The rest of the address can hold a secret.
        return match.group(1) + match.group(2) + ("" if bare.endswith(match.group(2)) else "/" + MASK)
    return MASK


_LONG = re.compile(r"(?<![\w/.+=%-])[A-Za-z0-9_-]{32,128}(?![\w/.+=-])")


def _mask_random(match: re.Match[str]) -> str:
    """Hide a long word that looks generated, whatever stands in front of it: `c["key"] = "..."` names
    nothing that a pattern could rely on. Commit hashes, digests and UUIDs have only one letter case, and
    a name such as Win32_PerfFormattedData changes between kinds of characters far less often."""
    word = match.group(0)
    kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in word if c.isalnum()]
    if not {"d", "u", "l"} <= set(kinds):
        return word
    # A capital followed by a small letter starts a word in any name, so it says nothing.
    changes = sum(a != b and (a, b) != ("u", "l") for a, b in pairwise(kinds))
    return MASK if changes >= len(kinds) * 0.25 else word


def _mask_assignments(text: str) -> str:
    out, done = [], 0
    for key in _KEY.finditer(text):
        if key.start() < done or not _SECRET_WORD.search(key.group(1)):
            continue
        value = _KEY_VALUE.match(text, key.end())
        if value and len(value.group(0)) >= 4:
            masked = _mask_value(key.group(1), value.group(0))
            out += [text[done : key.end()], masked]
            done = value.end()
    return "".join(out) + text[done:]


@cache
def _token_formats() -> list[re.Pattern[str]]:
    """The detectors' own expressions. `analyze_string` returns a capture group for some of them, so a
    GitHub token would come back as just its prefix; substituting the whole match avoids that."""
    from detect_secrets.plugins.aws import AWSKeyDetector
    from detect_secrets.plugins.azure_storage_key import AzureStorageKeyDetector
    from detect_secrets.plugins.discord import DiscordBotTokenDetector
    from detect_secrets.plugins.github_token import GitHubTokenDetector
    from detect_secrets.plugins.gitlab_token import GitLabTokenDetector
    from detect_secrets.plugins.jwt import JwtTokenDetector
    from detect_secrets.plugins.npm import NpmDetector
    from detect_secrets.plugins.pypi_token import PypiTokenDetector
    from detect_secrets.plugins.sendgrid import SendGridDetector
    from detect_secrets.plugins.slack import SlackDetector
    from detect_secrets.plugins.square_oauth import SquareOAuthDetector
    from detect_secrets.plugins.stripe import StripeDetector
    from detect_secrets.plugins.telegram_token import TelegramBotTokenDetector
    from detect_secrets.plugins.twilio import TwilioKeyDetector

    classes = [
        AWSKeyDetector, AzureStorageKeyDetector, DiscordBotTokenDetector, GitHubTokenDetector,
        GitLabTokenDetector, JwtTokenDetector, NpmDetector, PypiTokenDetector, SendGridDetector,
        SlackDetector, SquareOAuthDetector, StripeDetector, TelegramBotTokenDetector, TwilioKeyDetector,
    ]  # fmt: skip
    return [pattern for cls in classes for pattern in cls.denylist]


def redact(text: str | None) -> tuple[str | None, bool]:
    """Return (masked text, whether anything is masked in it)."""
    if not text:
        return text, False
    return _redact_short(text) if len(text) <= 120 else _redact(text)


@lru_cache(maxsize=65536)
def _redact_short(text: str) -> tuple[str, bool]:
    """Command lines repeat the same few words, and each word goes through some forty expressions."""
    return _redact(text)


def _redact(text: str) -> tuple[str, bool]:
    out = join_split_mask(text)
    for pattern in _WHOLE:
        out = pattern.sub(MASK, out)
    for pattern in _token_formats():
        out = pattern.sub(MASK, out)
    for pattern in [_QUOTED_HEADER, *_IN_URL, *_AFTER_PREFIX]:
        out = pattern.sub(lambda m: m.group(1) + MASK, out)
    out = _LONG.sub(_mask_random, _mask_assignments(out))
    return out, MASK in out


# Terminal escapes, other control characters and bidirectional overrides can disguise what a command
# says when it is displayed. Store them in a visible form.
_INVISIBLE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")


def visible(text: str) -> str:
    return _INVISIBLE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text.replace("\r\n", "\n"))


def clean(text: str | None, limit: int) -> tuple[str | None, bool, bool]:
    """Mask, then clip; return (text, masked, truncated).

    Clipping first could leave half a secret that no pattern recognises. The work is still bounded:
    only a margin past the clip point is examined.
    """
    if text is None:
        return None, False, False
    window = text
    if len(text) > limit * 4:
        # Drop the word at the cut: it could be the first half of a token, which no pattern recognises.
        window = re.sub(r"\S{1,300}\Z", "", text[: limit * 4])
    masked, was_masked = redact(visible(window))
    return masked[:limit], was_masked, len(masked) > limit or len(window) < len(text)
