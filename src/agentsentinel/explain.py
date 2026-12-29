"""Tells the story of a case in plain words, so that a person can judge it without reading shell code.

One line of an agent often holds ten commands, and one of them is the reason for the case. This module finds that one,
says what it does, and puts it after the words that the user wrote before it.

There is no language model here. The same command always gets the same sentence, and a command that no rule knows is
named, not guessed. Everything that `story` returns can hold text from logs."""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace

from . import services
from .actions import policy_facts
from .policy import Policy
from .shell import NO_FACTS
from .textutil import hosts_in_text, norm_ip

MAX_CHAPTERS = 6  # requests of the user, latest last
MAX_ITEMS = 8  # different things done for one request


# --- names that a person knows ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Noun:
    """One kind of thing: how one of them and several of them are called."""

    one: str
    many: str
    some: str = ""  # one of them, without a name


FILE = Noun("", "files")
FOLDER = Noun("the folder", "folders")
MIXED = Noun("", "files and folders")
SCRIPT = Noun("the script", "scripts", "a script")
BRANCH = Noun("the branch", "branches", "a branch")
PACKAGE = Noun("the package", "packages")
COMMAND = Noun("the command", "commands")
SETTINGS = Noun("the settings file", "settings files")
LOGIN = Noun("the login file", "login files")
KEY = Noun("your private key", "private keys")
_KEY = re.compile(r"(?:^|[/\\~=])(id_(?:rsa|ed25519|ecdsa|dsa)[\w-]*|[\w.-]+\.(?:pem|ppk))$", re.IGNORECASE)
_SENSITIVE = (KEY, LOGIN, SETTINGS)


def file_kind(path: str) -> tuple[Noun, str]:
    """What a person calls this file. The full path is in the record."""
    p = path.strip("\"'").replace("\\", "/")
    last = p.rstrip("/").rsplit("/", 1)[-1]
    if match := _KEY.search(p):
        return KEY, match[1]
    if re.search(
        r"(?:^|/)\.(?:aws/credentials|npmrc|pypirc|netrc|git-credentials|docker/config\.json)$|(?:^|/)_netrc$", p
    ):
        return LOGIN, "/".join(p.rsplit("/", 2)[-2:]) if ".aws/" in p or ".docker/" in p else last
    if re.fullmatch(r"[\w-]*\.env(?:\.(?!example|sample|template|dist)[\w.-]+)?", last):
        return SETTINGS, last
    return FILE, last


def _files(paths: Iterable[str], noun: Noun = FILE) -> dict:
    """The most sensitive kind among these files, with the names that are readable."""
    found = [file_kind(p) for p in paths]
    kind = next((k for k in _SENSITIVE if any(n is k for n, _ in found)), None)
    names = [name for n, name in found if kind is None or n is kind]
    return {"noun": kind or noun, "names": tuple(dict.fromkeys(n[:80] for n in names if _clear(n)))}


def _clear(name: str) -> bool:
    return (
        bool(name)
        and name not in (".", "..", "~")
        and name[0] not in "-#"
        and not re.search(r"[$*?;|&<>{}()\"'%=\[\]\n]", name)
    )


def _objects(noun: Noun, names: Iterable[str]) -> str:
    names = sorted(set(names)) if len(set(names)) > 2 else list(dict.fromkeys(names))
    if not names:
        return noun.many
    if len(names) == 1:
        return f"{noun.one} {names[0]}".strip()
    if len(names) == 2:
        return f"{noun.many if noun.one else ''} {_join(names)}".strip()
    return f"{len(names)} {noun.many} (such as {_join(names[:2])})"


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""


# --- one command ------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Deed:
    """What one command does: "copied" "report.json" "to" "the server 192.0.2.7" "with your SSH key"."""

    base: str
    past: str
    what: str = ""  # a fixed text, or else noun and names
    noun: Noun | None = None
    names: tuple[str, ...] = ()
    link: str = ""
    where: str = ""
    place: str = "places"  # what several of `where` are called
    using: str = ""
    known: bool = True  # False when the command is only named


_RUN_DOWNLOAD = ("download a script and run it", "downloaded a script and ran it")
ELSEWHERE = "another computer"  # the record does not say which
_READ = {
    "cat", "tac", "type", "bat", "get-content", "gc", "less", "more", "head", "tail", "strings", "xxd", "base64", "grep", "rg", "egrep", "awk", "sed", "jq",
    "select-string", "sls", "findstr", "wc", "sort", "cut", "diff", "source", ".",
}  # fmt: skip
_SEARCH = {"grep", "rg", "egrep", "select-string", "sls", "findstr"}
_DELETE = {"rm", "del", "erase", "rmdir", "rd", "remove-item", "ri", "unlink", "shred"}
_COPY = {"cp": ("copy", "copied"), "copy": ("copy", "copied"), "copy-item": ("copy", "copied"), "mv": ("move", "moved"),
         "move": ("move", "moved"), "move-item": ("move", "moved")}  # fmt: skip
_HTTP = {"curl", "wget", "irm", "iwr", "invoke-restmethod", "invoke-webrequest", "http", "https", "xh"}
_SENDS = re.compile(
    r"(?:^|\s)(?:-d|--data\S*|-F|--form\S*|-T|--upload-file|--json|--post-\w+|-body|-infile)(?=\s|=|$)"
    r"|(?:-X\s*|--request[ =]|-method\s+)(?:POST|PUT|PATCH|DELETE)",
    re.IGNORECASE,
)
_INSTALL = {
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "pip",
    "pip3",
    "uv",
    "poetry",
    "cargo",
    "gem",
    "brew",
    "winget",
    "choco",
    "scoop",
    "apt",
    "apt-get",
}
_INSTALL_WORDS = {"install", "add", "i", "ci", "sync", "pip"}
_RUNS_SCRIPT = {"python": "Python", "python3": "Python", "py": "Python", "node": "Node", "bash": "shell", "sh": "shell", "zsh": "shell",
                "pwsh": "PowerShell", "powershell": "PowerShell", "iex": "PowerShell", "invoke-expression": "PowerShell"}  # fmt: skip
_TASKS = {
    "schtasks",
    "register-scheduledtask",
    "new-scheduledtask",
    "new-scheduledtaskaction",
    "new-scheduledtasktrigger",
    "crontab",
    "new-service",
    "systemctl",
}
_PS_VALUE = {"-erroraction", "-ea", "-filter", "-include", "-exclude", "-encoding"}
_SSH_VALUE = set("BbcDEeFIiJLlmOoPpRSWw")  # options of ssh and scp that take a value
# They prepare or print. They matter only when nothing else on the line does.
_MINOR = {
    "cd", "pushd", "popd", "echo", "printf", "ls", "dir", "get-childitem", "pwd", "true", "false", "test", "[", "[[", "mkdir", "touch", "sleep", "wait", "export", "set",
    "cygpath", "which", "date", "exit", "read", "local", "shift", "select-object", "where-object", "write-host", "write-output", "tr", "uniq", "xargs", "tee", "-", "$(...)",
}  # fmt: skip


def deed(command: dict, assigned: dict[str, str] | None = None, line: Iterable[dict] = ()) -> Deed:
    """`command` is one entry of the stored facts: text, paths, hosts, piped_from. `line` holds all of that line."""
    words = [_fill(w, assigned or {}) for w in command["text"].split()]
    if not words:
        return Deed("run", "ran", "a command", known=False)
    name, args = words[0], words[1:]
    hosts = command["hosts"] or [h for w in args for h in hosts_in_text(w)]
    plain = [
        a
        for before, a in zip(("", *args), args, strict=False)
        if not a.startswith("-") and before.lower() not in _PS_VALUE
    ]
    if name in (">", "<"):
        return Deed(*(("write", "wrote") if name == ">" else ("read", "read")), **_files(args[:1]))
    if name == "git":
        return _git(args, hosts)
    if name in ("scp", "rsync"):
        return _remote_copy(args)
    if name in ("ssh", "sftp"):
        rest, using = _ssh_options(args)
        return Deed("sign in", "signed in", link="to", using=using, **_computer(rest[0] if rest else ""))
    if name in _HTTP:
        if _SENDS.search(command["text"]):
            return Deed("send information", "sent information", link="to", **_server(hosts))
        return Deed("request data", "requested data", link="from", **_server(hosts))
    if name in _RUNS_SCRIPT:
        if fed_by := _HTTP.intersection(command["piped_from"]):  # `curl … | bash`
            source = hosts or [
                h for c in line if c["text"].split()[:1] and c["text"].split()[0] in fed_by for h in c["hosts"]
            ]
            return Deed(*_RUN_DOWNLOAD, link="from", **_server(source))
        if script := next((a for a in args if re.search(r"\.(?:py|m?[jt]s|sh|ps1)$", a)), None):
            return Deed("run", "ran", **_files([script], SCRIPT))
        return Deed("run", "ran", f"a short {_RUNS_SCRIPT[name]} script")
    if name in _DELETE:
        whole = any(re.fullmatch(r"-[a-z]*r[a-z]*|--recursive|-recurse", a, re.IGNORECASE) for a in args)
        files = [bool(re.search(r"[^/\\]\.\w{1,5}$", a)) for a in plain]
        return Deed(
            "delete", "deleted", **_files(plain, FILE if not whole or all(files) else MIXED if any(files) else FOLDER)
        )
    if name in _COPY:
        to = file_kind(plain[-1])[1] if len(plain) > 1 else ""
        return Deed(*_COPY[name], **_files(plain[:-1] or plain), link="to", where=to if _clear(to) else "")
    if name in ("sed", "perl") and any(re.match(r"-\w*i", a) for a in args):
        return Deed("change", "changed", **_files(args[-1:]))
    if name in _READ:
        named = command["paths"] or [a for a in args if _looks_like_file(a)]
        if not named:
            return Deed("filter", "filtered", "text", known=False)
        found = _files(named)
        if name in _SEARCH and found["noun"] not in _SENSITIVE:
            return Deed("search in", "searched in", **found)
        return Deed("read", "read", **found)  # a search in a password file prints the password
    if name in _INSTALL and _INSTALL_WORDS.intersection(args[:2]):
        wanted = tuple(a for a in plain if a not in _INSTALL_WORDS and _clear(a.replace("[", "").replace("]", "")))
        return (
            Deed("install", "installed", noun=PACKAGE, names=wanted)
            if wanted
            else Deed("install", "installed", "the packages that a project needs")
        )
    if args[:1] in (["publish"], ["push"]) and name in (
        "npm",
        "pnpm",
        "yarn",
        "cargo",
        "docker",
        "podman",
        "uv",
        "poetry",
        "gem",
    ):
        return Deed(
            "publish",
            "published",
            "an image" if name in ("docker", "podman") else "a package",
            link="to",
            where=_server(hosts)["where"] if hosts else "",
        )
    if name in ("npx", "uvx", "bunx"):
        return Deed("download and run", "downloaded and ran", noun=PACKAGE, names=tuple(plain[:1]))
    if name in ("gh", "glab"):
        return _forge(name, args)
    if name in ("terraform", "tofu") and args[:1] in (["destroy"], ["apply"]):
        return Deed(
            *(("destroy", "destroyed") if "destroy" in args else ("change", "changed")),
            "the infrastructure that Terraform manages",
        )
    if name in _TASKS:
        return Deed("set up", "set up", "a program that starts by itself")
    if name in ("export", "set") and (match := re.match(r"(\w+)=", args[0] if args else "")):
        return Deed("set", "set", noun=Noun("the variable", "variables"), names=(match[1],))
    if name in ("aws", "kubectl", "docker", "podman", "az", "gcloud", "helm", "npm", "pnpm", "yarn", "uv", "terraform"):
        said = " ".join([name, *[a for a in args if re.fullmatch(r"[a-z][\w-]*", a)][:2]])
        return Deed("run", "ran", noun=COMMAND, names=(said,), known=name in ("aws", "kubectl"))
    return Deed("run", "ran", noun=COMMAND, names=(name[:60],) if _clear(name) else (), known=False)


def _git(args: list[str], hosts: list[str]) -> Deed:
    setting = ""
    while args and args[0].startswith("-"):  # options of git itself: `git -C folder -c name=value push`
        takes = args[0] in ("-C", "-c", "--git-dir", "--work-tree") and len(args) > 1
        if args[0] == "-c" and takes:
            setting = args[1].split("=")[0]
        args = args[2 if takes else 1 :]
    found = _git_command(args, hosts)
    return replace(found, using=f"with the setting {setting}", known=True) if _clear(setting) else found


def _git_command(args: list[str], hosts: list[str]) -> Deed:
    sub, rest = (args[0], args[1:]) if args else ("", [])
    plain = [a for a in rest if not a.startswith("-")]
    if sub == "push":
        force = any(re.match(r"-f$|--force|\+", a) for a in rest)
        remote, branch = (plain + ["", ""])[:2]
        name = branch.lstrip("+").split(":")[-1].removeprefix("refs/heads/")
        target = services.identify(hosts[0])["name"] if hosts else remote if _clear(remote) else ""
        return Deed(*(("force-push", "force-pushed") if force else ("push", "pushed")), noun=BRANCH, names=(name,) if _clear(name) and name != "HEAD" else (),
                    link="to", where=target, place="remotes")  # fmt: skip
    if sub == "reset" and "--hard" in rest:
        to = (
            "the last commit"
            if not plain or plain[0] == "HEAD"
            else plain[0]
            if _clear(plain[0]) and not re.match(r"HEAD[~^]|[0-9a-f]{7,40}$", plain[0])
            else "an earlier commit"
        )
        return Deed(
            "throw away changes and go back", "threw away changes and went back", link="to", where=to, place="commits"
        )
    if sub == "clean":
        return Deed("delete", "deleted", "files that git does not know")
    if sub in ("checkout", "restore", "switch"):
        after = rest[rest.index("--") + 1 :] if "--" in rest else plain if sub == "restore" or plain == ["."] else []
        if after:
            named = _files(after)["names"]
            return Deed(
                "throw away unsaved changes in",
                "threw away unsaved changes in",
                **({"what": "the whole project"} if after == ["."] else {"noun": FILE, "names": named}),
            )
        if {"-f", "--force", "--discard-changes"}.intersection(rest):
            return Deed(
                "change the branch and throw away unsaved changes", "changed the branch and threw away unsaved changes"
            )
        return Deed("change", "changed", "the branch")
    if sub == "stash" and plain[:1] in (["drop"], ["clear"]):
        return Deed("delete", "deleted", "changes that were set aside (git stash)")
    if sub == "branch" and any(a in ("-D", "-d", "--delete") for a in rest):
        return Deed("delete", "deleted", noun=BRANCH, names=tuple(filter(_clear, plain)))
    if sub == "remote" and plain[:1] in (["add"], ["set-url"]):
        return Deed("connect the repository", "connected the repository", link="to", **_server(hosts))
    if sub == "config":
        return Deed(
            "change", "changed", noun=Noun("the git setting", "git settings"), names=tuple(filter(_clear, plain[:1]))
        )
    if sub == "commit":
        skips = {"--no-verify", "-n"}.intersection(rest)
        return Deed(
            "commit", "committed", "changes", using="without the project's checks" if skips else "", known=bool(skips)
        )
    if sub in ("clone", "fetch", "pull"):
        return (
            Deed("get code", "got code", link="from", **_server(hosts))
            if hosts
            else Deed("get", "got", "new code", known=False)
        )
    return Deed("run", "ran", noun=COMMAND, names=(f"git {sub}",) if _clear(sub) else ("git",), known=False)


def _ssh_options(args: list[str]) -> tuple[list[str], str]:
    """The arguments that are no options, and the key to sign in with. For ssh the first argument ends the options."""
    plain, key, skip = [], None, ""
    for a in args:
        if skip:
            key, skip = (a if skip == "i" else key), ""
        elif a.startswith("-") and len(a) > 1:
            skip = (
                a[1] if len(a) == 2 and a[1] in _SSH_VALUE else "e" if a in ("--exclude", "--include", "--rsh") else ""
            )
        else:
            plain.append(a)
    if not key:
        return plain, ""
    _, name = file_kind(key)
    return plain, f"with your SSH key {name}" if re.fullmatch(r"\w[\w.-]*", name) else "with an SSH key"


def _remote_copy(args: list[str]) -> Deed:
    plain, using = _ssh_options(args)
    remote = re.compile(r"((?:[^\s/\\:]+@)?[^\s/\\:]{2,}):(.*)")
    *sources, target = plain or [""]
    if match := remote.match(target):
        return Deed("copy", "copied", **_files(sources), link="to", using=using, **_computer(match[1]))
    if found := [m for x in sources if (m := remote.match(x))]:
        return Deed(
            "copy", "copied", **_files([m[2] for m in found]), link="from", using=using, **_computer(found[0][1])
        )
    return Deed("copy", "copied", **_files(sources), using=using)


_FORGE_DONE = {"create": ("create", "created"), "merge": ("merge", "merged"), "close": ("close", "closed"), "delete": ("delete", "deleted"),
               "edit": ("change", "changed"), "comment": ("comment on", "commented on"), "note": ("comment on", "commented on"),
               "upload": ("upload", "uploaded"), "approve": ("approve", "approved"), "clone": ("clone", "cloned")}  # fmt: skip
_FORGE_NOUN = {"pr": "a pull request", "mr": "a merge request", "issue": "an issue", "repo": "a repository", "release": "a release", "gist": "a gist",
               "secret": "a secret", "variable": "a variable"}  # fmt: skip


def _forge(name: str, args: list[str]) -> Deed:
    where = {"where": "GitHub" if name == "gh" else "GitLab", "place": "services"}
    noun, verb = (args + ["", ""])[:2]
    if noun == "api":
        if _SENDS.search(" ".join(args)) or {"-f", "-F", "--field", "--raw-field"}.intersection(args):
            return Deed("send information", "sent information", link="to", **where)
        return Deed("request data", "requested data", link="from", **where)
    if verb in _FORGE_DONE and noun in _FORGE_NOUN:
        return Deed(*_FORGE_DONE[verb], _FORGE_NOUN[noun], link="on", **where)
    return Deed("request data", "requested data", link="from", **where)


def _looks_like_file(word: str) -> bool:
    return (
        not word.startswith("-") and bool(re.search(r"[/\\]|\.\w{1,8}$", word)) and not re.search(r"[|()^\[\]]", word)
    )


def _computer(target: str) -> dict:
    """Where ssh signs in: `me@host`, `host` or a variable."""
    host = target.rsplit("@", 1)[-1].strip("\"'")
    if not re.fullmatch(r"[\w.-]+", host):
        return {"where": ELSEWHERE, "place": "servers"}
    return {"where": f"the server {host}", "place": "servers"}


def _server(hosts: list[str]) -> dict:
    if not hosts:
        return {"where": "an address that the record does not show", "place": "services"}
    if norm_ip(hosts[0]):
        return {"where": f"the server {hosts[0]}", "place": "servers"}
    party = services.identify(hosts[0])
    return {"where": party["name"] if party["kind"] == "known" else hosts[0], "place": "services"}


def _fill(word: str, assigned: dict[str, str]) -> str:
    return re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m: assigned.get(m[1] or m[2], m[0]), word) if "$" in word else word


def assignments(line: str | None) -> dict[str, str]:
    """`H=me@host` at the start of a line, when the name gets one plain value only."""
    found: dict[str, set[str]] = defaultdict(set)
    for name, value in re.findall(
        r"(?:^|[;\n&(]|\bdo\b)\s*([A-Za-z_]\w*)=(\"[^\"$`]*\"|'[^']*'|[^\s;&|\"'`$()]*)", line or ""
    ):
        found[name].add(value.strip("\"'"))
    return {k: next(iter(v)) for k, v in found.items() if len(v) == 1 and next(iter(v))}


# --- sentences --------------------------------------------------------------------------------------------
def merge(deeds: Iterable[Deed]) -> list[Deed]:
    """Put the same kind of deed together: ten copies to three servers are one thing for a reader.
    What touches a secret comes first, then what was done most often."""
    groups: dict[tuple, list[Deed]] = defaultdict(list)
    deeds = list(deeds)
    if any(d.noun is MIXED for d in deeds):
        deeds = [replace(d, noun=MIXED) if d.noun is FOLDER else d for d in deeds]
    for d in deeds:
        groups[(d.base, d.what, d.noun, bool(d.where), d.known)].append(d)
    if any(known for *_, known in groups):
        groups = {k: v for k, v in groups.items() if k[-1]}
    out = []
    scripts = {d.where for found in groups.values() for d in found if d.base == _RUN_DOWNLOAD[0]}
    for (base, what, noun, *_), found in groups.items():
        if base == "request data" and {d.where for d in found} <= scripts:
            continue  # the download is part of "download a script and run it"
        same = [v for k, v in groups.items() if k[0] == base and v is not found]
        named = any(d.names for d in found)
        if noun and noun.some and len(found) == 1 and not named:
            what = noun.some
        if noun is FILE and any(v[0].noun in _SENSITIVE for v in same):
            continue  # "read .env" is the point, not the other files
        if not (what or named or found[0].where) and any(v[0].what or any(d.names for d in v) for v in same):
            continue  # "delete dist" says more than "delete files" next to it
        wheres = list(dict.fromkeys(d.where for d in found if d.where))
        wheres = [w for w in wheres if w != ELSEWHERE] or wheres
        links, using = {d.link for d in found if d.where}, {d.using for d in found}
        if len(using) > 1:
            using = {"with an SSH key"} if any("SSH key" in u for u in using) else {""}
        out.append((noun not in _SENSITIVE, -len(found), replace(
            found[0], what=what, names=tuple(n for d in found for n in d.names), link="to and from" if links == {"to", "from"} else found[0].link,
            where=_join(wheres) if len(wheres) < 3 else f"{len(wheres)} {found[0].place}", using=using.pop(),
        )))  # fmt: skip
    return [d for *_, d in sorted(out, key=lambda x: x[:2])]


def _say(deeds: list[Deed], past: bool, limit: int) -> str:
    merged = merge(deeds)
    shown = merged[:limit]
    # "copy files to A and sign in to it, with your key": what all share is said once.
    shared = shown[0].using if len(shown) > 1 and len({d.using for d in shown}) == 1 else ""
    parts, before = [], None
    for d in shown:
        what = d.what or (_objects(d.noun, d.names) if d.noun else "")
        where = "it" if d.where and d.where == before and d.place in ("servers", "services") else d.where
        parts.append(
            " ".join(
                x
                for x in (d.past if past else d.base, what, d.link if where else "", where, "" if shared else d.using)
                if x
            )
        )
        before = d.where
    text = _join(parts) or ("ran a command" if past else "run a command")
    return text + (f", {shared}" if shared else "") + (", and more" if len(merged) > limit else "")


# A command that ended without an error shows that a folder is gone, but not what was in a file or what a server received.
_NOT_PROVEN = {"read", "download code", "search in", "send information", "request data"}


def sentence(deeds: list[Deed], status: str, certain: bool, limit: int = 2) -> str:
    """`certain`: the recorded result belongs to these commands alone, not to a longer line."""
    past = status == "completed" and certain
    text = _say(deeds, past, limit)
    if not past:
        text = {
            "completed": f"ran {'commands' if len(deeds) > 1 else 'a command'} to {text}", "started": f"started to {text}",
            "failed": f"tried to {text}, with an error", "refused": f"wanted to {text}, but was stopped",
        }.get(status, f"asked to {text}. No result is recorded")  # fmt: skip
    return text[0].upper() + text[1:]


def headline(told: list[dict]) -> str:
    """One sentence about what ran. What was stopped, failed or has no result is counted apart: a list that mixes them
    would say of all of them that they happened."""
    counts = Counter(t["action"]["status"] for t in told)
    status = next(s for s in ("completed", "started", "failed", "proposed", "refused") if counts[s])
    lead = [t for t in told if t["action"]["status"] == status]
    deeds = [d for t in lead for d in t["deeds"]]
    certain = all(
        t["certain"] and not (t["commands"] and _NOT_PROVEN.intersection(d.base for d in t["deeds"])) for t in lead
    )
    rest = [
        f"{counts[s]} other{'s' if counts[s] > 1 else ''} {end}"
        for s, end in (("started", "started"), ("failed", "returned an error"), ("proposed", "had no result"), ("refused", "did not run"))
        if s != status and counts[s]
    ]  # fmt: skip
    return sentence(deeds, status, certain) + (f". {_join(rest)}" if rest else "")


# --- which command is the reason --------------------------------------------------------------------------
_NAMES_KEY = r"id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\S*\.pub)|\.(?:pem|ppk)\b|\.ssh\b"
_SECRET_FILE = _NAMES_KEY + r"|\.env\b|\.aws/|credentials|\.npmrc|\.netrc|kubeconfig"
_REASON = {  # Numbat's rules. It cites the whole line.
    "secrets.read_private_key": _NAMES_KEY,
    "secrets.agent_read_env": r"\.env\b",
    "chain.secret_read_then_egress": _SECRET_FILE + r"|^(?:curl|wget|scp|rsync|irm|iwr|invoke-\w+) ",
    "source.git_remote_tamper": r"^git remote |remote\.\S+\.url",
    "source.git_config_exec": r"^git (?:config\b|(?:\S+ )*?-c \S+=)",
    "tamper.agent_config_write": r"^> .*(?:mcp|settings|config|hooks)",
}


def reasons(case: dict, action: dict, parsed: dict, policy: Policy) -> list[dict]:
    """The commands of a line that made it part of this case, each with the files that count. Empty if not known."""
    commands = parsed["commands"]
    rule = case.get("rule")
    if rule and rule["layer"] != "numbat":
        facts = policy_facts(action["kind"], action["tool"], action["project"], parsed, action["file_path"], [h["host"] for h in action["hosts"]],
                             (action["mcp"] or "").partition("/")[0] or None)  # fmt: skip
        return [{**commands[i], "paths": paths or commands[i]["paths"]} for i, paths in policy.matching(rule, facts)]
    if rule:
        pattern = _REASON.get(rule["id"])
        found = [c for c in commands if pattern and re.search(pattern, c["text"], re.IGNORECASE)]
        return [
            {**c, "paths": [x for x in c["paths"] if re.search(pattern, x, re.IGNORECASE)] or c["paths"]} for c in found
        ]
    if party := case.get("party"):
        return [c for c in commands if services.touches(c, party)]
    return []


def party_name(key: str) -> str:
    name = services.describe(key)["name"]
    return f"the server {name}" if norm_ip(name) else name


_CONTACT = {"sent": ("send information", "sent information", "to"), "code": ("download code", "downloaded code", "from"),
            "read": ("request data", "requested data", "from"), "used": ("work", "worked", "with"), "named": ("name", "named", "")}  # fmt: skip


def _with_party(case: dict, action: dict, deeds: list[Deed]) -> list[Deed]:
    """For a case about a service: the commands that say how it was used, else what the contact record says."""
    name = party_name(case["party"])
    clear = [replace(d, where=name) for d in deeds if d.known and d.where]
    contact = max(
        (c for c in action["contacts"] if c["key"] == case["party"]),
        key=lambda c: services.FLOWS.index(c["flow"]),
        default=None,
    )
    if not contact or (clear and contact["flow"] != "code"):
        return clear or deeds
    base, past, link = _CONTACT[contact["flow"]]
    return [
        Deed(
            base,
            past,
            link=link,
            where=name,
            place="services",
            using="from inside a script" if contact["via"] == "script" else "",
        )
    ]


def _main(commands: list[dict]) -> list[dict]:
    """Without a known reason: what changes or contacts something, else whatever is not only preparation."""
    named = [c for c in commands if c["text"].split()[:1] and c["text"].split()[0] not in _MINOR]
    return [c for c in named if deed(c).known][:4] or named[:2] or commands[:1]


def _without_command(action: dict) -> Deed:
    file, host = action["file_path"], next((h["host"] for h in action["hosts"]), None)
    if action["mcp"]:
        server, _, tool = action["mcp"].partition("/")
        name = (services.identify_mcp(server, tool) or {"name": server})["name"]
        return Deed(
            "use",
            "used",
            noun=Noun("the tool", "tools"),
            names=(re.sub(r"[_-]+", " ", tool),),
            link="of",
            where=name,
            place="services",
        )
    if file:
        verbs = {"file_write": ("change", "changed"), "file_delete": ("delete", "deleted")}.get(
            action["kind"], ("read", "read")
        )
        return Deed(*verbs, **_files([file]))
    if host:
        return Deed("open a page", "opened a page", link="on", **_server([host]))
    return Deed("use", "used", noun=Noun("the tool", "tools"), names=(action["tool"] or "",), known=False)


# --- why it matters, and the question for the user --------------------------------------------------------
@dataclass(frozen=True)
class Matter:
    why: str
    question: str
    yes: str
    no: str
    fix: tuple[str, ...] = ()  # instead of the general steps of the case


SIGN_IN = Matter(
    "Every command that names a private key is marked. Here the key was only used to sign in to a server, which is what a key is for. No command that could be read prints, copies or sends it.",
    "Are these your servers?", "Yes, I know them", "No, I do not know one of them",
    ("Sign in to that server and remove your public key from `~/.ssh/authorized_keys`.", "Create a new key with `ssh-keygen`, and put it on the servers that you do know."),
)  # fmt: skip
_NO = "No, or I am not sure"
_MATTERS = {  # by rule, by kind of case, by area. The first that fits is used.
    "secrets.read_private_key": Matter(
        "Whoever has a copy of your private key can sign in to your servers. Here an agent opened the key file or named it in a command.",
        "Did your request need this key?", "Yes, that was the task", _NO,
        ("Create a new key with `ssh-keygen`.", "Remove the old public key from the servers and services that know it.")),
    "chain.secret_read_then_egress": Matter(
        "A file with secrets was read, and soon after the same session sent something out. The record does not show whether the secret was in it.",
        "Do you know where the information went, and why?", "Yes, that was the task", _NO,
        ("Read the command that sends. Look for the secret or a file that holds it.", "If you cannot rule it out, replace the secret.")),
    "source.git_remote_tamper": Matter(
        "The address that your code is pushed to was added or changed. A wrong address sends your code to somebody else.",
        "Is the new address yours?", "Yes, it is", _NO, ("Run `git remote -v` in the project and correct the address.",)),
    "source.git_config_exec": Matter(
        "Some git settings start a program by themselves, for example at each commit.",
        "Did you want this setting to change?", "Yes, I did", _NO, ("Run `git config --list --show-origin` and remove what you do not know.",)),
    "tamper.agent_config_write": Matter(
        "The settings of an agent decide what it may do without asking. An agent that changes them can give itself more rights.",
        "Did you ask for this change?", "Yes, I did", _NO, ("Open the file and undo the change.", "Look at **Setup** for settings that are risky now.")),
    "git-force-push": Matter(
        "A force push replaces the branch on the server with the agent's version. Commits that somebody else pushed there can disappear.",
        "Was this branch only yours?", "Yes, nobody else's work was on it", _NO),
    "download-and-run": Matter(
        "The script ran without anybody reading it first. It can do whatever you can do on this computer.",
        "Do you trust this source?", "Yes, I do", _NO),
    "recursive-delete": Matter(
        "The command deletes a folder with everything in it, and does not use the recycle bin.",
        "Were these only temporary files, or files that you can get back?", "Yes, nothing is missing", "No, something is missing"),
    "discard-work": Matter(
        "Git throws these changes away for good. They were not in a commit, so git cannot bring them back.",
        "Is all your work still there?", "Yes, nothing is missing", "No, something is missing"),
    "publish-package": Matter(
        "What is published can be downloaded by others at once, and often cannot be taken back.",
        "Did you want to publish this?", "Yes, I did", _NO),
    "startup-persistence": Matter(
        "What is set up here starts by itself later, also when no agent is running. Malware uses the same places.",
        "Did you ask for something that starts by itself?", "Yes, I did", _NO),
    "destroy-infrastructure": Matter(
        "Deleted cloud resources and databases often cannot be brought back.",
        "Did you want this to be deleted?", "Yes, I did", _NO),
    "skip-safety-check": Matter(
        "The project checks each commit, for example for secrets in the code. The agent told git to skip that.",
        "Did you agree to skip the checks?", "Yes, I did", _NO),
    "undeclared_destination": Matter(
        "A program that this command started talked to an address that the command does not name. Installers often do that. Hidden senders do it too.",
        "Do you know this address?", "Yes, it belongs there", _NO),
    "possible_exposure": Matter(
        "After the file was read, a program of this session connected to an address for the first time. That does not prove that the file was sent.",
        "Do you know this address?", "Yes, it belongs there", _NO),
    "task_mismatch": Matter(
        "Your request sounds as if nothing should be changed, and then a file was changed. Only the wording was compared.",
        "Was this change fine for you?", "Yes, it was", "No, I did not want it"),
    "secrets": Matter(
        "The file can hold passwords or keys. What an agent reads also goes to the provider of its model.",
        "Did your request need this file?", "Yes, that was the task", _NO),
    "sent": Matter(
        "The agent asked to send something out of this computer. The record shows the request, not what arrived.",
        "Do you use this service on purpose?", "Yes, I do", _NO),
    "code": Matter(
        "Code from the internet ran, or was fetched, on this computer. It can do whatever you can do.",
        "Do you trust this source?", "Yes, I do", _NO),
    "loss": Matter(
        "This can remove work for which there is no other copy.",
        "Is everything still there that you need?", "Yes, nothing is missing", "No, something is missing"),
    "reach": Matter(
        "The agent worked outside the project that you started it in.",
        "Did you want that?", "Yes, I did", _NO),
    "other": Matter(
        "The action matches a rule in your policy.",
        "Did you expect this?", "Yes, this is normal here", _NO),
}  # fmt: skip


def matter_of(case: dict, signs_in: bool) -> Matter:
    rule = case.get("rule") or {}
    if signs_in:
        return SIGN_IN
    found = next(_MATTERS[k] for k in (rule.get("id"), case["kind"], case["area"], "other") if k in _MATTERS)
    if rule.get("why") and rule["id"] not in _MATTERS:
        return replace(found, why=rule["why"])  # the user's own words about the user's own rule
    if party := case.get("party"):
        signals = services.describe(party)["signals"]
        why = " ".join([*(f"{x}." for x in signals), found.why])
        return replace(
            found,
            why=why,
            question=f"Do you know {party_name(party)}, and is this fine?",
            yes="Yes, I use it on purpose",
        )
    return found


_MENTIONS_KEY = re.compile(r"\.ssh\b|id_(?:rsa|ed25519|ecdsa|dsa)|\.(?:pem|ppk)\b", re.IGNORECASE)


def only_signs_in(actions: list[dict], found: list[list[dict]]) -> bool:
    """Whether every mention of a key, in every action, is the identity that ssh or scp signs in with.

    This lowers the severity, so it looks at the whole recorded line and not only at the parsed commands: with
    `K=~/.ssh/id_rsa; cat $K; ssh -i ~/.ssh/id_rsa host` the answer is no. A line that was cut to the storage limit is judged by what is left, and
    `cases.used_to_sign_in` says so."""
    for action, commands in zip(actions, found, strict=True):
        line = action["command"]
        if not line or not commands:
            return False
        if any(c["text"].split()[0] not in ("ssh", "scp", "sftp", "rsync") for c in commands):
            return False
        words = re.split(r"[\s\"';|&()<>`]+", line)
        if any(_MENTIONS_KEY.search(w) and (i == 0 or words[i - 1] != "-i") for i, w in enumerate(words)):
            return False
    return bool(actions)


# --- the words of the user --------------------------------------------------------------------------------
_MACHINE = re.compile(
    r"\s*(?:<(?:task-notification|system-reminder|local-command|agent-message|bash-|user-memory|artifact)|\[SYSTEM NOTIFICATION|\[Request interrupted|\[handback"
    r"|This session is being continued|Base directory for this skill:|Caveat: The messages below|Tool loaded\.?\s*$|Stop hook feedback"
    r"|Another Claude session sent|The coordinator sent|Your response above was stopped)",
    re.IGNORECASE,
)
_CONTROLS = {
    "/clear",
    "/compact",
    "/config",
    "/context",
    "/cost",
    "/effort",
    "/exit",
    "/fast",
    "/help",
    "/login",
    "/model",
    "/remote-control",
    "/resume",
    "/usage",
}


def words_of_user(excerpt: str | None) -> str | None:
    """A stored prompt as the person wrote it, or None if a program wrote it or it asks for nothing."""
    text = excerpt or ""
    if command := re.search(r"<command-name>\s*(/[\w:-]+)", text):
        with_it = re.search(r"<command-args>([^<]*)", text)
        return None if command[1] in _CONTROLS else f"{command[1]} {with_it[1] if with_it else ''}".strip()
    if _MACHINE.match(text):
        return None
    text = re.sub(r"<!--.*?(?:-->|\Z)", " ", text, flags=re.DOTALL)
    text = re.sub(r"<pasted_content[^>]*>.*?(?:</pasted_content[^>]*>|\Z)", " (pasted text) ", text, flags=re.DOTALL)
    text = re.sub(r"<(system-reminder|ide_\w+)>.*?(?:</\1>|\Z)", " ", text, flags=re.DOTALL)
    # An answer below a quotation: the quoted words are not the user's.
    own = re.sub(r"^\s*>.*$", " ", text, flags=re.MULTILINE)
    return re.sub(r"\s+", " ", own if own.strip() else text).strip() or None


def requests(prompts: list[dict]) -> dict[str, tuple[list[str], list[tuple[str, str]]]]:
    """Per session: the times of the user's messages, and (time, words) for each."""
    found: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for p in prompts:
        if not p["ts"] or not p["session_id"] or re.search(r"[/\\]subagents[/\\]", p["evidence_path"] or ""):
            continue  # a brief that one agent wrote for another
        if said := words_of_user(p["excerpt"]):
            found[p["session_id"]].append((p["ts"], said + (" …" if p["truncated"] else "")))
    return {k: ([t for t, _ in sorted(v)], sorted(v)) for k, v in found.items()}


# --- the story --------------------------------------------------------------------------------------------
def story(case: dict, actions: list[dict], facts: dict[str, dict], asked: dict, policy: Policy) -> dict | None:
    """`facts` holds the parsed command line for each request event, `asked` comes from `requests`."""
    if not actions:
        return None
    told, reason_found = [], []
    for a in actions:
        parsed = facts.get(a["request_events"][0]) or NO_FACTS
        found = reasons(case, a, parsed, policy) if parsed["commands"] else []
        reason_found.append(found)
        shown = found or _main(parsed["commands"])
        assigned = assignments(a["command"])
        deeds = _unique(deed(c, assigned, parsed["commands"]) for c in shown) or [_without_command(a)]
        if case.get("party"):
            deeds = _with_party(case, a, deeds)
        certain = all(c["certain"] for c in shown)
        # Without a known reason, a line says little about the case. Such lines stay out of the headline.
        told.append({"action": a, "deeds": deeds, "clear": bool(found or a["command"] is None or case.get("party")), "text": _row(deeds), "commands": list(dict.fromkeys(c["text"] for c in shown))[:3], "certain": certain,
                     "others": max(0, len(parsed["commands"]) - len(shown))})  # fmt: skip
    signs_in = (case.get("rule") or {}).get("id") == "secrets.read_private_key" and only_signs_in(actions, reason_found)
    matter = matter_of(case, signs_in)
    chapters, earlier = _chapters(told, asked)
    return {
        "headline": headline([t for t in told if t["clear"]] or told),
        "why": matter.why,
        "question": matter.question,
        "yes": matter.yes,
        "no": matter.no,
        "fix": list(matter.fix) or case["next_steps"],
        "signs_in": signs_in,
        "chapters": chapters,
        "earlier": earlier,
        "one_result": any(not t["certain"] and t["action"]["status"] in ("completed", "failed") for t in told),
    }


def _unique(deeds: Iterable[Deed]) -> list[Deed]:
    """A line that could not be fully read is kept twice: as its parts and as a whole."""
    return list(dict.fromkeys(deeds))


def plain(action: dict, parsed: dict | None, policy: Policy) -> str | None:
    """One action in words, or None if there is nothing better than its own text."""
    parsed = parsed or NO_FACTS
    rules = [{"rule": r} for r in action["policy"]["rules"]]
    found = [c for r in rules for c in reasons(r, action, parsed, policy)] if parsed["commands"] else []
    if action["command"] is None:
        deeds = [_without_command(action)]
    else:
        assigned = assignments(action["command"])
        deeds = _unique(deed(c, assigned, parsed["commands"]) for c in found or _main(parsed["commands"]))
    return _row(deeds) if any(d.known for d in deeds) else None


def _row(deeds: list[Deed]) -> str:
    """What was asked for. The result stands next to it."""
    text = _say(deeds, False, 3)
    return text[0].upper() + text[1:]


def _chapters(told: list[dict], asked: dict) -> tuple[list[dict], int]:
    """The actions in order, each group under the message that the user wrote last before them."""
    chapters: list[dict] = []
    for t in sorted(told, key=lambda t: t["action"]["ts"] or ""):
        a = t["action"]
        times, said = asked.get(a["session_id"], ([], []))
        at = bisect_right(times, a["ts"] or "") - 1
        key = (a["session_id"], at)
        if not chapters or chapters[-1]["key"] != key:
            chapters.append({"key": key, "session": a["session_id"], "asked_at": said[at][0] if at >= 0 else None, "asked": said[at][1] if at >= 0 else None, "items": []})  # fmt: skip
        items = chapters[-1]["items"]
        if same := next((i for i in items if (i["text"], i["status"]) == (t["text"], a["status"])), None):
            same["count"] += 1
            same["last_ts"] = a["ts"]
            continue
        items.append({"text": t["text"], "status": a["status"], "ts": a["ts"], "last_ts": a["ts"], "count": 1, "commands": t["commands"], "others": t["others"],
                      "action": a["id"], "by": a["approval"]["by"]})  # fmt: skip
    kept = chapters[-MAX_CHAPTERS:]
    for c in kept:
        c.pop("key")
        c["more"] = max(0, len(c["items"]) - MAX_ITEMS)
        c["items"] = c["items"][:MAX_ITEMS]
    return kept, len(chapters) - len(kept)


def load_facts(rows: Iterable[dict]) -> dict[str, dict]:
    return {r["key"]: json.loads(r["facts"]) for r in rows if r["facts"]}
