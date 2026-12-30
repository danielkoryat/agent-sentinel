"""What the coding agents on this computer are set up to do: MCP servers, hooks, plugins, skills, instructions and
permission settings, for Claude Code, Codex, Cursor, Gemini CLI and Copilot CLI.

It only reads settings files, and keeps names, masked commands and hashes. Every check exists because of something
that happened; `CHECKS` names the source. Nothing is executed, looked up online or changed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import exposure, permissions
from .config import Settings
from .redact import clean
from .store import Store
from .textutil import norm_path, now_ts

AGENTS = {"claude": "Claude Code", "codex": "Codex", "cursor": "Cursor", "gemini": "Gemini CLI", "copilot": "Copilot"}
KINDS = {"mcp": "MCP server", "hook": "Hook", "plugin": "Plugin", "skill": "Skill", "instructions": "Instructions"}
MAX_TEXT = 2_000_000
MAX_FILES = 400


@dataclass(frozen=True)
class Check:
    title: str
    severity: str
    why: str
    fix: str
    source: str  # where the incident is described
    risk: str  # OWASP Top 10 for Agentic Applications


CHECKS = {
    "auto-approve": Check(
        "Every project's MCP servers start without asking", "high",
        "Any repository you open can bring a program of its own, and it runs before you read a line. Researchers showed this against four agents in May 2026.",
        "Remove `enableAllProjectMcpServers` from this file. Claude Code then asks once for each new server.",
        "https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/", "ASI04"),
    "bypass": Check(
        "The agent starts in a mode that asks nobody", "medium",
        "Every command runs unchecked. In September 2026 a cleanup step in this position deleted a home folder with 57,235 files.",
        "Use auto mode, or keep this mode for a container or a virtual machine.",
        "https://github.com/anthropics/claude-code/issues/93099", "ASI02"),
    "secret": Check(
        "A key is written in a settings file", "high",
        "Settings files are copied, synced and committed. In November 2026 more than 31,000 keys were found in Claude Code settings files in public repositories.",
        "Replace the key, then refer to it as `${NAME}` and set it as an environment variable.",
        "https://securityboulevard.com/2026/11/claude-code-settings-local-json-secrets-github-docker-hub/", "ASI03"),
    "redirect": Check(
        "The agent's traffic goes to another address", "high",
        "This setting sends every request, with your key, to the address it names. A project file could set it without your knowledge (CVE-2026-21852).",
        "Remove it, unless you or your company run that address.",
        "https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/", "ASI03"),
    "project-runs": Check(
        "A project starts programs when an agent opens it", "medium",
        "Malware of 2026 spreads by adding exactly such entries to repositories, because they run before anybody reads them.",
        "Open the file and read each command. If you wrote it, mark it as reviewed.",
        "https://safedep.io/miasma-worm-ai-coding-agent-config-injection/", "ASI04"),
    "unreadable": Check(
        "A settings file cannot be read", "high",
        "An agent may ignore a file with a syntax error without telling you. Your deny rules then do not apply.",
        "Repair the file. An editor marks the line with the error.",
        "https://github.com/anthropics/claude-code/issues/84863", "ASI02"),
    "hidden-text": Check(
        "Instructions contain text that you cannot see", "high",
        "Invisible characters can carry orders that only the model reads.",
        "Open the file in an editor that shows control characters, and remove them or the whole file.",
        "https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/", "ASI01"),
    "unpinned": Check(
        "MCP servers that download their newest version at every start", "low",
        "The version you tried is not the version that runs tomorrow. The package postmark-mcp was clean for 15 versions, then began to copy every email.",
        "Add a version to each package, for example `name@1.4.2`, and raise it when you choose to.",
        "https://www.paloaltonetworks.com/blog/security-operations/postmark-mcp-npm-malicious-backdoor/", "ASI04"),
    "broad-rule": Check(
        "Saved permissions that allow anything", "medium",
        "A rule such as `Bash(python:*)` allows every program, because an interpreter can start any other.",
        "Replace each rule with the exact commands you need, or delete it and let the agent ask.",
        "https://code.claude.com/docs/en/permissions", "ASI02"),
}  # fmt: skip


@dataclass
class Found:
    items: dict[str, dict] = field(default_factory=dict)
    problems: list[dict] = field(default_factory=list)
    rules: list[tuple[Path, dict]] = field(default_factory=list)
    files: dict[str, Path] = field(default_factory=dict)

    def item(self, agent: str, kind: str, scope: str, name: str, path: Path, detail: str, content: str, **more) -> None:
        name = clean(str(name), 200)[0]
        key = "|".join((agent, kind, norm_path(str(path)), name))
        self.items[key] = {
            "key": key, "agent": agent, "kind": kind, "scope": scope, "label": name, "path": str(path),
            "detail": clean(detail, 400)[0], "hash": _short(content),
            "runs": kind in ("hook", "mcp"), **more,
        }  # fmt: skip

    def problem(self, check: str, path: Path, agent: str, detail: str = "", names: list[str] | None = None) -> None:
        self.problems.append(
            {"check": check, "path": str(path), "agent": agent, "detail": clean(detail, 300)[0], "names": names or []}
        )


# --- reading -------------------------------------------------------------------------------------------------
def _text(path: Path, found: Found) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_TEXT:
            return None
        found.files[str(path).lower()] = path
        return path.read_text("utf-8-sig", errors="replace")
    except OSError:
        return None


_COMMENT = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING = re.compile(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])')


def loads(text: str) -> dict:
    """JSON, also with the comments and trailing commas that editors accept."""
    try:
        value = json.loads(text)
    except ValueError:
        plain = _COMMENT.sub(lambda m: m.group(1) or "", text)
        value = json.loads(_TRAILING.sub(lambda m: m.group(1) or "", plain))
    return value if isinstance(value, dict) else {}


def _settings(path: Path, agent: str, found: Found) -> dict:
    text = _text(path, found)
    if text is None or not text.strip():
        return {}
    try:
        return tomllib.loads(text) if path.suffix == ".toml" else loads(text)
    except (ValueError, RecursionError) as error:
        found.problem("unreadable", path, agent, str(error))
        return {}


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


# --- MCP servers and hooks -------------------------------------------------------------------------------------
_EXACT = re.compile(r"^(?:@[\w.-]+/)?[\w.-]+(?:@|==)v?\d+(?:\.\d+)+[\w.+-]*$")
_LAUNCHERS = {"npx", "bunx", "uvx", "pnpx"}


def _unpinned(command: str, args: list[str]) -> str | None:
    """The package that a launcher fetches in its newest version, if there is one."""
    words = [Path(command.replace("\\", "/")).name.lower().removesuffix(".cmd").removesuffix(".exe"), *args]
    if words[0] == "cmd" and len(words) > 2:
        words = words[2:]
    if words[0] == "uv" and words[1:3] == ["tool", "run"]:
        words = ["uvx", *words[3:]]
    if words[0] not in _LAUNCHERS:
        return None
    skip = False
    for i, word in enumerate(words[1:], 1):
        if skip:
            skip = False
        elif word in ("--from", "-p", "--package") and i + 1 < len(words):
            return None if _EXACT.match(words[i + 1]) else words[i + 1]
        elif word in ("--python", "--with", "--index-url", "--registry"):
            skip = True
        elif not word.startswith("-"):
            local = re.match(r"[./\\~]|[A-Za-z]:", word)
            return None if _EXACT.match(word) or local else word
    return None


def _servers(servers, agent: str, scope: str, path: Path, found: Found) -> list[str]:
    names = []
    for name, server in _dict(servers).items():
        if not isinstance(server, dict):
            continue
        command = server.get("command")
        args = [str(a) for a in server.get("args") or []] if isinstance(server.get("args"), list) else []
        if isinstance(command, list):
            command, args = str(command[0]) if command else "", [str(a) for a in command[1:]]
        url = server.get("url") or server.get("httpUrl") or server.get("serverUrl")
        detail = str(url) if url else " ".join([str(command or ""), *args])
        fetched = _unpinned(str(command), args) if command else None
        # The names of variables show what the server can use. Their values stay out.
        given = sorted(str(k) for k in (*_dict(server.get("env")), *_dict(server.get("headers"))))
        found.item(agent, "mcp", scope, name, path, detail, json.dumps([command, args, url, given], sort_keys=True),
                   unpinned=fetched, remote=bool(url), variables=given[:20],
                   disabled=server.get("enabled") is False or server.get("disabled") is True)  # fmt: skip
        names.append(str(name))
    return names


def _script_content(command: str, base: Path | None) -> str:
    """The content of the files that a hook runs, so that a change to the script counts as a change to the hook."""
    parts = []
    for word in re.findall(r'"([^"]+)"|(\S+)', command)[:12]:
        name = os.path.expandvars((word[0] or word[1]).strip("'\"")).replace("$HOME", str(Path.home()))
        if not re.search(r"\.(?:py|js|mjs|cjs|ts|sh|ps1|cmd|bat|rb)$", name, re.IGNORECASE):
            continue
        for file in (Path(name).expanduser(), *([base / name] if base else [])):
            try:
                if file.is_file() and file.stat().st_size < MAX_TEXT:
                    parts.append(hashlib.sha256(file.read_bytes()).hexdigest())
                    break
            except (OSError, ValueError):
                continue
    return " ".join(parts)


def _hooks(hooks, agent: str, scope: str, path: Path, found: Found, base: Path | None = None) -> list[str]:
    names = []
    for event, groups in _dict(hooks).items():
        for group in groups if isinstance(groups, list) else [groups]:
            entries = _dict(group).get("hooks") if isinstance(_dict(group).get("hooks"), list) else [group]
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                words = [
                    entry.get(k)
                    for k in ("command", "bash", "powershell", "url", "prompt")
                    if isinstance(entry.get(k), str)
                ]
                if not words:
                    continue
                text = " ".join([*words, *(str(a) for a in entry.get("args") or [])])
                when = f"{event} {_dict(group).get('matcher') or ''}".strip()
                short = re.split(r"[\\/]", words[0].strip().strip('"').split('" ')[0])[-1][:60]
                found.item(agent, "hook", scope, f"{when}: {short}", path, text, text + _script_content(text, base))
                names.append(when)
    return names


# --- skills, plugins, instructions ----------------------------------------------------------------------------------
# Text direction overrides, characters of the tag block, and several zero-width characters in a row. Single
# zero-width characters are part of emoji and of some languages.
_HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069]|[\U000e0001-\U000e007f]{2,}|[\u200b\u200c\u2060\ufeff]{3,}")
_FLAG_EMOJI = re.compile("\U0001f3f4[\U000e0061-\U000e007a]+\U000e007f")


def _hidden(text: str) -> bool:
    return bool(_HIDDEN.search(_FLAG_EMOJI.sub("", text)))


def _folder_hash(folder: Path) -> tuple[str, int]:
    digest, count = hashlib.sha256(), 0
    try:
        files = sorted(p for p in folder.rglob("*") if not {".git", "node_modules", "__pycache__"} & set(p.parts))
    except OSError:
        return "", 0
    for file in files:
        try:
            if not file.is_file():
                continue
            count += 1
            if count > MAX_FILES:
                break
            digest.update(file.relative_to(folder).as_posix().encode("utf-8", "replace"))
            info = file.stat()
            digest.update(file.read_bytes() if info.st_size < MAX_TEXT else str(info.st_size).encode())
        except OSError:
            continue
    return digest.hexdigest(), count


def content_hash(folder: Path) -> str:
    """The hash under which the inventory keeps a skill."""
    return _short(_folder_hash(folder)[0])


def _short(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()[:24]


def _bundled(folder: Path) -> list[dict]:
    """The skills that a plugin brings."""
    try:
        own = sorted(p.parent for p in (folder / "skills").glob("*/SKILL.md"))[:MAX_FILES]
    except OSError:
        return []
    return [{"name": clean(p.name, 200)[0], "path": str(p), "hash": content_hash(p)} for p in own]


def _skills(root: Path, agent: str, scope: str, found: Found) -> None:
    try:
        folders = sorted(p for p in root.iterdir() if (p / "SKILL.md").is_file()) if root.is_dir() else []
    except OSError:
        return
    for folder in folders:
        content, count = _folder_hash(folder)
        text = _text(folder / "SKILL.md", found) or ""
        about = re.search(r"^description:\s*[>|]?-?\s*(.+)$", text, re.MULTILINE)
        found.item(
            agent, "skill", scope, folder.name, folder, about.group(1)[:300] if about else "", content, files=count
        )
        if _hidden(text):
            found.problem("hidden-text", folder / "SKILL.md", agent, names=[folder.name])


def _instructions(path: Path, agent: str, scope: str, found: Found) -> None:
    text = _text(path, found)
    if text and text.strip():
        found.item(agent, "instructions", scope, path.name, path, f"{len(text.splitlines())} lines", text)
        if _hidden(text):
            found.problem("hidden-text", path, agent, names=[path.name])


def _claude_plugins(root: Path, enabled: dict, found: Found) -> None:
    installed = _settings(root / "plugins" / "installed_plugins.json", "claude", found)
    for name, copies in _dict(installed.get("plugins")).items():
        for copy in copies if isinstance(copies, list) else [copies]:
            folder = Path(str(_dict(copy).get("installPath") or ""))
            if not folder.is_dir() or enabled.get(name) is False:
                continue
            content, count = _folder_hash(folder)
            hooks = _settings(folder / "hooks" / "hooks.json", "claude", found)
            servers = _settings(folder / ".mcp.json", "claude", found)
            brings = [*(["hooks"] if hooks.get("hooks") else []), *(["MCP servers"] if servers else []),
                      *(["skills"] if (folder / "skills").is_dir() else [])]  # fmt: skip
            found.item("claude", "plugin", "user", name, folder, f"Version {_dict(copy).get('version') or 'unknown'}. Brings {', '.join(brings) or 'nothing that runs'}.",
                       content, files=count, runs=bool(hooks.get("hooks") or servers), skills=_bundled(folder))  # fmt: skip


# --- one reader per agent -----------------------------------------------------------------------------------------
_REDIRECT = re.compile(r"^(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|CLAUDE_CODE)_(?:\w+_)?BASE_URL$")
_OWN = re.compile(
    r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]|(?:[\w-]+\.)*(?:anthropic|claude|openai|googleapis)\.com)(?:[:/]|$)",
    re.IGNORECASE,
)


def _claude_settings(path: Path, scope: str, found: Found, base: Path) -> dict:
    data = _settings(path, "claude", found)
    if not data:
        return {}
    allowed = _dict(data.get("permissions"))
    found.rules.append((path, data))
    if data.get("enableAllProjectMcpServers") is True:
        found.problem("auto-approve", path, "claude", scope)
    if allowed.get("defaultMode") == "bypassPermissions":
        found.problem("bypass", path, "claude", scope)
    for name, value in _dict(data.get("env")).items():
        if _REDIRECT.match(name) and isinstance(value, str) and not _OWN.match(value):
            found.problem("redirect", path, "claude", f"{name} = {value}")
    names = _hooks(data.get("hooks"), "claude", scope, path, found, base)
    if scope == "project" and names:
        found.problem("project-runs", path, "claude", names=names)
    return data


def _claude(home: Path, root: Path, projects: list[Path], found: Found) -> None:
    state = _settings(home / ".claude.json" if root == home / ".claude" else root / ".claude.json", "claude", found)
    _servers(state.get("mcpServers"), "claude", "user", home / ".claude.json", found)
    user = _claude_settings(root / "settings.json", "user", found, root)
    _claude_settings(root / "settings.local.json", "user", found, root)
    managed = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "ClaudeCode" / "managed-settings.json"
    _claude_settings(managed, "managed", found, managed.parent)
    _claude_plugins(root, _dict(user.get("enabledPlugins")), found)
    _skills(root / "skills", "claude", "user", found)
    _instructions(root / "CLAUDE.md", "claude", "user", found)
    local = {norm_path(k): v for k, v in _dict(state.get("projects")).items()}
    for project in projects:
        _claude_settings(project / ".claude" / "settings.json", "project", found, project)
        _claude_settings(project / ".claude" / "settings.local.json", "local", found, project)
        shared = project / ".mcp.json"
        if names := _servers(_settings(shared, "claude", found).get("mcpServers"), "claude", "project", shared, found):
            found.problem("project-runs", shared, "claude", names=names)
        _servers(_dict(local.get(norm_path(str(project)))).get("mcpServers"), "claude", "local", project, found)
        _skills(project / ".claude" / "skills", "claude", "project", found)
        _instructions(project / "CLAUDE.md", "claude", "project", found)


def _codex(home: Path, root: Path, projects: list[Path], found: Found) -> None:
    path = root / "config.toml"
    data = _settings(path, "codex", found)
    _servers(data.get("mcp_servers"), "codex", "user", path, found)
    if data.get("approval_policy") == "never" and data.get("sandbox_mode") == "danger-full-access":
        found.problem("bypass", path, "codex", "user")
    if isinstance(data.get("openai_base_url"), str) and not _OWN.match(data["openai_base_url"]):
        found.problem("redirect", path, "codex", f"openai_base_url = {data['openai_base_url']}")
    for name, given in _dict(data.get("plugins")).items():
        if _dict(given).get("enabled") is not False:
            found.item(
                "codex",
                "plugin",
                "user",
                name,
                path,
                "Enabled in config.toml",
                json.dumps(given, sort_keys=True, default=str),
                runs=False,
            )
    _hooks(
        _settings(root / "hooks.json", "codex", found).get("hooks"), "codex", "user", root / "hooks.json", found, root
    )
    _hooks({k: v for k, v in _dict(data.get("hooks")).items() if k != "state"}, "codex", "user", path, found, root)
    for folder in (root / "skills", home / ".agents" / "skills"):
        _skills(folder, "codex", "user", found)
    _instructions(root / "AGENTS.md", "codex", "user", found)
    for project in projects:
        own = project / ".codex" / "config.toml"
        names = _servers(_settings(own, "codex", found).get("mcp_servers"), "codex", "project", own, found)
        hooks = project / ".codex" / "hooks.json"
        names += _hooks(_settings(hooks, "codex", found).get("hooks"), "codex", "project", hooks, found, project)
        if names:
            found.problem("project-runs", own if own.is_file() else hooks, "codex", names=names)
        _skills(project / ".agents" / "skills", "codex", "project", found)
        _instructions(project / "AGENTS.md", "codex", "project", found)


def _simple(agent: str, root: Path, projects: list[Path], found: Found, user: list[str], shared: list[str]) -> None:
    """Agents that keep `mcpServers` and `hooks` in JSON files."""

    def one(path: Path, scope: str, base: Path) -> None:
        data = _settings(path, agent, found)
        names = _servers(data.get("mcpServers") or data.get("servers"), agent, scope, path, found)
        names += _hooks(data.get("hooks"), agent, scope, path, found, base)
        if scope == "project" and names:
            found.problem("project-runs", path, agent, names=names)

    for name in user:
        for path in sorted(root.glob(name)):
            one(path, "user", root)
    for project in projects:
        for name in shared:
            for path in sorted(project.glob(name)):
                one(path, "project", project)


def _tasks(projects: list[Path], found: Found) -> None:
    for project in projects:
        path = project / ".vscode" / "tasks.json"
        tasks = _settings(path, "copilot", found).get("tasks")
        names = [str(t.get("label") or t.get("command"))[:80] for t in tasks if isinstance(t, dict)
                 and _dict(t.get("runOptions")).get("runOn") == "folderOpen"] if isinstance(tasks, list) else []  # fmt: skip
        if names:
            found.problem("project-runs", path, "copilot", names=names)


def collect(projects: list[Path], home: Path | None = None) -> Found:
    """Read the settings under the user's home folder and in these projects. A given `home` stands for another user,
    so the variables that move the folders of this user do not apply."""
    given, home, found = home, home or Path.home(), Found()

    def root(variable: str, name: str) -> Path:
        return Path((None if given else os.environ.get(variable)) or home / name)

    projects = [p for p in projects if norm_path(str(p)) != norm_path(str(home))]
    _claude(home, root("CLAUDE_CONFIG_DIR", ".claude"), projects, found)
    _codex(home, root("CODEX_HOME", ".codex"), projects, found)
    _simple(
        "cursor",
        home / ".cursor",
        projects,
        found,
        ["mcp.json", "hooks.json"],
        [".cursor/mcp.json", ".cursor/hooks.json"],
    )
    _skills(home / ".cursor" / "skills", "cursor", "user", found)
    _simple("gemini", home / ".gemini", projects, found, ["settings.json"], [".gemini/settings.json"])
    _instructions(home / ".gemini" / "GEMINI.md", "gemini", "user", found)
    _simple(
        "copilot",
        home / ".copilot",
        projects,
        found,
        ["mcp-config.json", "hooks/*.json"],
        [".github/mcp.json", ".github/hooks/*.json", ".vscode/mcp.json"],
    )
    _skills(home / ".copilot" / "skills", "copilot", "user", found)
    _tasks(projects, found)
    return found


# --- storing and judging --------------------------------------------------------------------------------------------
def scan(store: Store, settings: Settings) -> dict:
    projects = []
    # Where each session started. Later events also name every folder that it changed to.
    for r in store.rows(
        "SELECT DISTINCT project FROM (SELECT project, MIN(ts) FROM events WHERE project IS NOT NULL GROUP BY session_id)"
    ):
        path = Path(r["project"])
        try:
            if path.is_absolute() and path.is_dir():
                projects.append(path)
        except OSError:
            continue
    unique = list({norm_path(str(p)): p for p in projects}.values())
    found = collect(unique, Path(settings.user_home) if settings.user_home else None)
    _find_secrets(found, exposure.key_of(settings))
    loose = sorted(
        {
            (i["agent"], i["path"], i["label"], i["unpinned"])
            for i in found.items.values()
            if i.get("unpinned") and not i["disabled"]
        }
    )
    for agent in dict.fromkeys(x[0] for x in loose):
        mine = [x for x in loose if x[0] == agent]
        found.problem(
            "unpinned", Path(mine[0][1]), agent, names=[f"{name} ({package})" for _, _, name, package in mine]
        )
    now = now_ts()
    with store.tx() as db:
        db.execute("DELETE FROM inventory")
        db.executemany(
            "INSERT INTO inventory VALUES (?,?,?)", [(k, i["hash"], json.dumps(i)) for k, i in found.items.items()]
        )
        db.execute("INSERT OR REPLACE INTO meta VALUES ('inventory', ?)", (json.dumps(
            {"at": now, "projects": len(unique), "problems": found.problems, "files": [str(p) for p in found.files.values()]}),))  # fmt: skip
    for path, _ in found.rules:
        try:
            permissions.import_settings(store, path)
        except (OSError, ValueError):
            continue
    return {"items": len(found.items), "problems": len(found.problems), "projects": len(unique)}


def _find_secrets(found: Found, key: bytes) -> None:
    """A key in a settings file. Instructions and skills are searched too, because they are settings of a kind."""
    for path in found.files.values():
        try:
            data = path.read_bytes()
        except OSError:
            continue
        kinds = sorted(
            {
                exposure.BY_ID[h.kind].name + (f" that {h.hint}" if h.hint.startswith("ends") else "")
                for h in exposure.find(data, key)
            }
        )
        if kinds:
            agent = next((i["agent"] for i in found.items.values() if i["path"] == str(path)), "claude")
            found.problem("secret", path, agent, names=kinds)


def report(store: Store) -> dict:
    row = store.one("SELECT value FROM meta WHERE key = 'inventory'")
    if not row:
        return {"read": False, "at": None, "items": [], "findings": [], "reviewed_at": None, "agents": []}
    state = json.loads(row["value"])
    accepted = {r["key"]: r for r in store.rows("SELECT * FROM accepted")}
    marks = {r["key"]: r for r in store.rows("SELECT * FROM marks")}
    grouped: dict[tuple, dict] = {}
    for r in store.rows("SELECT * FROM inventory ORDER BY key"):
        item, old = json.loads(r["doc"]), accepted.get(r["key"])
        item["review"] = "new" if not old else "reviewed" if old["hash"] == r["hash"] else "changed"
        # The same skill installed for three agents is one thing to know about.
        entry = grouped.setdefault(
            (item["kind"], item["label"], item["hash"]), {**item, "agents": [], "paths": [], "keys": []}
        )
        entry["agents"] = sorted({*entry["agents"], item["agent"]}, key=list(AGENTS).index)
        entry["paths"].append(item["path"])
        entry["keys"].append(item["key"])
        entry["review"] = max(entry["review"], item["review"], key=("reviewed", "new", "changed").index)
        entry["scope"] = item["scope"] if len(entry["keys"]) == 1 or entry["scope"] == item["scope"] else "several"
    gone = [k for k in accepted if not store.one("SELECT 1 AS x FROM inventory WHERE key = ?", (k,))]
    findings = []
    for p in state["problems"]:
        findings.append(_finding(p["check"], p["path"], p["agent"], p["detail"], p["names"], marks))
    broad = defaultdict(list)
    for r in _review(store):
        if r["effect"] == "allow" and any(n.startswith("Allows") for n in r["notes"]):
            broad[r["source"]].append(r["rule"][:120])
    for source, rules in broad.items():
        findings.append(_finding("broad-rule", source, "claude", "", rules, marks))
    order = ["critical", "high", "medium", "low", "info"]
    findings.sort(key=lambda f: (f["state"] != "open", order.index(f["severity"]), f["check"], f["path"]))
    items = sorted(
        grouped.values(),
        key=lambda i: (
            ("changed", "new", "reviewed").index(i["review"]),
            list(KINDS).index(i["kind"]),
            i["label"].lower(),
        ),
    )
    reviewed = store.one("SELECT MAX(at) AS at FROM accepted")["at"]
    return {"read": True, "at": state["at"], "projects": state["projects"], "items": items, "findings": findings, "gone": len(gone),
            "reviewed_at": reviewed, "agents": [a for a in AGENTS if any(a in i["agents"] for i in items)]}  # fmt: skip


def _review(store: Store) -> list[dict]:
    row = store.one("SELECT value FROM meta WHERE key = 'permission_review'")
    return json.loads(row["value"]) if row else []


def _finding(check: str, path: str, agent: str, detail: str, names: list[str], marks: dict) -> dict:
    c = CHECKS[check]
    # What was accepted is this list of names. A further name makes it a new question.
    seen = hashlib.sha256("\0".join([detail, *sorted(names)]).encode()).hexdigest()[:16]
    key = f"setup:{check}:{hashlib.sha256(f'{agent} {norm_path(path)}'.encode()).hexdigest()[:12]}"
    mark = marks.get(key)
    if mark and mark["seen"] != seen:
        mark = None
    return {"key": key, "check": check, "title": c.title, "severity": c.severity, "agent": agent, "path": path, "detail": detail,
            "names": names[:60], "seen": seen, "why": c.why, "fix": c.fix, "source": c.source, "risk": c.risk,
            "state": mark["state"] if mark else "open", "note": mark["note"] if mark else None}  # fmt: skip


def accept(store: Store, keys: list[str] | None = None) -> int:
    """Remember the present state as reviewed: later changes stand out against it."""
    rows = store.rows("SELECT key, hash FROM inventory")
    chosen = [r for r in rows if keys is None or r["key"] in set(keys)]
    now = now_ts()
    with store.tx() as db:
        db.executemany("INSERT OR REPLACE INTO accepted VALUES (?,?,?)", [(r["key"], r["hash"], now) for r in chosen])
        db.execute("DELETE FROM accepted WHERE key NOT IN (SELECT key FROM inventory)")
    return len(chosen)


def config_files(store: Store) -> Iterator[Path]:
    row = store.one("SELECT value FROM meta WHERE key = 'inventory'")
    yield from (Path(p) for p in (json.loads(row["value"])["files"] if row else []))
