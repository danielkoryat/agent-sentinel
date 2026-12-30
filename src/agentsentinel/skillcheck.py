"""Check the installed skills with SkillSpector, the open-source scanner of NVIDIA. It reads skills and never runs them.

SkillSpector is a program of its own, not a dependency: `uvx` keeps it apart, in one pinned version. It runs without
its language model, without the network and without the environment variables of the user.

Its score is not repeated here. On real skills it called official ones "do not install", because a guide about AWS
names AWS credentials. What is useful is the place it points to, so that is what the user sees and decides about.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import inventory
from .redact import clean
from .store import Store
from .textutil import now_ts

VERSION = "2.14.0"
# Nothing published after this day is installed, so the packages it needs stay the ones that were tried.
PACKAGES_UNTIL = "2026-12-29"
TIMEOUT = 300  # seconds for one skill; most need 10 to 60
WORKERS = 2
SERIOUS = ("HIGH", "CRITICAL")
_KEEP = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
         "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR", "XDG_CACHE_HOME", "XDG_DATA_HOME")  # fmt: skip
_NOWHERE = "http://127.0.0.1:9"  # nothing listens there


class SkillCheckError(RuntimeError):
    pass


def _run(args: list[str], offline: bool, timeout: float) -> subprocess.CompletedProcess:
    program = shutil.which("uvx")
    if not program:
        raise SkillCheckError("uvx was not found. It is part of uv: https://docs.astral.sh/uv/")
    env = {k: v for k, v in os.environ.items() if k.upper() in _KEEP} | {"PYTHONUTF8": "1"}
    if offline:
        env |= dict.fromkeys(("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"), _NOWHERE)
    else:
        env |= {k: v for k, v in os.environ.items() if k.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")}
    command = [program, *(["--offline"] if offline else []), "--no-config", "--python", "3.13",
               "--exclude-newer", PACKAGES_UNTIL, f"skillspector=={VERSION}", *args]  # fmt: skip
    # Not in the folder of a skill or a project: programs load code from the folder they start in.
    return subprocess.run(
        command, capture_output=True, env=env, timeout=timeout, cwd=tempfile.gettempdir(), stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False,
    )  # fmt: skip


def prepare() -> None:
    """Download SkillSpector once. The only step that uses the network."""
    try:
        done = _run(["--version"], offline=False, timeout=600)
    except subprocess.TimeoutExpired:
        raise SkillCheckError("The download of SkillSpector took longer than 10 minutes.") from None
    if done.returncode:
        raise SkillCheckError(
            "SkillSpector could not be installed: " + clean(done.stderr.decode("utf-8", "replace")[-500:], 500)[0]
        )


# --- one skill ------------------------------------------------------------------------------------------------------
def examine(folder: Path) -> dict:
    """What SkillSpector says about one skill, reduced to what a person can judge."""
    try:
        # It refuses links, and many skills are links into one shared folder.
        done = _run(["scan", str(folder.resolve()), "--no-llm", "--format", "json"], True, TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"state": "failed", "why": f"No result after {TIMEOUT // 60} minutes.", "findings": []}
    except OSError as error:
        return {"state": "failed", "why": clean(str(error), 300)[0], "findings": []}
    text = done.stdout.decode("utf-8", "replace")
    try:
        found = json.loads(text[text.index("{") :])
        if done.returncode not in (0, 1) or found["execution_successful"] is not True:
            raise ValueError
        return read(found, folder)
    except (ValueError, KeyError, TypeError, AttributeError):
        why = done.stderr.decode("utf-8", "replace").strip()[-300:] or f"It ended with code {done.returncode}."
        return {"state": "failed", "why": clean(why, 300)[0], "findings": []}


def read(found: dict, folder: Path | None = None) -> dict:
    complete = found["analysis_completeness"]["is_complete"] is True
    findings = []
    for issue in found["issues"]:
        if issue.get("id") == "AE1":  # says that something could not be read, which `state` already says
            continue
        place = issue.get("location") or {}
        findings.append({
            "rule": clean(str(issue.get("id") or ""), 20)[0], "title": clean(str(issue.get("pattern") or issue.get("category") or ""), 120)[0],
            "serious": issue.get("severity") in SERIOUS, "file": clean(str(place.get("file") or ""), 300)[0],
            "line": place.get("start_line") if isinstance(place.get("start_line"), int) else None,
            "text": clean(passage(str(issue.get("code_snippet") or ""), str(issue.get("finding") or "")), 400)[0],
        })  # fmt: skip
        if folder and _made_by_python(folder, findings[-1]["file"]):
            findings[-1].update(serious=False, title="Compiled copy that Python makes when it runs a script")
    findings = list({(f["title"], f["file"], f["text"]): f for f in reversed(findings)}.values())[::-1]
    findings.sort(key=lambda f: not f["serious"])
    reasons = [str(e.get("message") or "") for e in found["analysis_completeness"].get("ledger_exceptions") or []]
    why = clean(" ".join(dict.fromkeys(reasons))[:400], 400)[0] if not complete else ""
    return {"state": "checked" if complete else "partial", "why": why, "findings": findings[:100]}


def _made_by_python(folder: Path, name: str) -> bool:
    """A file or folder `__pycache__` whose scripts are all there. Nobody compared the copies with the scripts, so it
    stays a minor note. A copy without its script is what an attacker would leave, and stays serious."""
    path = folder / name
    if path.name == "__pycache__":
        copies = list(path.glob("*"))
    elif path.parent.name == "__pycache__":
        copies = [path]
    else:
        return False
    return bool(copies) and all(
        c.suffix == ".pyc" and (c.parent.parent / (c.name.split(".")[0] + ".py")).is_file() for c in copies
    )


def passage(snippet: str, match: str) -> str:
    """The flagged words with the sentence around them. `Never send the conversation` means the opposite of its end."""
    match = match.strip()
    line = next((x for x in snippet.splitlines() if match and match.lower() in x.lower()), None)
    if line is None:
        return match or next((x.strip() for x in snippet.splitlines() if x.strip()), "")[:240]
    at = line.lower().index(match.lower())
    start, end = max(0, at - 140), min(len(line), at + len(match) + 140)
    return ("… " if start else "") + line[start:end].strip() + (" …" if end < len(line) else "")


# --- all skills -----------------------------------------------------------------------------------------------------
def targets(store: Store) -> dict[str, dict]:
    """Every installed skill once, by the hash of its content. Skills inside plugins count as well."""
    out: dict[str, dict] = {}

    def add(key: str, name: str, path: str, agent: str) -> None:
        known = out.setdefault(key, {"key": key, "name": name, "path": path, "agents": [], "copies": 0})
        known["copies"] += 1
        if agent not in known["agents"]:
            known["agents"].append(agent)

    for row in store.rows("SELECT hash, doc FROM inventory ORDER BY key"):
        item = json.loads(row["doc"])
        if item["kind"] == "skill":
            add(row["hash"], item["label"], item["path"], item["agent"])
        for skill in item.get("skills") or []:
            add(skill["hash"], f"{item['label'].split('@')[0]}: {skill['name']}", skill["path"], item["agent"])
    return out


def report(store: Store) -> dict:
    results = {r["hash"]: json.loads(r["doc"]) for r in store.rows("SELECT hash, doc FROM skill_checks")}
    marks = {r["key"] for r in store.rows("SELECT key FROM marks WHERE key LIKE 'skill:%'")}
    items = []
    for key, target in targets(store).items():
        result = results.get(key)
        serious = sum(f["serious"] for f in result["findings"]) if result else 0
        accepted = f"skill:{key}" in marks
        items.append({**target, "key": f"skill:{key}", "state": "waiting", "why": "", "findings": [], **(result or {}),
                      "accepted": accepted, "look": bool(serious) and not accepted})  # fmt: skip
    order = ("failed", "partial", "waiting", "checked")
    items.sort(key=lambda i: (not i["look"], not i["findings"], order.index(i["state"]), i["name"].lower()))
    return {
        "items": items, "look": sum(i["look"] for i in items), "waiting": sum(i["state"] == "waiting" for i in items),
        "incomplete": sum(i["state"] in ("partial", "failed") for i in items),
        "checked": sum(i["state"] == "checked" for i in items), "version": VERSION, "used": bool(results),
    }  # fmt: skip


class Runner:
    """One check at a time, in the background. A check can take several minutes, so nothing waits for it."""

    def __init__(self, store: Store, lock, done: Callable[[], None]):
        self.store, self.lock, self.done = store, lock, done
        self.state = {"running": False, "done": 0, "total": 0, "error": None}
        self.stopping = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self, again: bool = False) -> dict:
        """Check new and changed skills, and with `again` also those whose check failed."""
        with self.lock:
            if self.state["running"]:
                return dict(self.state)
            known = {r["hash"]: json.loads(r["doc"])["state"] for r in self.store.rows("SELECT * FROM skill_checks")}
            todo = [t for k, t in targets(self.store).items() if k not in known or (again and known[k] == "failed")]
            self.stopping.clear()
            self.state = {"running": bool(todo), "done": 0, "total": len(todo), "error": None}
            if todo:
                self.thread = threading.Thread(target=self._work, args=(todo,), daemon=True)
                self.thread.start()
            return dict(self.state)

    def _work(self, todo: list[dict]) -> None:
        try:
            prepare()
            with ThreadPoolExecutor(WORKERS) as pool:
                list(pool.map(self._one, todo))
        except Exception as error:  # noqa: BLE001 - it runs in a thread, where nobody else would see it
            self.state["error"] = clean(f"{error}", 500)[0]
        finally:
            with self.lock:
                self.state["running"] = False
                if not self.stopping.is_set():
                    self.done()

    def _one(self, target: dict) -> None:
        if self.stopping.is_set():
            return
        folder = Path(target["path"])
        result = examine(folder)
        # A skill that changed in the meantime is not the one that the result describes.
        same = inventory.content_hash(folder) == target["key"]
        with self.lock:
            if same and not self.stopping.is_set():
                with self.store.tx() as db:
                    db.execute(
                        "INSERT OR REPLACE INTO skill_checks VALUES (?,?,?)",
                        (target["key"], json.dumps(result), now_ts()),
                    )
            self.state["done"] += 1

    def stop(self) -> None:
        self.stopping.set()
