"""The program that an agent starts before each tool call. Two jobs, chosen when it is connected:

witness  Write one line to a ledger: this session asked for this call now. It runs in the background, so the
         agent does not wait, and it says nothing to the agent. Later the ledger is compared with the transcript:
         a call that only one of the two knows about means that a record is missing.
ask      Judge the call with the user's policy as well, and let the agent ask the user when a rule of high severity
         matches. It
         never allows and never refuses a call by itself, so it cannot weaken a check that the agent has.

This file uses the standard library only, because it starts anew for each call. The policy engine takes far
longer to load than Python itself, so `ask` loads it only for calls that pass a coarse filter (see `may_match`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time

GENESIS = "0" * 64
LOCK_WAIT = 5.0  # a lost line would later look as if somebody had removed it


def home() -> str:
    """The data directory, as `config` finds it."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.environ.get("AGENTSENTINEL_HOME") or os.path.join(base, "AgentSentinel")


# --- the ledger ---------------------------------------------------------------------------------------------------
def _digest(previous: str, entry: dict) -> str:
    return hashlib.sha256((previous + json.dumps(entry, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


def append(folder: str, entry: dict) -> None:
    """Add one line that contains the hash of the line before it. Several calls can start at the same moment."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "ledger.jsonl")
    with _lock(os.path.join(folder, "ledger.lock")), open(path, "ab+") as file:
        size = file.seek(0, os.SEEK_END)
        file.seek(max(0, size - 4096))
        tail = file.read()
        previous = GENESIS
        if tail and not tail.endswith(b"\n"):
            file.write(b"\n")  # a write that was cut off; it stays visible as a broken line
        for line in reversed(tail.splitlines()):
            try:
                previous = json.loads(line)["hash"]
                break
            except (ValueError, KeyError, TypeError):
                continue
        entry = {**entry, "previous": previous}
        file.write(json.dumps({**entry, "hash": _digest(previous, entry)}, separators=(",", ":")).encode() + b"\n")


class _lock:
    def __init__(self, path: str):
        self.path = path

    def __enter__(self):
        self.file = open(self.path, "ab+")
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                self.file.seek(0)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.monotonic() > deadline:
                    self.file.close()
                    raise
                time.sleep(0.01)

    def __exit__(self, *_):
        if os.name == "nt":
            import msvcrt

            self.file.seek(0)
            msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
        self.file.close()


def read_ledger(folder: str) -> tuple[list[dict], list[int]]:
    """All entries, and the numbers of the lines where the chain breaks: something was removed or edited there."""
    entries, breaks, previous = [], [], None
    try:
        with open(os.path.join(folder, "ledger.jsonl"), "rb") as file:
            for number, line in enumerate(file, 1):
                try:
                    entry = json.loads(line)
                    claimed = entry.pop("hash")
                    good = _digest(entry["previous"], entry) == claimed and previous in (None, entry["previous"])
                except (ValueError, KeyError, TypeError, AttributeError):
                    breaks.append(number)
                    continue
                if not good:
                    breaks.append(number)
                previous = claimed
                entries.append(entry)
    except OSError:
        pass
    return entries, breaks


# --- the coarse filter ----------------------------------------------------------------------------------------------
def compile_filter(rules: list[dict]) -> list[dict]:
    """What a call must contain for a rule to be able to match, taken from the patterns of the rules. It may pass
    calls that no rule matches. It must never stop one that a rule would match; tests compare it with the engine."""
    out = []
    for rule in rules:
        if rule.get("effect") == "allow":
            continue
        for match in rule["match"]:
            needs = [
                _any(match[k], k == "command")
                for k in ("command", "piped_from", "path", "host", "mcp_server")
                if match.get(k)
            ]
            # A condition on a command cannot hold for a file or a tool.
            kinds = ["command"] if match.get("command") or match.get("piped_from") else match.get("kind", [])
            out.append(
                {"kinds": kinds, "outside": bool(match.get("outside_project")), "needs": [n for n in needs if n]}
            )
    return out


def _any(patterns: list[str], command: bool) -> str:
    """One expression that finds the telling words of any of these patterns, or nothing if a pattern has none."""
    found = set()
    for pattern in _braces(patterns):
        text = re.sub(r"\[[^\]]*\]|[*?]", "\0", pattern.lower().replace("\\", "/"))
        words = [
            (m.start(), m.group()) for m in re.finditer(r"[a-z0-9_.:-]{2,}" if command else r"[a-z0-9_.:/ -]{2,}", text)
        ]
        # An option can be written in several ways, so it counts only when the pattern has nothing else.
        words = [w for w in words if not w[1].startswith("-")] or words
        if not words:
            return ""
        if not command:
            # Of a path the longest piece without a wildcard. `.env` must not be found in `os.environ`.
            at, word = max(words, key=lambda w: len(w[1].strip("/")))
            whole = word.endswith("/") or at + len(word) == len(text)
            left = "(?<![a-z0-9_])" if word.startswith("/") or at == 0 else ""
            found.add(left + re.escape(word.strip("/")) + ("(?![a-z0-9])" if whole else ""))
            continue
        # Of a command the program, which starts a word, and the word after it.
        at, word = words[0]
        start = "(?<![a-z0-9])" if (at == 0 or text[at - 1] == " ") else ""
        more = f"(?s:.*){re.escape(words[1][1])}" if len(words) > 1 else ""
        found.add(start + re.escape(word) + more)
    return "|".join(sorted(found))


def _braces(patterns: list[str]) -> list[str]:
    out = []
    for pattern in patterns:
        found = re.search(r"\{([^{}]*)\}", pattern)
        out += (
            _braces([pattern[: found.start()] + x + pattern[found.end() :] for x in found[1].split(",")])
            if found
            else [pattern]
        )
    return out


KINDS = {"Bash": "command", "PowerShell": "command", "Read": "file_read", "Write": "file_write", "Edit": "file_write",
         "MultiEdit": "file_write", "NotebookEdit": "file_write", "WebFetch": "network"}  # fmt: skip


def may_match(compiled: list[dict], tool: str, given: dict, cwd: str) -> bool:
    kind = KINDS.get(tool, "mcp" if tool.startswith("mcp__") else "tool")
    subject = next((given[k] for k in ("command", "file_path", "notebook_path", "url") if given.get(k)), "")
    if kind in ("mcp", "tool"):
        subject = json.dumps(given)
    raw = f"{subject} {tool}".lower()
    # Quotes and escapes can split a word that the shell joins again.
    bare = re.sub(r"['\"`^]", "", raw)
    text = "\n".join((raw.replace("\\", "/"), bare.replace("\\", "/"), bare.replace("\\", "")))
    path = str(subject).replace("\\", "/").lower()
    inside = ".." not in path and path.startswith(cwd.replace("\\", "/").lower().rstrip("/") + "/")
    return any(
        (not c["kinds"] or kind in c["kinds"])
        and not (c["outside"] and kind != "command" and inside)
        and all(re.search(need, text) for need in c["needs"])
        for c in compiled
    )


# --- one call ---------------------------------------------------------------------------------------------------------
def judge(event: dict, folder: str) -> dict | None:
    """The policy's answer for this call, or None when no rule of high severity matches."""
    with open(os.path.join(folder, "filter.json"), encoding="utf-8") as file:
        compiled = json.load(file)
    tool, given = str(event.get("tool_name") or ""), event.get("tool_input")
    given = given if isinstance(given, dict) else {}
    if not may_match(compiled, tool, given, str(event.get("cwd") or "")):
        return None
    from agentsentinel.live import ASK_FROM, decide

    found = decide(tool, given, event.get("cwd"), os.path.dirname(folder))
    return found if found and found["severity"] in ASK_FROM else None


def handle(event: dict, agent: str, mode: str, root: str) -> dict | None:
    """Record one call. Return what to tell the agent, if anything."""
    folder = os.path.join(root, "guard")
    started = time.perf_counter()
    found = judge(event, folder) if mode == "ask" else None
    tool = str(event.get("tool_name") or "")[:200]
    append(folder, {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z",
        "agent": agent, "session": str(event.get("session_id") or "")[:200], "call": str(event.get("tool_use_id") or "")[:200],
        "tool": tool, "mode": mode, "asked": [r["id"] for r in found["rules"]] if found else [],
        "ms": int((time.perf_counter() - started) * 1000),
    })  # fmt: skip
    if not found:
        return None
    reason = "AgentSentinel: your policy asks about this. " + "; ".join(r["title"] for r in found["rules"][:3])
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
    }


def main() -> None:
    """agentsentinel-hook AGENT MODE [DATA-DIRECTORY], with the event on standard input."""
    given = sys.argv[1:]
    agent, mode, root = (given + ["claude-code", "witness", home()][len(given) :])[:3]
    try:
        event = json.loads(sys.stdin.buffer.read())
        answer = handle(event, agent, mode, root)
    except Exception as error:  # noqa: BLE001 - a guard that fails must not stop the agent, but must not hide it
        print(f"AgentSentinel could not check this call: {type(error).__name__}: {error}"[:300], file=sys.stderr)
        sys.exit(1)
    if answer:
        sys.stdout.write(json.dumps(answer))


if __name__ == "__main__":
    main()
