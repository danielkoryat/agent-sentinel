"""Policy files: TOML layers, validated with pydantic and evaluated per action.

A file may extend presets or other files. Layers are ordered from the most general to the most
specific. A later layer overrides an earlier one, except where the earlier rule is `locked`; that is
how an organization sets limits which a personal file cannot loosen.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .textutil import path_matches, text_matches

Kind = Literal["command", "file_read", "file_write", "file_delete", "network", "mcp", "tool"]
Effect = Literal["allow", "ask", "deny"]
Severity = Literal["low", "medium", "high", "critical"]
_SEVERITIES = ["low", "medium", "high", "critical"]
PRESETS = ("personal", "organization")
MAX_BYTES = 256_000


class PolicyError(ValueError):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Match(_Strict):
    """Every condition that is given must hold. Values inside one list are alternatives."""

    kind: list[Kind] = []
    project: list[str] = []
    tool: list[str] = []
    command: list[str] = []
    except_command: list[str] = []
    piped_from: list[str] = []
    path: list[str] = []
    except_path: list[str] = []
    outside_project: bool | None = None
    host: list[str] = []
    except_host: list[str] = []
    mcp_server: list[str] = []
    except_mcp_server: list[str] = []

    @model_validator(mode="after")
    def _not_empty(self):
        if not self.model_fields_set:
            raise ValueError("a match table needs at least one condition")
        for patterns in (self.path, self.except_path, self.project):
            if patterns:
                path_matches("/", patterns)  # an unusable pattern must fail now, not during analysis
        for patterns in (self.tool, self.command, self.except_command, self.piped_from, self.host, self.except_host,
                         self.mcp_server, self.except_mcp_server):  # fmt: skip
            if patterns:
                text_matches("x", patterns)
        return self


class Rule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    title: str = Field(max_length=160)
    effect: Effect
    severity: Severity = "medium"
    locked: bool = False
    enabled: bool = True
    tags: list[Literal["sensitive_read"]] = []
    why: str = Field("", max_length=600)
    match: list[Match]

    @field_validator("match", mode="before")
    @classmethod
    def _one_or_many(cls, value):
        return [value] if isinstance(value, dict) else value

    @field_validator("match")
    @classmethod
    def _some(cls, value):
        if not value:
            raise ValueError("a rule needs at least one match table")
        return value


class PolicyFile(_Strict):
    version: Literal[1]
    name: str = Field(max_length=80)
    extends: list[str] = []
    rules: list[Rule] = []

    @model_validator(mode="after")
    def _unique(self):
        ids = [r.id for r in self.rules]
        if repeated := {i for i in ids if ids.count(i) > 1}:
            raise ValueError(f"duplicate rule ids: {sorted(repeated)}")
        return self


@dataclass
class Layered:
    rule: Rule
    layer: int
    layer_name: str


@dataclass
class Decision:
    verdict: str  # allow | ask | deny | conflict | unspecified
    rules: list[Layered] = field(default_factory=list)  # the rules that decided it
    overridden: list[Layered] = field(default_factory=list)
    # How the action matched: "action" (as a whole), "part" (one command of a longer line, whose own
    # result is unknown) or "text" (a command line that only names the path or host).
    basis: str = "action"
    severity: str = "medium"
    bases: dict[int, str] = field(default_factory=dict)

    def doc(self) -> dict:
        return {
            "verdict": self.verdict,
            "basis": self.basis,
            "severity": self.severity,
            "rules": [{"id": x.rule.id, "layer": x.layer_name, "effect": x.rule.effect} for x in self.rules],
            "overridden": [{"id": x.rule.id, "layer": x.layer_name, "effect": x.rule.effect} for x in self.overridden],
        }


@dataclass
class Policy:
    layers: list[str]
    rules: list[Layered]
    warnings: list[str]
    files: list[Path] = field(default_factory=list)  # the files it was read from, besides presets

    def decide(self, action: dict) -> Decision:
        """Judge every part of an action on its own and report the strictest verdict. Otherwise a rule that
        allows one command of a line would also excuse the next one."""
        parts = [self._decide_part(part) for part in _parts(action)]
        verdict = max((d.verdict for d in parts), key=_STRICTNESS.index)
        deciding = [d for d in parts if d.verdict == verdict]
        found: dict[int, tuple[Layered, str]] = {}
        for d in deciding:
            for x in d.rules:
                basis = d.bases[id(x)]
                if id(x) not in found or _BASES.index(basis) < _BASES.index(found[id(x)][1]):
                    found[id(x)] = (x, basis)
        ordered = sorted(found.values(), key=lambda f: (-_SEVERITIES.index(f[0].rule.severity), f[0].rule.id))
        others = {id(x): x for d in parts for x in (*d.rules, *d.overridden) if id(x) not in found}
        return Decision(
            verdict,
            [x for x, _ in ordered],
            list(others.values()),
            ordered[0][1] if ordered else "action",  # the first rule names the case
            max((d.severity for d in deciding), key=_SEVERITIES.index),
        )

    def _decide_part(self, part: dict) -> Decision:
        matched = [(x, basis) for x in self.rules if (basis := _match_basis(x.rule, part))]
        if not matched:
            return Decision("unspecified")
        # Unlocked rules: the most specific layer decides. Locked rules: a floor nobody can go below,
        # while a stricter personal rule still applies.
        locked = [x for x, _ in matched if x.rule.locked]
        free = [x for x, _ in matched if not x.rule.locked]
        top = max((x.layer for x in free), default=None)
        free = [x for x in free if x.layer == top]
        floor = max((x.rule.effect for x in locked), key=_STRICTNESS.index, default=None)
        if floor in ("ask", "deny"):
            free = [x for x in free if x.rule.effect != "allow"]  # an allow has no say below a floor
        at_floor = [x for x in locked if x.rule.effect == floor]
        # A locked allow is a floor of nothing: a stricter personal rule applies on its own.
        verdict, chosen = _combine(free if floor == "allow" and free else free + at_floor)
        # A mild personal rule on top of a locked one must not make the case look mild.
        weight = [x for x in chosen + locked if x.rule.effect != "allow"] or chosen
        severity = max((x.rule.severity for x in weight), key=_SEVERITIES.index)
        bases = {id(x): basis for x, basis in matched}
        return Decision(verdict, chosen, [x for x, _ in matched if x not in chosen], severity=severity, bases=bases)

    def matching(self, ref: dict, facts: dict) -> list[tuple[int, list[str]]]:
        """Which commands of a line a rule matches: their position, and the files that it matched.
        `ref` names the rule by id and layer."""
        rules = [x.rule for x in self.rules if (x.rule.id, x.layer_name) == (ref["id"], ref["layer"])]
        out = []
        for i, command in enumerate(facts["commands"]):
            targets = [
                p["target"] for p in _parts({**facts, "commands": [command]}) if any(_match_basis(r, p) for r in rules)
            ]
            if targets:
                out.append((i, [t[1][0] for t in targets if t[0] == "path"]))
        return out

    def rule(self, rule_id: str) -> Rule | None:
        return next((x.rule for x in self.rules if x.rule.id == rule_id), None)

    def find(self, ref: dict) -> Rule:
        """The rule behind a reference in Decision.doc(). Two layers may lock the same id."""
        return next(
            x.rule for x in self.rules
            if (x.rule.id, x.layer_name, x.rule.effect) == (ref["id"], ref["layer"], ref["effect"])
        )  # fmt: skip


_BASES = ["action", "part", "text"]
_STRICTNESS = ["allow", "unspecified", "ask", "conflict", "deny"]


def _combine(rules: list[Layered]) -> tuple[str, list[Layered]]:
    effects = {x.rule.effect for x in rules}
    if "allow" in effects and len(effects) > 1:
        return "conflict", rules
    verdict = "deny" if "deny" in effects else "ask" if "ask" in effects else "allow"
    return verdict, [x for x in rules if x.rule.effect == verdict]


def _parts(a: dict) -> list[dict]:
    """One command with one of the files or hosts it names. A command without any stands alone."""
    out = []
    for c in a["commands"] or [{"text": None, "paths": a["paths"], "hosts": a["hosts"]}]:
        targets = [("path", p) for p in c["paths"]] + [("host", h) for h in c["hosts"]] or [(None, None)]
        out += [{**a, "command": c, "target": t} for t in targets]
    return out


def _match_basis(rule: Rule, action: dict) -> str | None:
    found = [basis for m in rule.match if (basis := _matches(m, action))]
    return min(found, key=_BASES.index) if found else None


def _matches(m: Match, a: dict) -> str | None:
    """Return how the match holds (see Decision.basis), or None. `a` comes from _parts."""
    if m.kind and a["kind"] not in m.kind:
        return None
    if m.tool and not (a["tool"] and text_matches(a["tool"], m.tool)):
        return None
    if m.project and not (a["project"] and path_matches(a["project"], m.project)):
        return None
    if (m.mcp_server or m.except_mcp_server) and not a["mcp_server"]:
        return None
    if m.mcp_server and not text_matches(a["mcp_server"], m.mcp_server):
        return None
    if m.except_mcp_server and text_matches(a["mcp_server"], m.except_mcp_server):
        return None
    basis = "action"
    command, (target, value) = a["command"], a["target"]
    text = command["text"]
    if text is None:
        if m.command or m.piped_from:
            return None  # an exception for some commands does not exempt a file or a tool
    elif m.command or m.except_command or m.piped_from:
        if (
            (m.command and not text_matches(text, m.command))
            or (m.except_command and text_matches(text, m.except_command))
            or (m.piped_from and not any(text_matches(p, m.piped_from) for p in command["piped_from"]))
        ):
            return None
        basis = "action" if command["certain"] else "part"
    by_path = bool(m.path or m.except_path or m.outside_project is not None)
    by_host = bool(m.host or m.except_host)
    if by_path:
        # A match on both a file and a host holds for a command that names both.
        paths = [value] if target == "path" else command["paths"] if by_host else []
        if not any(
            (not m.path or path_matches(path, m.path))
            and not (m.except_path and path_matches(path, m.except_path))
            and (m.outside_project is None or outside is m.outside_project)
            for path, outside in paths
        ):
            return None
    if by_host:
        hosts = [value] if target == "host" else command["hosts"] if by_path else []
        if not any(
            (not m.host or text_matches(h, m.host)) and not (m.except_host and text_matches(h, m.except_host))
            for h in hosts
        ):
            return None
    return "text" if (by_path or by_host) and a["kind"] == "command" else basis


# --- loading ----------------------------------------------------------------------------------------
def preset_text(name: str) -> str:
    return resources.files("agentsentinel").joinpath("policies", f"{name}.toml").read_text("utf-8")


def parse(text: str, label: str) -> PolicyFile:
    if len(text.encode()) > MAX_BYTES:
        raise PolicyError(f"{label}: policy file is too large")
    try:
        return PolicyFile.model_validate(tomllib.loads(text))
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"{label}: invalid TOML: {error}") from error
    except ValidationError as error:
        details = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'file'}: {e['msg']}" for e in error.errors()[:5])
        raise PolicyError(f"{label}: {details}") from error


def load_text(text: str, base: Path, label: str = "policy.toml") -> Policy:
    loaded: dict[str, PolicyFile] = {}
    own = str((base / label).resolve())
    _collect(parse(text, label), base, loaded, [own])
    layers = list(loaded.values())
    rules: list[Layered] = []
    warnings: list[str] = []
    for index, layer in enumerate(layers):
        for rule in layer.rules:
            previous = next((x for x in rules if x.rule.id == rule.id), None)
            if previous and previous.rule.locked and rule.locked:
                # Neither may remove the other, or the order of `extends` could undo a limit.
                warnings.append(f"{layer.name}: rule '{rule.id}' is also locked by '{previous.layer_name}'; both apply")
                rules.append(Layered(rule, index, layer.name))
                continue
            if previous and previous.rule.locked:
                warnings.append(
                    f"{layer.name}: rule '{rule.id}' is locked by '{previous.layer_name}'; the change is ignored"
                )
                continue
            if previous:
                rules.remove(previous)
            rules.append(Layered(rule, index, layer.name))
    files = [Path(x) for x in loaded if x not in PRESETS and x != own]
    return Policy([x.name for x in layers], [x for x in rules if x.rule.enabled], warnings, files)


def _collect(file: PolicyFile, base: Path, loaded: dict[str, PolicyFile], trail: list[str]) -> None:
    for ref in file.extends:
        path = None if ref in PRESETS else (base / ref).resolve()
        identity = ref if path is None else str(path)
        if identity in trail:
            raise PolicyError(f"policy files extend each other: {' -> '.join([*trail, identity])}")
        if len(trail) > 8:
            raise PolicyError("policy files are nested too deeply")
        if identity in loaded:
            continue  # reached by two routes
        if path is None:
            text, next_base = preset_text(ref), base
        else:
            try:
                text, next_base = path.read_text("utf-8"), path.parent
            except (OSError, UnicodeDecodeError) as error:
                raise PolicyError(f"cannot read policy layer '{ref}': {error}") from error
        _collect(parse(text, ref), next_base, loaded, [*trail, identity])
    loaded[trail[-1]] = file


DEFAULT = """\
# Your policy. It starts from a preset; rules added here override the preset's rules by id.
#   extends = ["personal"]       a single developer
#   extends = ["organization"]   shared limits, marked `locked`, that this file cannot loosen
# A path to another TOML file also works, for example a policy your organization distributes.
version = 1
name = "my policy"
extends = ["personal"]

# Example: forbid any change inside a project that is only being audited.
# [[rules]]
# id = "audit-only"
# title = "Changes in the audit project"
# effect = "deny"
# severity = "high"
# match = { kind = ["file_write", "file_delete"], project = ["C:/work/audit"] }
"""


def load(path: Path) -> Policy:
    if not path.exists():
        path.write_text(DEFAULT, "utf-8", newline="\n")
    return load_text(path.read_text("utf-8"), path.parent, path.name)
