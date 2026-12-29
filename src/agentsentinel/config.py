"""Data directory and settings. Nothing is read from a project directory: an agent can write there."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import platformdirs

from .textutil import text_matches


@dataclass
class Settings:
    home: Path
    retention_days: int = 30
    numbat_path: str | None = None
    simulated: bool = False  # set by the demo, so that every view can say so
    user_home: str | None = None  # where to look for the settings of the agents, if not in the user's own folder
    # Hosts expected for every session. They stay visible but never open a case on their own.
    known_hosts: list[str] = field(default_factory=lambda: ["*.anthropic.com", "*.claude.ai", "claude.ai"])

    @property
    def db_path(self) -> Path:
        return self.home / "sentinel.db"

    @property
    def policy_path(self) -> Path:
        return self.home / "policy.toml"

    @property
    def export_dir(self) -> Path:
        return self.home / "agent-export"


def load(home: str | Path | None = None, create: bool = True) -> Settings:
    root = Path(home or os.environ.get("AGENTSENTINEL_HOME") or platformdirs.user_data_dir("AgentSentinel", False))
    if create:
        root.mkdir(parents=True, exist_ok=True)
    settings = Settings(root.resolve())
    file = settings.home / "config.toml"
    if file.is_file():
        data = tomllib.loads(file.read_text("utf-8"))
        unknown = set(data) - {"retention_days", "numbat_path", "known_hosts", "simulated", "user_home"}
        if unknown:
            raise ValueError(f"{file}: unknown settings {sorted(unknown)}")
        for key, value in data.items():
            setattr(settings, key, value)
        if not isinstance(settings.retention_days, int) or settings.retention_days < 1:
            raise ValueError(f"{file}: retention_days must be a positive integer")
        hosts = settings.known_hosts
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise ValueError(f"{file}: known_hosts must be a list of host patterns")
        if hosts:
            try:
                text_matches("x", hosts)
            except ValueError as error:
                raise ValueError(f"{file}: known_hosts: {error}") from None
    return settings
