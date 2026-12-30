"""The AI models a project uses, beside those allowed where it runs. Opengrep names them; the project's own `models`
list and the lists this machine already has decide. This module only compares."""

from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from . import SecurityError, clean
from .reports import Finding
from .settings import Refusals

CHECK = "models"
"""The check this module judges."""

FAMILIES = ("opus", "sonnet", "haiku", "fable", "mythos")
"""The short names Claude Code gives its model families."""

OTHERS = ("best", "opusplan", "default", "inherit")
"""Words that choose a model and name none."""


def _plain(name: str) -> str:
    """A Claude model's own name, whoever serves it: `us.anthropic.claude-opus-5-6-v1:0` is `claude-opus-5-6`. Empty for
    any other model."""
    found = re.search(r"claude-[a-z0-9-]+", name.lower())
    if not found:
        return ""
    return re.sub(r"(-latest|-v\d+)$", "", re.sub(r"-20\d{6}(?=-|$)", "", found[0]))


def names(model: str) -> list[str]:
    """The ways an entry of a list may name this model: as written, without its provider, without its size or date."""
    low = re.sub(r"\[1m\]$", "", model.strip().lower())
    out = [low, low.rsplit("/", 1)[-1]]
    out += [re.sub(r"[:@].*$", "", n) for n in out]
    return list(dict.fromkeys(n for n in (*out, _plain(low)) if n))


@dataclass(frozen=True)
class Managed:
    """What the administrators of this machine allow Claude Code to run."""

    source: str
    allowed: list[str] | None = None  # None: they allow every model they do not deny
    denied: list[str] = field(default_factory=list)
    exact: bool = False

    def _hit(self, entry: str, model: str, exact: bool) -> bool:
        """Whether an entry names this Claude model, by Claude Code's own rules."""
        entry = entry.strip().lower()
        if entry in FAMILIES:
            return entry in re.split(r"[-.]", model)
        if entry in OTHERS:
            return False
        named = _plain(entry)
        if not named:
            return False
        if named.endswith("-0"):  # the first version alone
            return model in (named, named[:-2])
        return model == named or (not exact and model.startswith(f"{named}-"))

    def refuses(self, model: str) -> str:
        """Why this model may not run here; empty when it may, or when these settings say nothing about it."""
        low = names(model)[0]
        if low in FAMILIES:  # a short name: refused when nothing of its family is left
            if low in self.denied:
                return f"denied by {self.source}"
            left = self.allowed is None or any(low in re.split(r"[-.]", e.lower()) for e in self.allowed)
            return "" if left else f"not among the models {self.source} allows"
        plain = _plain(low)
        if not plain:
            return ""
        if any(self._hit(e, plain, False) for e in self.denied):
            return f"denied by {self.source}"
        if self.allowed is None:
            return ""
        # an entry that names one model of a family replaces the family's own entry
        exactly = [e for e in self.allowed if e.strip().lower() not in FAMILIES]
        named = {f for f in FAMILIES if any(f in re.split(r"[-.]", _plain(e)) for e in exactly)}
        entries = [*exactly, *(e for e in self.allowed if e.strip().lower() in set(FAMILIES) - named)]
        return (
            ""
            if any(self._hit(e, plain, self.exact) for e in entries)
            else f"not among the models {self.source} allows"
        )


def _strings(value: Any) -> list[str]:
    """The strings of a list; what is not one is left out, as Claude Code does."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _policy(raw: Any, source: str) -> Managed | None:
    """The part of managed settings that is about models; None when they say nothing about them."""
    if not isinstance(raw, dict):
        raise SecurityError(f"{source} cannot be read, so the models it allows are not known")
    if "availableModels" not in raw and "deniedModels" not in raw:
        return None
    allowed = _strings(raw["availableModels"]) if "availableModels" in raw else None
    exact = raw.get("availableModelsMatch", "prefix") != "prefix"
    return Managed(source, allowed, _strings(raw.get("deniedModels")), exact)


def _system() -> Path:
    """The folder of Claude Code's managed settings on this system."""
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    return Path(r"C:\Program Files\ClaudeCode") if os.name == "nt" else Path("/etc/claude-code")


def _registry() -> str | None:
    """The policy in a Windows machine's registry."""
    if sys.platform != "win32":
        return None
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\ClaudeCode") as key:
            return str(winreg.QueryValueEx(key, "Settings")[0])
    except FileNotFoundError:
        return None


def managed(folder: Path | None = None, preferences: Path = Path("/Library/Managed Preferences")) -> Managed | None:
    """What this machine's managed settings say about models. Like Claude Code, only the first source that exists is
    read: the system's policy, then the files. One that cannot be read is an error, never "everything is allowed"."""
    where = "Claude Code's managed settings"
    try:
        if text := _registry():
            return _policy(json.loads(text), where)
        profile = preferences / "com.anthropic.claudecode.plist"
        if sys.platform == "darwin" and profile.is_file():
            return _policy(plistlib.loads(profile.read_bytes()), where)
        folder = folder or _system()
        merged: dict[str, Any] = {}
        for f in (folder / "managed-settings.json", *sorted((folder / "managed-settings.d").glob("[!.]*.json"))):
            if f.is_file():
                part = json.loads(f.read_text(encoding="utf-8"))
                if not isinstance(part, dict):
                    raise ValueError
                for key, value in part.items():  # lists add up, anything else is replaced
                    both = isinstance(value, list) and isinstance(merged.get(key), list)
                    merged[key] = [*merged[key], *value] if both else value
        return _policy(merged, where)
    except (OSError, ValueError, plistlib.InvalidFileException):
        raise SecurityError(f"{where} cannot be read, so the models they allow are not known") from None


def verdict(model: str, listed: Refusals, here: Managed | None, today: date) -> tuple[str, str]:
    """`black`, `red`, `allow` or `unknown` for a model, and why. This machine's refusal cannot be decided on here."""
    kind, why = listed.verdict(names(model), today)
    refused = here.refuses(model) if here else ""
    if kind == "black" or not refused:
        spoken = listed.used or (here and (names(model)[0] in FAMILIES or _plain(names(model)[0])))
        return (kind, why) if kind != "allow" or spoken else ("unknown", "no list says whether it is allowed")
    return "black", refused


def judge(found: list[Finding], listed: Refusals, here: Managed | None, today: date) -> tuple[list[Finding], int]:
    """The models in use that are refused, one finding for a line, and how many models nothing here speaks about."""
    refused, unknown = [], set()
    for f in found:
        kind, why = verdict(f.model, listed, here, today)
        if kind in ("black", "red"):
            f.refused = kind
            f.title = f"AI model {clean(f.model, 80)}: {clean(why, 200)}"
            f.rules = {f.model.lower(): "critical" if kind == "black" else "high"}
            refused.append(f)
        elif kind == "unknown":
            unknown.add(names(f.model)[0])
    return refused, len(unknown)
