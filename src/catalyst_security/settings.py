"""The project's settings, in its criterion: `security/security.yaml` (which tools, what blocks) and
`security/lists.yaml` (the red and black lists). They choose; they never hold a command."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from . import SecurityError
from .definitions import CHECKS, PUBLISH_CHECKS, SEVERITIES, Tool

if TYPE_CHECKING:
    from .reports import Finding

LISTS = ("tools", "models", "packages", "licences", "terms", "destinations")
"""The lists `lists.yaml` may hold."""

APPLIED = ("tools", "terms", "destinations")
"""The lists this version applies, the last two to publications; an entry in another one makes a scan incomplete."""

AUDIENCES = ("public", "customers", "internal")
"""Who may receive a publication, the widest first."""

UNLISTED = ("allow", "red", "black")
"""What may happen to something on no list."""


@dataclass(frozen=True)
class Settings:
    """`security.yaml`, checked."""

    use: dict[str, list[str]]
    new: str = "high"  # a new finding this serious or worse blocks; "never": none does
    secrets: str = "always"
    due: dict[str, int] = field(default_factory=dict)
    publish: dict[str, list[str]] = field(default_factory=dict)  # audience -> the checks that block for it
    not_read: list[str] = field(default_factory=list)  # file names a publication may have without being read
    installed: list[str] = field(default_factory=list)  # an image's paths that its system and its packages own

    def blocks_new(self, severity: str) -> bool:
        """Whether a finding nobody has decided on blocks at `severity`."""
        return self.new != "never" and SEVERITIES.index(severity) <= SEVERITIES.index(self.new)

    def blocks_any(self, f: Finding, rules: dict[str, str]) -> bool:
        """Whether one of these rules of `f` blocks. A package's flaw nobody has fixed yet never does, where the tool
        says so."""
        return any(self.blocks_new(s) for r, s in rules.items() if f.fixed is None or r in f.fixed)


@dataclass(frozen=True)
class Refusals:
    """One list: what is black, what is red, and which red entries a person let through, until when."""

    black: list[str] = field(default_factory=list)
    red: list[str] = field(default_factory=list)
    accepted: list[dict[str, Any]] = field(default_factory=list)
    unlisted: str = "allow"

    @property
    def used(self) -> bool:
        """Whether the list refuses anything."""
        return bool(self.black or self.red or self.unlisted != "allow")

    def verdict_of(self, entry: str, today: date) -> bool:
        """Whether a person let this red entry itself through, and still does."""
        return any(a["entry"] == entry and a["until"] >= today for a in self.accepted)

    def verdict(self, name: str, today: date) -> tuple[str, str]:
        """`black`, `red` or `allow` for `name`, and why. Black wins over everything, an accepted red entry included."""
        if hit := next((p for p in self.black if fnmatchcase(name, p)), None):
            return "black", f"on the black list ({hit})"
        hit = next((p for p in self.red if fnmatchcase(name, p)), None)
        if hit is None and self.unlisted == "allow":
            return "allow", ""
        if hit is None and self.unlisted == "black":
            return "black", "on no list, and everything unlisted is black here"
        for a in self.accepted:
            if fnmatchcase(name, a["entry"]) and a["until"] >= today:
                return "allow", f"red, accepted until {a['until']}: {a['reason']}"
        return "red", f"on the red list ({hit or 'unlisted'}), and no decision in force lets it through"


def folder() -> Path:
    """The settings' folder in the project's criterion."""
    criterion = os.environ.get("CATALYST_CRITERION")
    if not criterion:
        raise SecurityError("run this as `catalyst security …`, from a project under catalyst")
    return Path(criterion) / "security"


def _read(name: str) -> dict[str, Any]:
    """One settings file; missing or malformed stops the command, so a scan never runs on a guess."""
    path = folder() / name
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError:
        raise SecurityError(f"security/{name} is missing from the criterion: install the module again") from None
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise SecurityError(f"security/{name} cannot be read: {str(exc).splitlines()[0]}") from None
    if raw is not None and not isinstance(raw, dict):
        raise SecurityError(f"security/{name} is a list of named settings")
    return raw or {}


def _refuse_unknown(raw: dict[str, Any], known: tuple[str, ...], where: str) -> None:
    """A misspelt key stops the command: ignored, it would silently change what is checked."""
    if unknown := [str(k) for k in raw if k not in known]:
        raise SecurityError(f"{where}: {', '.join(unknown)} is not one of {', '.join(known)}")


def _names(value: Any, where: str) -> list[str]:
    """A list of names."""
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise SecurityError(f"{where} is a list of names")
    return value


def load(tools: dict[str, Tool]) -> Settings:
    """`security.yaml`, every check answered and every tool known to serve it."""
    raw = _read("security.yaml")
    _refuse_unknown(raw, ("use", "block", "due", "publish"), "security/security.yaml")
    use, block, due, publish = (raw.get(k) or {} for k in ("use", "block", "due", "publish"))
    if not all(isinstance(part, dict) for part in (use, block, due, publish)):
        raise SecurityError("security/security.yaml: `use`, `block`, `due` and `publish` each hold named settings")
    _refuse_unknown(publish, (*AUDIENCES, "not_read", "installed"), "security/security.yaml, `publish`")
    if missing := [a for a in AUDIENCES if a not in publish]:
        raise SecurityError(f"security/security.yaml, `publish`: say what blocks for {', '.join(missing)}")
    for audience in AUDIENCES:
        blocking = _names(publish[audience], f"security/security.yaml, `publish.{audience}`")
        _refuse_unknown(dict.fromkeys(blocking), PUBLISH_CHECKS, f"security/security.yaml, `publish.{audience}`")
        if "secrets" not in blocking:
            raise SecurityError(f"security/security.yaml, `publish.{audience}`: secrets block for everyone")
    not_read = _names(publish.get("not_read") or [], "security/security.yaml, `publish.not_read`")
    installed = _names(publish.get("installed") or [], "security/security.yaml, `publish.installed`")
    if any(not p.strip("*?/. ") for p in installed):
        raise SecurityError("security/security.yaml, `publish.installed`: an entry that matches everything hides much")
    _refuse_unknown(use, CHECKS, "security/security.yaml, `use`")
    _refuse_unknown(block, ("new", "secrets"), "security/security.yaml, `block`")
    _refuse_unknown(due, SEVERITIES, "security/security.yaml, `due`")
    if missing := [c for c in CHECKS if c not in use]:
        raise SecurityError(f"security/security.yaml, `use`: say which tools check {', '.join(missing)} ([] for none)")
    for check, names in use.items():
        for name in _names(names, f"security/security.yaml, `use.{check}`"):
            if name not in tools or check not in tools[name].checks:
                able = ", ".join(t.name for t in tools.values() if check in t.checks)
                raise SecurityError(f"security/security.yaml: {name} does not check {check}; one of {able} does")
    settings = Settings(
        use, block.get("new", "high"), block.get("secrets", "always"), due, publish, not_read, installed
    )
    if settings.new not in (*SEVERITIES, "never"):
        raise SecurityError(f"security/security.yaml: `block.new` is one of {', '.join(SEVERITIES)} or never")
    if settings.secrets not in ("always", "new"):
        raise SecurityError("security/security.yaml: `block.secrets` is `always` or `new`")
    if not all(isinstance(d, int) and not isinstance(d, bool) and d >= 0 for d in due.values()):
        raise SecurityError("security/security.yaml: `due` gives a number of days for each severity")
    return settings


def load_contacts() -> list[str]:
    """The addresses, numbers and names this project publishes on purpose (`contacts` in `lists.yaml`)."""
    found = _names(_read("lists.yaml").get("contacts") or [], "security/lists.yaml, `contacts`")
    if any(not c.strip("*?@. ") for c in found):
        raise SecurityError("security/lists.yaml, `contacts`: an entry that matches everything hides everything")
    return found


def load_lists() -> dict[str, Refusals]:
    """`lists.yaml`, by list name; every list is there, empty when the file has none."""
    raw = _read("lists.yaml")
    _refuse_unknown(raw, (*LISTS, "contacts"), "security/lists.yaml")
    out = {}
    for name in LISTS:
        where = f"security/lists.yaml, `{name}`"
        part = raw.get(name) or {}
        if not isinstance(part, dict):
            raise SecurityError(f"{where} holds `black`, `red`, `accepted` and `unlisted`")
        _refuse_unknown(part, ("black", "red", "accepted", "unlisted"), where)
        accepted = part.get("accepted") or []
        if not isinstance(accepted, list):
            raise SecurityError(f"{where}, `accepted` is a list")
        for a in accepted:
            whole = isinstance(a, dict) and set(a) == {"entry", "reason", "until"}
            if not whole or type(a["until"]) is not date or not str(a["entry"]).strip() or not str(a["reason"]).strip():
                raise SecurityError(f"{where}: an accepted entry needs `entry`, `reason` and `until` (YYYY-MM-DD)")
        if part.get("unlisted", "allow") not in UNLISTED:
            raise SecurityError(f"{where}, `unlisted` is one of {', '.join(UNLISTED)}")
        black, red = (_names(part.get(k) or [], f"{where}, `{k}`") for k in ("black", "red"))
        if name == "terms" and part.get("unlisted", "allow") != "allow":
            raise SecurityError(f"{where}: every word is unlisted, so `unlisted` has no use here")
        out[name] = Refusals(black, red, accepted, part.get("unlisted", "allow"))
    return out
