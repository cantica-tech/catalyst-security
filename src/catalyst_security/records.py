"""The findings a project has recorded (`FIND-`), read and written only through the catalyst CLI, and how a scan's
results are matched to them."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from . import SecurityError, clean
from .definitions import SEVERITIES
from .reports import Finding
from .settings import Settings

ASK = 3
"""catalyst is asking a person."""

ACCEPT_DAYS = {"critical": 90, "high": 90, "medium": 365, "low": 365}
"""The longest a risk is accepted for at once, by severity. It may be renewed any number of times: each time, a person
looks at it again."""

NONE_YET = "*(none yet)*"
"""How catalyst writes a field that is empty."""


class Asking(Exception):  # noqa: N818 - not an error: exit code 3
    """catalyst asked something: what it said is passed on, with its exit code."""


def catalyst(*args: str) -> str:
    """Run the same catalyst that started this program, and return what it prints."""
    try:
        command = json.loads(os.environ["CATALYST_CLI"])
    except (KeyError, ValueError):
        raise SecurityError("run this as `catalyst security …`, from a project under catalyst") from None
    env = {**os.environ, "CATALYST_FOOTER": "0"}
    done = subprocess.run(
        [*command, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, check=False
    )
    said = (done.stderr.strip() or done.stdout.strip()).strip()
    if done.returncode == ASK:
        raise Asking(said)
    if done.returncode != 0:
        raise SecurityError(f"catalyst {' '.join(args[:2])}: {clean(said, 600)}")
    return done.stdout


def rows(kind: str) -> list[dict[str, str]]:
    """The records of a type, each field as written."""
    try:
        found = json.loads(catalyst("list", kind, "--json"))
    except ValueError:
        raise SecurityError(f"the {kind} records cannot be read") from None
    return [r for r in found if isinstance(r, dict)]


def _words(text: str) -> set[str]:
    """A comma-separated field's values; an empty field's placeholder holds none."""
    return {w for w in (p.strip().strip("`") for p in text.split(",")) if w and not w.startswith("*(")}


def day(text: str) -> date | None:
    """A date field; None when it is empty."""
    try:
        return date.fromisoformat(text.strip().strip("`"))
    except ValueError:
        return None


@dataclass
class Record:
    """One `FIND-`, as recorded."""

    id: str
    title: str
    status: str
    check: str
    severity: str
    rules: set[str]
    place: str
    marks: set[str]
    past: set[str]
    due: date | None
    until: date | None
    fields: dict[str, str] = field(default_factory=dict)  # as written

    @property
    def published(self) -> bool:
        """Whether it was found in a publication, not in the project's files."""
        return any(m.startswith("p:") for m in self.marks)

    def last_day(self, today: date) -> date:
        """The latest end date its risk may be accepted until, when it is decided on today."""
        return today + timedelta(days=ACCEPT_DAYS.get(self.severity, min(ACCEPT_DAYS.values())))

    def decided(self, today: date) -> bool:
        """Whether a person's decision covers it today: a false positive, or a risk accepted, not yet ended, and not
        for longer than allowed. The day more is for a build machine whose clock is still on the day before."""
        return self.status == "False positive" or (
            self.status == "Accepted"
            and self.until is not None
            and today <= self.until <= self.last_day(today) + timedelta(days=1)
        )

    def decision(self) -> str:
        """Its `Decision` section as written, read from the criterion because `catalyst list` leaves sections out; empty
        when it cannot be read."""
        try:
            file = Path(os.environ["CATALYST_CRITERION"]) / self.fields["file"]
            text = file.read_text(encoding="utf-8", errors="replace")
        except (KeyError, OSError):
            return ""
        found = re.search(r"^## Decision[ \t]*$(.*?)(?=^## |\Z)", text, re.M | re.S)
        return found[1].strip() if found else ""

    def reads(self, decision: str, until: date | None) -> bool:
        """Whether its text already holds `decision`, whatever its status, with `until` as its end when there is one."""
        return self.decision() == decision and (until is None or self.until == self.due == until)

    def settled(self, state: str, reason: str, until: date | None) -> bool:
        """Whether this very decision was already made on it in full, on any day."""
        made = re.fullmatch(rf"{re.escape(state)} on (\S+): .*", self.decision(), re.S)
        return self.status == state and made is not None and self.reads(f"{state} on {made[1]}: {reason}", until)


def load() -> list[Record]:
    """Every recorded finding. In `Fingerprint`, a mark from the history starts with `h:`."""
    out = []
    for r in rows("FIND"):
        marks = _words(r.get("Fingerprint", ""))
        out.append(
            Record(
                id=r["id"],
                title=r.get("title", ""),
                status=r.get("Status", "").strip().strip("`"),
                check=r.get("Check", "").strip().lower().replace(" ", "-"),
                severity=r.get("Severity", "").strip().lower(),
                rules=_words(r.get("Rule", "")),
                place=r.get("Place", ""),
                marks={m for m in marks if not m.startswith("h:")},
                past={m[2:] for m in marks if m.startswith("h:")},
                due=day(r.get("Due", "")),
                until=day(r.get("Accepted until", "")),
                fields=r,
            )
        )
    return out


@dataclass
class Match:
    """A scan's finding beside its record, and what that means today."""

    finding: Finding
    record: Record | None = None
    fresh: dict[str, str] = field(default_factory=dict)  # its rules no record covers yet
    blocks: bool = False
    before: bool = False  # it was there before the pull request
    sooner: str = ""  # the due date its open record gets, because a newer version now fixes it

    @property
    def state(self) -> str:
        """`new`, `back` (it was fixed), `changed` (new advisories), `fix available` (since it was recorded), or the
        record's own state."""
        if self.before and (self.record is None or self.record.status == "Fixed"):
            return "there before"
        if self.record is None:
            return "new"
        if self.record.status == "Fixed":
            return "back"
        if self.fresh:
            return "changed"
        return "fix available" if self.sooner else self.record.status.lower()


def _same(f: Finding, r: Record, history_read: bool) -> bool:
    """Whether `r` is `f`'s record. A secret known by its commit is matched by it whenever the history was read, so
    another secret put in the same file never takes over the first one's decision."""
    if r.check != f.check:
        return False
    if f.past & r.past:
        return True
    if r.past and (history_read or f.past):  # `f.past`: it is in a commit this scan read, and not the recorded one
        return False
    return bool(f.marks & r.marks)


def compare(
    found: list[Finding],
    records: list[Record],
    settings: Settings,
    history_read: bool,
    today: date,
    stops: Callable[[Finding], bool] | None = None,
) -> list[Match]:
    """Each finding with its record, one to one, and whether it blocks. For a publication `stops` says so: there, a
    finding that is only recorded still blocks, because it would leave now."""
    free = sorted(records, key=lambda r: r.status == "Fixed")  # a live record before one already closed as fixed
    out = []
    # those with a history mark choose first: it is the surer one
    for f in sorted(found, key=lambda f: not f.past):
        record = next((r for r in free if _same(f, r, history_read)), None)
        match = Match(f, record)
        if f.refused:  # by a list, which is where it is decided on
            match.blocks = True
            out.append(match)
            continue
        if record:
            free.remove(record)
            # one rule per finding outside dependencies; two tools may name it differently, so only packages compare
            known = {k for k in f.rules if ({k} | f.also.get(k, set())) & record.rules}
            match.fresh = {k: v for k, v in f.rules.items() if k not in known} if f.package else {}
            if record.status == "Open" and f.fixed:
                due = _due(f, settings, today)
                match.sooner = due if due and (record.due is None or due < record.due.isoformat()) else ""
        if record and record.decided(today) and not match.fresh:
            match.blocks = False
        elif stops:
            match.blocks = stops(f)
        elif f.check == "secrets" and settings.secrets == "always":
            match.blocks = True
        elif record and record.status == "Open" and not match.fresh:
            match.blocks = False
        else:
            match.blocks = settings.blocks_any(f, match.fresh or f.rules)
        out.append(match)
    order = {id(f): n for n, f in enumerate(found)}
    return sorted(out, key=lambda m: (not m.blocks, SEVERITIES.index(m.finding.severity), order[id(m.finding)]))


def _due(f: Finding, settings: Settings, today: date) -> str:
    """The date a finding is to be fixed by, counted from today; empty when its severity has none, or when it is a
    package's flaw that no newer version fixes yet: nobody could meet it."""
    days = settings.due.get(f.fixable)
    return "" if days is None else (today + timedelta(days=days)).isoformat()


def _fingerprint(f: Finding) -> str:
    """The `Fingerprint` field's text."""
    return ", ".join([*sorted(f.marks), *(f"h:{m}" for m in sorted(f.past))])


def _signed(user: str | None) -> list[str]:
    """The words every write ends with."""
    return ["--command", "/security-scan", "--tier", "finding", *(["--as", user] if user else [])]


def _fields(values: dict[str, str]) -> list[str]:
    """`--field NAME=VALUE` for each value there is, made safe for a table cell."""
    out = []
    for name, value in values.items():
        if value:
            text = " ".join("".join(c if c.isprintable() else " " for c in value).split())
            out.append(f"--field={name}={text.replace('|', '/').replace('`', chr(39))}")
    return out


def record(match: Match, target: str, settings: Settings, today: date, user: str | None) -> str | None:
    """Write what a scan changed about one finding; its record's ID when something was written."""
    f, r = match.finding, match.record
    common = {
        "Severity": f.severity.capitalize(),
        "Tool": ", ".join(sorted(f.tools)),
        "Rule": ", ".join(sorted(f.rules)),
        "Place": f.place,
        "Fingerprint": _fingerprint(f),
    }
    if r is None:
        values = {
            "Target": target,
            "Check": f.check.replace("-", " ").capitalize(),
            **common,
            "First seen": today.isoformat(),
        }
        values["Due"] = _due(f, settings, today)
        # the title stays when a fix appears, so it does not say that there is none
        title = clean(f"{f.title.removesuffix(', no fix yet')} in {f.path}", 110).replace("|", "/").replace("`", "'")
        said = catalyst(
            "new", "FIND", f"--title={title}", *_fields(values), "--intent", f"{", ".join(sorted(f.tools))} reported it in a scan of the project",
            "--json", *_signed(user),
        )  # fmt: skip
        return str(json.loads(said).get("id", "?"))
    ended = r.status == "Accepted" and not r.decided(today)
    reopen = r.status == "Fixed" or ended or (match.fresh and r.status != "Open")
    if not reopen and not match.fresh and not match.sooner:
        return None
    due = _due(f, settings, today)
    if r.status == "Open" and r.due and (not due or r.due.isoformat() < due):
        due = r.due.isoformat()  # a new advisory never gives more time
    if r.status == "Fixed":
        why = "a scan reports it again after it was fixed"
    elif ended:
        why = f"the risk was accepted until {r.until}, and a scan still reports it"
        if r.until and r.until >= today:
            why = f"the risk was accepted until {r.until}, later than {r.last_day(today)}, the latest allowed"
    elif not match.fresh:
        why = "a newer version now fixes it"
    else:
        why = f"a scan reports advisories no decision covers: {', '.join(sorted(match.fresh))}"
    if r.due and not due:
        due = NONE_YET  # the end of a past decision is no date to fix it by
    changed = {k: v for k, v in {**common, "Due": due}.items() if v != r.fields.get(k, "").strip()}
    writes: list[tuple[str, ...]] = [("edit", r.id, *fields)] if (fields := _fields(changed)) else []
    if reopen:
        # These are two commands, and the next scan must finish what an interrupted one left. So the status comes last,
        # except on a record whose decision holds: with the new advisories written first, it would cover them.
        writes.insert(0 if r.decided(today) else len(writes), ("status", "set", r.id, "Open"))
    for write in writes:
        catalyst(*write, "--intent", why, *_signed(user))
    return r.id


def close(r: Record, user: str | None) -> None:
    """A complete scan no longer reports it: fixed."""
    intent = "a complete scan of the whole project no longer reports it"
    catalyst("status", "set", r.id, "Fixed", "--intent", intent, *_signed(user))


def targets() -> list[dict[str, Any]]:
    """The scan targets in use."""
    return [r for r in rows("SCAN") if r.get("Status", "").strip().strip("`") == "Active"]
