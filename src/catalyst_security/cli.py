"""`catalyst security <command>`: reads the settings, has the chosen tools check the project, says what they found.

Exit codes: 0 complete and nothing blocks; 1 something was not checked; 2 findings block; 3 asking a person.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import secrets as randomness
import shutil
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import SecurityError, clean, definitions, records, reports, runner, settings, snapshot, store
from .definitions import CHECKS, SEVERITIES, Tool

OK, INCOMPLETE, BLOCKED, ASK = 0, 1, 2, 3
"""The exit codes."""


def project() -> Path:
    """The project's root, as catalyst gives it."""
    where = os.environ.get("CATALYST_PROJECT")
    if not where:
        raise SecurityError("run this as `catalyst security …`, from a project under catalyst")
    return Path(where)


def chosen(use: dict[str, list[str]], tools: dict[str, Tool]) -> list[Tool]:
    """The tools the project uses, each once."""
    names = dict.fromkeys(n for check in CHECKS for n in use[check])
    return [tools[n] for n in names]


def _tracked(root: Path) -> list[str]:
    """The project's files, to know which public lists it needs."""
    listed = snapshot.git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return [f for f in (listed or "").split("\0") if f]


# --- setup, tools, lists --------------------------------------------------------
def cmd_setup(args: argparse.Namespace) -> int:
    """Propose what would be downloaded; with `--yes`, download it."""
    tools = definitions.load()
    use, lists, today = settings.load(tools).use, settings.load_lists(), date.today()
    files = _tracked(project())
    wanted, refused, todo, stale = chosen(use, tools), [], [], []
    for tool in wanted:
        verdict, why = lists["tools"].verdict(tool.name, today)
        if verdict != "allow":
            refused.append(f"{tool.name}: {why}")
            continue
        if definitions.system() not in tool.assets:
            refused.append(f"{tool.name}: no version for this system ({definitions.system()})")
            continue
        if store.problem(tool):
            todo.append(tool)
        if tool.data:
            stale += [(tool.data, n) for n in store.stale_lists(tool.data, store.needed_lists(tool.data, files))]
    for line in refused:
        print(f"not installed: {line}")
    if not todo and not stale:
        print(f"Every tool this project may use is installed, in {store.root()}.")
        return INCOMPLETE if refused else OK
    if not args.yes:
        print(f"catalyst security would download, into {store.root()}:\n")
        for tool in todo:
            asset = tool.assets[definitions.system()]
            print(f"  {tool.name} {tool.version}  ({tool.licence}) {tool.summary}")
            for part in (asset, *tool.files.values()):
                print(f"    {part.url}\n    sha256 {part.sha256}")
        for data, name in stale:
            print(
                f"  the {name} list of known vulnerabilities ({data.name}), whole, renewed after {data.max_age_hours} h"
            )
        print("\nNothing about this project is sent. Once the user agrees: `catalyst security setup --yes`")
        return ASK
    for tool in todo:
        store.install(tool)
        print(f"installed {tool.name} {tool.version}")
    for data, name in stale:
        store.refresh(data, name)
        print(f"downloaded the {name} list ({data.name})")
    return INCOMPLETE if refused else OK


def cmd_tools(args: argparse.Namespace) -> int:
    """Each check's tools, chosen or available, and whether each works here."""
    tools = definitions.load()
    use, lists = settings.load(tools).use, settings.load_lists()
    out = []
    for check in CHECKS:
        for tool in (t for t in tools.values() if check in t.checks):
            verdict, why = lists["tools"].verdict(tool.name, date.today())
            used = tool.name in use[check]
            state = why if verdict != "allow" else (store.problem(tool) or "ready") if used else "available"
            row = {"check": check, "tool": tool.name, "version": tool.version, "used": used, "state": state}
            out.append({**row, "licence": tool.licence, "home": tool.home, "summary": tool.summary})
    if args.json:
        print(json.dumps(out, indent=2))
        return OK
    for check in CHECKS:
        print(check + ("" if use[check] else "  (off: no tool chosen)"))
        for r in (r for r in out if r["check"] == check):
            print(f"  {'*' if r['used'] else ' '} {r['tool']} {r['version']}  {r['state']}\n      {r['summary']}")
    print("\n* chosen in security/security.yaml")
    return OK


def cmd_lists(args: argparse.Namespace) -> int:
    """The red and black lists, and whether this version applies them."""
    lists = settings.load_lists()
    if args.json:
        print(
            json.dumps(
                {k: {**vars(v), "applied": k in settings.APPLIED} for k, v in lists.items()}, default=str, indent=2
            )
        )
        return OK
    for name, part in lists.items():
        print(name + ("" if name in settings.APPLIED else "  (not applied by this version)"))
        if name == "terms":  # confidential in themselves
            print(f"  {len(part.black)} black, {len(part.red)} red: not shown")
            continue
        for colour in ("black", "red"):
            print(f"  {colour}: {', '.join(getattr(part, colour)) or 'none'}")
        for a in part.accepted:
            ended = " (ended)" if a["until"] < date.today() else ""
            print(f"  accepted: {a['entry']} until {a['until']}{ended}: {a['reason']}")
        print(f"  unlisted: {part.unlisted}")
    return OK


# --- scan -----------------------------------------------------------------------
@dataclass
class Scan:
    """What a scan did, check by check."""

    found: list[reports.Finding] = field(default_factory=list)
    done: dict[str, list[str]] = field(default_factory=dict)  # check -> what each tool did
    incomplete: list[str] = field(default_factory=list)
    unfinished: set[str] = field(default_factory=set)  # checks whose recorded findings cannot be closed
    notes: list[str] = field(default_factory=list)
    history: bool = False  # whether the git history was read


def _jobs(
    use: dict[str, list[str]], tools: dict[str, Tool], scan: Scan, snap: snapshot.Snapshot
) -> list[tuple[str, Tool]]:
    """The tools that can run, by check. One that cannot makes the scan incomplete."""
    refused = settings.load_lists()
    for name, part in refused.items():
        if name not in settings.APPLIED and part.used:
            scan.incomplete.append(f"the {name} list has entries this version cannot check")
    out = []
    for check in CHECKS:
        if not use[check]:
            scan.done[check] = ["off: no tool chosen"]
        for name in use[check]:
            tool = tools[name]
            verdict, why = refused["tools"].verdict(name, date.today())
            wrong = why if verdict != "allow" else store.problem(tool)
            if not wrong and tool.data:
                old = store.stale_lists(tool.data, store.needed_lists(tool.data, snap.files))
                if old:
                    wrong = f"its list for {', '.join(old)} is missing or too old: `catalyst security scan --refresh`"
            if wrong:
                scan.incomplete.append(f"{check}, {name}: {wrong}")
                scan.unfinished.add(check)
            else:
                out.append((check, tool))
    return out


def _run(root: Path, args: argparse.Namespace, base: Path) -> Scan:
    """Take the copy, run every tool that can run, and read what each one says."""
    tools = definitions.load()
    chosen_settings = settings.load(tools)
    scan = Scan()
    only = snapshot.changed(root) if args.changed else None
    copy = runner.private(base / "files")
    snap = snapshot.take(root, copy, args.path, only)
    scan.notes += snap.notes
    if not snap.files and not snap.unread:
        scan.notes.append("there are no files to scan")
    for name in snap.unread:
        scan.incomplete.append(f"{clean(name)} could not be read")
        scan.unfinished |= set(CHECKS)
    if args.refresh:
        for data in (t.data for t in chosen(chosen_settings.use, tools) if t.data):
            for name in store.stale_lists(data, store.needed_lists(data, snap.files)):
                store.refresh(data, name)
    jobs = _jobs(chosen_settings.use, tools, scan, snap)
    walls = runner.cage(runner.private(base / "probe"))
    if not walls.how:
        scan.notes.append("this system cannot cut a tool off from the network: each one was only told to stay offline")
    whole = args.path == "." and not args.changed
    runs = [(check, tool, tool.run, "files") for check, tool in jobs]
    for check, tool in jobs:
        if whole and tool.history:
            if why := snapshot.history_problem(root):
                scan.incomplete.append(f"{check}, {tool.name}: the git history was not read: {why}")
                scan.unfinished.add(check)
            else:
                runs.append((check, tool, tool.history, "git history"))
    key = randomness.token_hex(16)

    def one(n: int) -> runner.Ran:
        """Run one job in its own private folder."""
        _check, tool, command, _what = runs[n]
        return runner.run(tool, command, copy, root, runner.private(base / f"run-{n}"), key, walls)

    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        results = list(pool.map(one, range(len(runs))))
    for (check, tool, _command, what), ran in zip(runs, results, strict=True):
        why = ran.why
        if ran.outcome == "done":
            try:
                found = reports.read(tool, check, ran.report, copy)
                scan.found += found
                scan.done.setdefault(check, []).append(f"{tool.name} read the {what}: {len(found)} found")
                scan.history |= what != "files"
                continue
            except SecurityError as exc:
                why = str(exc)
        elif ran.outcome == "nothing":
            scan.done.setdefault(check, []).append(f"{tool.name}: nothing here it can check")
            continue
        scan.incomplete.append(f"{check}, {tool.name}, {what}: {why}")
        scan.unfinished.add(check)
    reports.mark(scan.found, copy)
    scan.found = reports.merge(scan.found)
    return scan


def _target(given: str | None) -> dict:
    """The scan target a finding is recorded under."""
    active = records.targets()
    found = [t for t in active if given in (None, t["id"])]
    if len(found) == 1:
        return found[0]
    if not active:
        raise SecurityError("nothing is recorded as scanned yet: `/security-setup` records the first scan target")
    names = ", ".join(t["id"] for t in active)
    raise SecurityError(f"say which scan target the findings belong to: --target, one of {names}")


def cmd_scan(args: argparse.Namespace) -> int:
    """Check the project, a path or what changed; with `--record`, keep what was found."""
    root, today = project(), date.today()
    if args.changed and args.path != ".":
        raise SecurityError("--changed looks at the whole project: give no path with it")
    target = _target(args.target) if args.record else None  # before the tools run, not after
    base = Path(tempfile.mkdtemp(prefix="catalyst-security-"))  # readable by this user only
    try:
        scan = _run(root, args, base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    rules = settings.load(definitions.load())
    known = records.load()
    matches = records.compare(scan.found, known, rules, scan.history, today)
    blocking = [m for m in matches if m.blocks]
    code = BLOCKED if blocking else INCOMPLETE if scan.incomplete else OK
    if args.json:
        _print_json(scan, matches, code)
    else:
        _print(scan, matches, args.details or not os.environ.get("CI"))
    if target:
        _keep(args, target, scan, matches, known, rules, today)
    return code


def _keep(args, target: dict, scan: Scan, matches: list, known: list, rules: settings.Settings, today: date) -> None:
    """Record what was found, and close what a complete scan of the whole project no longer reports."""
    out = sys.stderr if args.json else sys.stdout
    written = [i for m in matches if (i := records.record(m, target["id"], rules, today, args.signer))]
    seen = {m.record.id for m in matches if m.record}
    gone = []
    if args.path == "." and not args.changed:
        checked = {c for c in CHECKS if rules.use[c]} - scan.unfinished
        gone = [r for r in known if r.status in ("Open", "Accepted") and r.id not in seen and r.check in checked]
    for r in gone:
        records.close(r, args.signer)
    print(f"\nRecorded: {len(written)} new or changed, {len(gone)} fixed.", file=out)


def _print_json(scan: Scan, matches: list[records.Match], code: int) -> None:
    """The scan for another program."""
    findings = [
        {
            "check": m.finding.check,
            "severity": m.finding.severity,
            "state": m.state,
            "blocks": m.blocks,
            "record": m.record.id if m.record else None,
            "title": m.finding.title,
            "place": m.finding.place,
            "rules": sorted(m.finding.rules),
            "tools": sorted(m.finding.tools),
        }
        for m in matches
    ]
    result = {OK: "clear", INCOMPLETE: "incomplete", BLOCKED: "blocked"}[code]
    print(
        json.dumps(
            {
                "result": result,
                "complete": not scan.incomplete,
                "not_checked": scan.incomplete,
                "checks": scan.done,
                "notes": scan.notes,
                "findings": findings,
            },
            indent=2,
        )
    )


def _print(scan: Scan, matches: list[records.Match], details: bool) -> None:
    """The scan for a person. Without `details` (a build log anyone may read), counts only."""
    for check in CHECKS:
        for line in scan.done.get(check, []):
            print(f"{check}: {line}")
    for note in scan.notes:
        print(f"note: {note}")
    if matches:
        print()
    if details:
        for m in matches:
            f = m.finding
            about = f"{m.record.id}, {m.state}" if m.record else m.state
            print(f"{'BLOCKS ' if m.blocks else '       '}{f.severity:<8} {clean(f.title)}")
            print(f"{'':16}{clean(f.place)}  [{', '.join(sorted(f.tools))}; {about}]")
    elif matches:
        counts = {s: sum(m.finding.severity == s for m in matches) for s in SEVERITIES}
        print(", ".join(f"{n} {s}" for s, n in counts.items() if n) + " (`--details` shows them: not in a public log)")
    for line in scan.incomplete:
        print(f"NOT CHECKED: {line}")
    blocking = sum(m.blocks for m in matches)
    print()
    if scan.incomplete:
        print("The scan is incomplete: what is listed as not checked may hide problems.")
    if blocking:
        print(f"{blocking} finding{'s' * (blocking > 1)} block{'s' * (blocking == 1)}.")
    elif not scan.incomplete:
        print("Complete. Nothing blocks." if matches else "Complete. Nothing found by the tools chosen.")


# --- findings, triage -----------------------------------------------------------
def cmd_findings(args: argparse.Namespace) -> int:
    """The recorded findings, most severe first."""
    today = date.today()
    found = [r for r in records.load() if args.all or r.status in ("Open", "Accepted")]
    found.sort(key=lambda r: (SEVERITIES.index(r.severity) if r.severity in SEVERITIES else 9, r.due or date.max))
    if args.json:
        keys = ("id", "title", "status", "check", "severity", "place", "due", "until")
        print(json.dumps([{k: getattr(r, k) for k in keys} for r in found], default=str, indent=2))
        return OK
    for r in found:
        when = f"accepted until {r.until}" if r.status == "Accepted" else f"due {r.due}" if r.due else "no due date"
        late = "  OVERDUE" if r.due and r.due < today and r.status in ("Open", "Accepted") else ""
        print(f"{r.id}  {r.severity:<8} {r.status:<14} {when}{late}\n    {clean(r.title)}")
    print(f"{len(found)} finding{'s' * (len(found) != 1)}{'' if args.all else ' open or accepted'}.")
    return OK


def cmd_triage(args: argparse.Namespace) -> int:
    """Record a person's decision on one finding; asks until they have made it."""
    today = date.today()
    row = next((r for r in records.load() if r.id == args.id), None)
    if row is None:
        raise SecurityError(f"{clean(args.id)} is not a recorded finding")
    reason = clean(args.reason or "", 1000)
    if len(reason) < 10:
        raise SecurityError("--reason says why, in a sentence")
    state = "Accepted" if args.accept else "False positive"
    until = records.day(args.until or "")
    if args.accept and (until is None or until <= today):
        raise SecurityError("an accepted risk needs its end: --until YYYY-MM-DD, after today")
    if not args.accept and args.until:
        raise SecurityError("--until goes with --accept")
    if row.status not in ("Open", "Accepted"):
        raise SecurityError(f"{row.id} is {row.status}: there is nothing to decide")
    if not args.yes:
        print(f"{row.id}  {row.severity}, {row.status.lower()}\n    {clean(row.title)}\n    {clean(row.place)}\n")
        print(f"It would become {state}{f' until {until}' if until else ''}, and stop blocking.\nReason: {reason}")
        print("\nThis is a person's decision. Once they have made it, run this again with --yes")
        return ASK
    signed = ["--command", "/security-triage", "--tier", "finding", *(["--as", args.signer] if args.signer else [])]
    fields = [f"--field=Accepted until={until}", f"--field=Due={until}"] if until else []
    decision = f"--section=Decision={state} on {today}: {reason}"
    records.catalyst("edit", row.id, *fields, decision, "--intent", reason, *signed)
    if row.status != state:
        records.catalyst("status", "set", row.id, state, "--intent", reason, *signed)
    print(f"{row.id} is {state}{f' until {until}' if until else ''}.")
    return OK


# --- the command line -----------------------------------------------------------
def parser() -> argparse.ArgumentParser:
    """`catalyst security`'s commands."""
    top = argparse.ArgumentParser(
        prog="catalyst security",
        description="Has existing tools check this project, and keeps what they find. It detects nothing itself.",
        epilog="Exit codes: 0 complete, nothing blocks; 1 something was not checked; 2 findings block; 3 asking.",
    )
    sub = top.add_subparsers(dest="command", required=True, metavar="command")

    def add(name: str, run, summary: str) -> argparse.ArgumentParser:
        """One command."""
        p = sub.add_parser(name, help=summary, description=summary)
        p.set_defaults(run=run)
        return p

    p = add("setup", cmd_setup, "show, then install, the tools the project's settings choose")
    p.add_argument("--yes", action="store_true", help="download them: only once the user agrees")
    p = add("tools", cmd_tools, "the tools of each check, and whether each works here")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p = add("lists", cmd_lists, "the project's red and black lists")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p = add("scan", cmd_scan, "check the project, one path, or only what changed")
    p.add_argument("path", nargs="?", default=".", help="a file or folder of the project (default: all of it)")
    p.add_argument("--changed", action="store_true", help="only the files changed since the last commit")
    p.add_argument("--record", action="store_true", help="keep what is found as FIND- records")
    p.add_argument("--target", metavar="SCAN-ID", help="with --record, the scan target, when there are several")
    p.add_argument("--refresh", action="store_true", help="first download the public lists that are missing or too old")
    p.add_argument("--details", action="store_true", help="show the findings in a build log too, not only counts")
    p.add_argument("--json", action="store_true", help="machine-readable output, always with the findings")
    p.add_argument("--as", dest="signer", metavar="USER", help="you, as logged in")
    p = add("findings", cmd_findings, "the recorded findings, most severe first")
    p.add_argument("--all", action="store_true", help="also those fixed or found false")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p = add("triage", cmd_triage, "record a person's decision on a finding")
    p.add_argument("id", metavar="FIND-ID")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--accept", action="store_true", help="the risk is accepted, until a date")
    what.add_argument("--false-positive", action="store_true", help="it is not a real problem")
    p.add_argument("--until", metavar="YYYY-MM-DD", help="with --accept, when the risk is decided on again")
    p.add_argument("--reason", help="why, kept with the finding")
    p.add_argument("--yes", action="store_true", help="the person has decided")
    p.add_argument("--as", dest="signer", metavar="USER", help="you, as logged in")
    return top


def main(argv: list[str] | None = None) -> int:
    """Run one command and return its exit code."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        args = parser().parse_args(argv)
    except SystemExit as exc:  # argparse says 2 for a wrong option, which here means findings block
        return INCOMPLETE if exc.code else OK
    try:
        return args.run(args)
    except records.Asking as exc:
        print(exc, file=sys.stderr)
        return ASK
    except SecurityError as exc:
        print(f"catalyst security: {exc}", file=sys.stderr)
        return INCOMPLETE
    except KeyboardInterrupt:
        print("catalyst security: stopped", file=sys.stderr)
        return INCOMPLETE
