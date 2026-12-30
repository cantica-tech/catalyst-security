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
from fnmatch import fnmatchcase
from pathlib import Path

from . import (
    SecurityError,
    clean,
    definitions,
    images,
    publication,
    records,
    reports,
    runner,
    settings,
    snapshot,
    store,
)
from .definitions import CHECKS, IMAGE_CHECKS, PUBLISH_CHECKS, SCAN_CHECKS, SEVERITIES, Tool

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
    unread: list[str] = field(default_factory=list)  # files, by name: a build log shows how many
    unfinished: set[str] = field(default_factory=set)  # checks whose recorded findings cannot be closed
    notes: list[str] = field(default_factory=list)
    history: bool = False  # whether the git history was read


def _jobs(
    use: dict[str, list[str]], tools: dict[str, Tool], scan: Scan, files: list[str], checks: tuple[str, ...]
) -> list[tuple[str, Tool]]:
    """The tools that can run, by check. One that cannot makes the scan incomplete."""
    refused = settings.load_lists()
    for name, part in refused.items():
        if name not in settings.APPLIED and part.used:
            scan.incomplete.append(f"the {name} list has entries this version cannot check")
    out = []
    for check in checks:
        if not use[check]:
            scan.done[check] = ["off: no tool chosen"]
        for name in use[check]:
            tool = tools[name]
            verdict, why = refused["tools"].verdict(name, date.today())
            wrong = why if verdict != "allow" else store.problem(tool)
            if not wrong and tool.data:
                old = store.stale_lists(tool.data, store.needed_lists(tool.data, files))
                if old:
                    wrong = f"its list for {', '.join(old)} is missing or too old: run this again with --refresh"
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
        scan.unread.append(f"{clean(name)}: it could not be read")
        scan.unfinished |= set(CHECKS)
    if args.refresh:
        for data in (t.data for t in chosen(chosen_settings.use, tools) if t.data):
            for name in store.stale_lists(data, store.needed_lists(data, snap.files)):
                store.refresh(data, name)
    jobs = _jobs(chosen_settings.use, tools, scan, snap.files, SCAN_CHECKS)
    whole = args.path == "." and not args.changed
    runs = [Run(check, tool, tool.run[check], "files", copy) for check, tool in jobs]
    for check, tool in jobs:
        if whole and tool.history and check == "secrets":
            if why := snapshot.history_problem(root):
                scan.incomplete.append(f"{check}, {tool.name}: the git history was not read: {why}")
                scan.unfinished.add(check)
            else:
                runs.append(Run(check, tool, tool.history, "git history", copy))
    for run, found in _execute(runs, scan, base, root):
        scan.found += found
        scan.history |= run.what != "files"
    reports.mark(scan.found, copy)
    scan.found = reports.merge(scan.found)
    return scan


@dataclass(frozen=True)
class Run:
    """One tool to run for one check, on one folder."""

    check: str
    tool: Tool
    command: list[str]
    what: str  # what it reads, for a person
    target: Path
    within: str = ""  # the image `target` is one architecture of


def _walls(scan: Scan, base: Path) -> runner.Cage:
    """How tools are kept from the network here; said when they cannot be."""
    walls = runner.cage(runner.private(base / "probe"))
    if not walls.how:
        scan.notes.append("this system cannot cut a tool off from the network: each one was only told to stay offline")
    return walls


def _execute(
    runs: list[Run], scan: Scan, base: Path, root: Path, terms: Path | None = None
) -> list[tuple[Run, list[reports.Finding]]]:
    """Run every tool, a few at a time, and read what each one says. What goes wrong is on the scan's list."""
    walls = _walls(scan, base)
    key = randomness.token_hex(16)

    def one(n: int) -> runner.Ran:
        """Run one job in its own private folder."""
        r = runs[n]
        return runner.run(r.tool, r.command, r.target, root, runner.private(base / f"run-{n}"), key, walls, terms)

    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        results = list(pool.map(one, range(len(runs))))
    out = []
    for r, ran in zip(runs, results, strict=True):
        why = ran.why
        if ran.outcome == "done":
            try:
                found = reports.read(r.tool, r.check, ran.report, r.target)
                scan.done.setdefault(r.check, []).append(f"{r.tool.name} read the {r.what}: {len(found)} found")
                out.append((r, found))
                continue
            except SecurityError as exc:
                why = str(exc)
        elif ran.outcome == "nothing":
            scan.done.setdefault(r.check, []).append(f"{r.tool.name}: nothing here it can check")
            continue
        scan.incomplete.append(f"{r.check}, {r.tool.name}, {r.what}: {why}")
        scan.unfinished.add(r.check)
    return out


# --- publish-check --------------------------------------------------------------
def _published(
    source: Path, base: Path, label: str, rules: settings.Settings, args: argparse.Namespace
) -> tuple[Scan, publication.Publication]:
    """Copy what is about to be published, open it, and have the tools read every part of it."""
    tools, scan, lists = definitions.load(), Scan(), settings.load_lists()
    pub = publication.take(source, base, rules.installed)
    if not pub.count:
        scan.incomplete.append("there is no file there to publish")
    checks = tuple(c for c in PUBLISH_CHECKS if pub.images or c not in IMAGE_CHECKS)
    # an image needs the list of its system's vulnerabilities, and those of the archives it holds
    needed = [*pub.names, *pub.inside, *(["Dockerfile"] if pub.images else [])]
    if args.refresh:
        for data in {t.name: t.data for c in checks for t in (tools[n] for n in rules.use[c]) if t.data}.values():
            for name in store.stale_lists(data, store.needed_lists(data, needed)):
                store.refresh(data, name)
    jobs = _jobs(rules.use, tools, scan, needed, checks)
    root = project()
    reader = next((t for _check, t in jobs if t.text), None)
    if reader and reader.text:
        walls = _walls(Scan(), runner.private(base / "text-walls"))
        ran = runner.run(reader, reader.text, pub.files, root, runner.private(base / "text-run"), "", walls)
        if ran.outcome != "done":
            scan.incomplete.append(f"the text of documents, {reader.name}: {ran.why}")
        publication.add_text(pub, ran.report, rules.not_read)
    else:
        scan.incomplete.append("no tool that can run here gives the text of documents")
    terms = lists["terms"]
    looked_for = None
    if terms.black or terms.red:
        looked_for = base / "terms.toml"
        looked_for.write_text(publication.terms_config(terms), encoding="utf-8")
    runs = []
    for check, tool in jobs:
        if check == "terms" and not looked_for:
            scan.done[check] = ["the terms list is empty: nothing was looked for"]
            continue
        if check in IMAGE_CHECKS:
            runs += [Run(check, tool, tool.run[check], f"image for {i.platform}", i.layout, i.name) for i in pub.images]
            continue
        runs.append(Run(check, tool, tool.run[check], "files", pub.files))
        if pub.system_names and check in ("secrets", "terms"):
            runs.append(Run(check, tool, tool.run[check], "image's system and packages", pub.system))
        if not tool.text:  # it cannot open a document: it reads the text another tool took out of it
            runs.append(Run(check, tool, tool.run[check], "documents' text and file names", pub.text))
    contacts = settings.load_contacts()
    today = date.today()
    known = 0
    for ran_as, found in _execute(runs, scan, base, root, looked_for):
        for f in found:
            if f.check == "secrets" and ran_as.target == pub.system:
                weak = any(fnmatchcase(r, p) for r in f.rules for p in ran_as.tool.vague)
                f.vague = weak or publication.is_program(pub.system / f.path)
            f.path = f"{ran_as.within}!/{f.path}" if ran_as.within else pub.shown(f.path)
            rule = next(iter(f.rules))
            if f.check == "terms":
                colour, _dash, n = rule.partition("-")
                if colour == "red" and terms.verdict_of(terms.red[int(n) - 1], today):
                    known += 1
                    continue
                f.rules = {rule: "critical" if colour == "black" else "high"}
                f.title = f"A {colour}-listed term (no. {n} of the {colour} terms)"
            if f.check == "personal-data" and any(fnmatchcase(f.value.lower(), c.lower()) for c in contacts):
                known += 1
                continue
            scan.found.append(f)
    if known:
        scan.notes.append(
            f"{known} result{'s' * (known > 1)} left out: public contacts, and red terms a person let through"
        )
    scan.notes += pub.notes
    scan.unread = [f"{clean(name)}: {why}" for name, why in pub.unread.items()]
    if pub.unread:
        scan.unfinished |= set(PUBLISH_CHECKS) - set(() if pub.part_missing else IMAGE_CHECKS)
    if not pub.images:
        scan.unfinished |= set(IMAGE_CHECKS)
    if args.contents:
        _contents(pub, jobs, scan, base, Path(args.contents))
    scan.found = reports.published(scan.found, source.name if source.is_file() else "", label)
    if args.path.startswith(images.ENGINE):  # the file's name was this program's own
        for f in scan.found:
            f.path = f.path.removeprefix(f"{source.name}!/")
        scan.unread = [u.removeprefix(f"{source.name}!/") for u in scan.unread]
    return scan, pub


def _contents(pub: publication.Publication, jobs: list, scan: Scan, base: Path, to: Path) -> None:
    """Write the list of what each image holds (SBOM), one file for each architecture."""
    tool = next((t for _check, t in jobs if t.contents), None)
    if not pub.images or not tool or not tool.contents:
        scan.incomplete.append("no list of contents was written: there is no image, or no tool here that lists it")
        return
    walls = _walls(Scan(), runner.private(base / "contents-walls"))
    to.mkdir(parents=True, exist_ok=True)
    for n, image in enumerate(pub.images, 1):
        own = runner.private(base / f"contents-{n}")
        ran = runner.run(tool, tool.contents, image.layout, project(), own, "", walls)
        try:
            listed = json.loads(ran.report)
            listed["metadata"]["component"]["name"] = image.name  # the tool names the private folder it was given
        except (ValueError, KeyError, TypeError):
            scan.incomplete.append(f"the contents of the image for {image.platform}: {ran.why or 'not a list'}")
            continue
        name = f"{image.name.rsplit('/', 1)[-1]}.{image.platform.replace('/', '-')}.{n}.cdx.json"
        (to / name).write_text(json.dumps(listed, indent=1), encoding="utf-8")
        scan.notes.append(f"the contents of the image for {image.platform} are listed in {to / name}")


def cmd_publish_check(args: argparse.Namespace) -> int:
    """Check the exact files about to be published, for who will receive them."""
    root, today = project(), date.today()
    rules = settings.load(definitions.load())
    target = _target(args.target) if args.record or args.target else None
    audience = args.audience or (target["Audience"].strip().strip("`").lower() if target else "public")
    if target and args.audience and target["Audience"].strip().strip("`").lower() != audience:
        raise SecurityError(f"{target['id']} is for {target['Audience']}, not {audience}: change one of them")
    engine = args.path.startswith(images.ENGINE)
    source = (root / args.path).resolve()
    if not engine and source.is_dir() and root.resolve().is_relative_to(source):
        raise SecurityError("give the files that are published (a build's output, a package), not the project itself")
    base = Path(tempfile.mkdtemp(prefix="catalyst-security-"))  # readable by this user only
    try:
        if engine:  # what Docker holds is what a push sends
            source = base / "image.tar"
            images.save(args.path, source)
        scan, pub = _published(source, base, target["id"] if target else args.path, rules, args)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    refused = _destination(args.to, scan, today)

    def stops(f: reports.Finding) -> bool:
        """What stops a publication for this audience."""
        if f.vague:
            return False
        if f.check == "secrets" or (f.check == "terms" and f.severity == "critical"):
            return True
        # a flaw nobody can fix yet is listed, with its due date once recorded
        return f.check in rules.publish[audience] and f.fixable in ("critical", "high")

    known = [r for r in records.load() if r.published]
    matches = records.compare(scan.found, known, rules, False, today, stops)
    code = (
        BLOCKED if refused or any(m.blocks for m in matches) else INCOMPLETE if scan.incomplete or scan.unread else OK
    )
    about = {
        "audience": audience,
        "files": pub.count,
        "sha256": "" if engine else pub.digest,
        "images": [{"platform": i.platform, "digest": i.digest} for i in pub.images],
        "image_digests": pub.digests,
        "destination": args.to,
        "refused": refused,
    }
    if args.json:
        _print_json(scan, matches, code, {"publication": about})
    else:
        print(
            f"For {audience}: {pub.count} file{'s' * (pub.count != 1)}, {len(pub.names)} with what is inside archives"
        )
        if pub.digest and not engine:
            print(f"sha256 {pub.digest}")
        for i in pub.images:
            print(f"image for {i.platform} {i.digest}")
        for digest in pub.digests:
            print(f"pushed, a registry names it {digest}")
        print()
        _print(scan, matches, args.details or not os.environ.get("CI"), PUBLISH_CHECKS, refused)
        if code == OK:
            print(
                "Publish these bytes, not a new build. The tools know patterns and the terms you listed, nothing else."
            )
    if args.record and target:
        # a term is decided on in the list itself, and a lesser flaw without a fix leaves nothing to decide
        kept = [m for m in matches if m.finding.check != "terms" and (m.record or not _waiting(m.finding))]
        mine = [r for r in known if r.fields.get("Target", "").strip().strip("`") == target["id"]]
        checked = {c for c in PUBLISH_CHECKS if rules.use[c]} - scan.unfinished
        _keep(args, target, kept, mine, checked, rules, today)
    return code


def _destination(to: str | None, scan: Scan, today: date) -> str:
    """Why this may not go there; empty when it may."""
    places = settings.load_lists()["destinations"]
    if to is None:
        if places.used:
            scan.incomplete.append("the destinations list has entries: say where this goes, with --to <host>")
        return ""
    verdict, why = places.verdict(to.lower(), today)
    return "" if verdict == "allow" else f"{to} is {why}"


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
    known = [r for r in records.load() if not r.published]
    matches = records.compare(scan.found, known, rules, scan.history, today)
    blocking = [m for m in matches if m.blocks]
    code = BLOCKED if blocking else INCOMPLETE if scan.incomplete or scan.unread else OK
    if args.json:
        _print_json(scan, matches, code)
    else:
        _print(scan, matches, args.details or not os.environ.get("CI"), SCAN_CHECKS)
    if target:
        whole = args.path == "." and not args.changed
        checked = {c for c in SCAN_CHECKS if rules.use[c]} - scan.unfinished if whole else set()
        _keep(args, target, matches, known, checked, rules, today)
    return code


def _keep(
    args: argparse.Namespace,
    target: dict,
    matches: list[records.Match],
    known: list[records.Record],
    checked: set[str],
    rules: settings.Settings,
    today: date,
) -> None:
    """Record what was found, and close what is no longer reported by the checks that read everything."""
    out = sys.stderr if args.json else sys.stdout
    written = [i for m in matches if (i := records.record(m, target["id"], rules, today, args.signer))]
    seen = {m.record.id for m in matches if m.record}
    gone = [r for r in known if r.status in ("Open", "Accepted") and r.id not in seen and r.check in checked]
    for r in gone:
        records.close(r, args.signer)
    print(f"\nRecorded: {len(written)} new or changed, {len(gone)} fixed.", file=out)


def _print_json(scan: Scan, matches: list[records.Match], code: int, more: dict | None = None) -> None:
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
                **(more or {}),
                "complete": not scan.incomplete and not scan.unread,
                "not_checked": [*scan.incomplete, *scan.unread],
                "checks": scan.done,
                "notes": scan.notes,
                "findings": findings,
            },
            indent=2,
        )
    )


def _waiting(f: reports.Finding) -> bool:
    """What is counted, not listed one by one: a weak sign of a secret in a file of the system, and a package whose
    flaws are neither serious nor fixed yet."""
    return f.vague or (bool(f.package) and not f.fixable and f.severity in ("medium", "low"))


def _print(scan: Scan, matches: list[records.Match], details: bool, checks: tuple[str, ...], refused: str = "") -> None:
    """The scan for a person. Without `details` (a build log anyone may read), counts only."""
    for check in checks:
        for line in scan.done.get(check, []):
            print(f"{check}: {line}")
    for note in scan.notes:
        print(f"note: {note}")
    if matches:
        print()
    if details:
        lines: dict[tuple[str, str], int] = {}  # alike in one place: said once
        waiting = [m for m in matches if not m.record and _waiting(m.finding)]
        for m in matches:
            if m in waiting:
                continue
            f = m.finding
            about = f"{m.record.id}, {m.state}" if m.record else m.state
            what = f"{'BLOCKS ' if m.blocks else '       '}{f.severity:<8} {clean(f.title)}"
            where = f"{'':16}{clean(f.place)}  [{', '.join(sorted(f.tools))}; {about}]"
            lines[what, where] = lines.get((what, where), 0) + 1
        for (what, where), n in lines.items():
            print(f"{what}{f' x{n}' if n > 1 else ''}\n{where}")
        packages = sum(bool(m.finding.package) for m in waiting)
        for n, what in (
            (packages, "packages with medium or low flaws nobody has fixed yet"),
            (len(waiting) - packages, "weak signs of a secret in files of the system and installed packages"),
        ):
            if n:
                print(f"        and {n} {what} (`--json` lists them)")
    elif matches:
        counts = {s: sum(m.finding.severity == s for m in matches) for s in SEVERITIES}
        print(", ".join(f"{n} {s}" for s, n in counts.items() if n) + " (`--details` shows them: not in a public log)")
    if refused:
        print(f"BLOCKS {clean(refused)}")
    unread = scan.unread if details else [f"{len(scan.unread)} files could not be read"] * bool(scan.unread)
    for line in (*scan.incomplete, *unread):
        print(f"NOT CHECKED: {line}")
    blocking = sum(m.blocks for m in matches)
    print()
    if scan.incomplete or scan.unread:
        print("The scan is incomplete: what is listed as not checked may hide problems.")
    if blocking:
        print(f"{blocking} finding{'s' * (blocking > 1)} block{'s' * (blocking == 1)}.")
    elif not scan.incomplete and not scan.unread and not refused:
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
    """Record a person's decision on findings; asks until they have made it."""
    today = date.today()
    known = {r.id: r for r in records.load()}
    if missing := [i for i in args.ids if i not in known]:
        raise SecurityError(f"{clean(', '.join(missing))}: not a recorded finding")
    rows = [known[i] for i in dict.fromkeys(args.ids)]
    reason = clean(args.reason or "", 1000)
    if len(reason) < 10:
        raise SecurityError("--reason says why, in a sentence")
    state = "Accepted" if args.accept else "False positive"
    until = records.day(args.until or "")
    if args.accept and (until is None or until <= today):
        raise SecurityError("an accepted risk needs its end: --until YYYY-MM-DD, after today")
    if not args.accept and args.until:
        raise SecurityError("--until goes with --accept")
    if closed := [r.id for r in rows if r.status not in ("Open", "Accepted")]:
        raise SecurityError(f"{', '.join(closed)}: already closed, there is nothing to decide")
    ending = f" until {until}" if until else ""
    if not args.yes:
        for row in rows:
            print(f"{row.id}  {row.severity}, {row.status.lower()}\n    {clean(row.title)}\n    {clean(row.place)}")
        them = "It" if len(rows) == 1 else f"These {len(rows)}"
        print(f"\n{them} would become {state}{ending}, and stop blocking.\nReason: {reason}")
        print("\nThis is a person's decision. Once they have made it, run this again with --yes")
        return ASK
    signed = ["--command", "/security-triage", "--tier", "finding", *(["--as", args.signer] if args.signer else [])]
    fields = [f"--field=Accepted until={until}", f"--field=Due={until}"] if until else []
    decision = f"--section=Decision={state} on {today}: {reason}"
    for row in rows:
        records.catalyst("edit", row.id, *fields, decision, "--intent", reason, *signed)
        if row.status != state:
            records.catalyst("status", "set", row.id, state, "--intent", reason, *signed)
        print(f"{row.id} is {state}{ending}.")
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
    p = add("publish-check", cmd_publish_check, "check the exact files about to be published")
    p.add_argument(
        "path", help="what is published: a package, a site, an image's file, or docker:<name> for one in Docker"
    )
    p.add_argument("--refresh", action="store_true", help="first download the public lists that are missing or too old")
    p.add_argument(
        "--contents", metavar="FOLDER", help="write the list of what each image holds there (SBOM, CycloneDX)"
    )
    p.add_argument("--audience", choices=settings.AUDIENCES, help="who receives it (default: its target's, or public)")
    p.add_argument("--to", metavar="HOST", help="where it goes, checked against the destinations list")
    p.add_argument("--target", metavar="SCAN-ID", help="its scan target: keeps decisions from one version to the next")
    p.add_argument("--record", action="store_true", help="keep what is found as FIND- records")
    p.add_argument("--details", action="store_true", help="show the findings in a build log too, not only counts")
    p.add_argument("--json", action="store_true", help="machine-readable output, always with the findings")
    p.add_argument("--as", dest="signer", metavar="USER", help="you, as logged in")
    p = add("findings", cmd_findings, "the recorded findings, most severe first")
    p.add_argument("--all", action="store_true", help="also those fixed or found false")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p = add("triage", cmd_triage, "record a person's decision on a finding")
    p.add_argument("ids", metavar="FIND-ID", nargs="+", help="one or more with the same cause")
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
