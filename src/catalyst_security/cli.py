"""`catalyst security <command>`: reads the settings, has the chosen tools check the project, says what they found.

Exit codes: 0 complete and nothing blocks; 1 something was not checked; 2 findings block; 3 asking a person.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import sys
import tempfile
from datetime import date, timedelta
from fnmatch import fnmatchcase
from pathlib import Path

from . import (
    SecurityError,
    clean,
    definitions,
    gate,
    images,
    models,
    publication,
    records,
    released,
    reports,
    runner,
    scanning,
    settings,
    snapshot,
    store,
)
from .definitions import CHECKS, IMAGE_CHECKS, PUBLISH_CHECKS, SCAN_CHECKS, SEVERITIES, Tool

OK, INCOMPLETE, BLOCKED, ASK = 0, 1, 2, 3
"""The exit codes."""

SHOWN = 10
"""How many files that could not be read are named to a person."""

SOON = timedelta(days=14)
"""How long before an accepted risk ends `watch` says so."""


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
        if name == models.CHECK:
            print(f"  allowed: {', '.join(part.allowed) or 'not said'}")
        today = date.today()
        for a in part.accepted:
            state = ""
            if not settings.in_force(a, today):
                far = f" (does not count: at most until {settings.last_day(today)})"
                state = " (ended)" if a["until"] < today else far
            print(f"  accepted: {a['entry']} until {a['until']}{state}: {a['reason']}")
        print(f"  unlisted: {part.unlisted}")
    return OK


# --- publish-check --------------------------------------------------------------
def _published(
    source: Path, base: Path, label: str, rules: settings.Settings, args: argparse.Namespace
) -> tuple[scanning.Scan, publication.Publication]:
    """Copy what is about to be published, open it, and have the tools read every part of it."""
    tools, scan, lists = definitions.load(), scanning.Scan(), settings.load_lists()
    pub = publication.take(source, base, rules.installed)
    if not pub.count:
        scan.incomplete.append("there is no file there to publish")
    checks = tuple(c for c in PUBLISH_CHECKS if pub.images or c not in IMAGE_CHECKS)
    # an image needs the list of its system's vulnerabilities, and those of the archives it holds
    needed = [*pub.names, *pub.inside, *(["Dockerfile"] if pub.images else [])]
    if args.refresh:
        scanning.refresh([n for c in checks for n in rules.use[c]], tools, needed)
    jobs = scanning.jobs(rules.use, tools, scan, needed, checks)
    root = project()
    reader = next((t for _check, t in jobs if t.text), None)
    if reader and reader.text:
        walls = scanning.walls_of(scanning.Scan(), runner.private(base / "text-walls"))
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
            runs += [
                scanning.Run(check, tool, tool.run[check], f"image for {i.platform}", i.layout, i.name)
                for i in pub.images
            ]
            continue
        runs.append(scanning.Run(check, tool, tool.run[check], "files", pub.files))
        if pub.system_names and check in ("secrets", "terms"):
            runs.append(scanning.Run(check, tool, tool.run[check], "image's system and packages", pub.system))
        if not tool.text:  # it cannot open a document: it reads the text another tool took out of it
            runs.append(scanning.Run(check, tool, tool.run[check], "documents' text and file names", pub.text))
    contacts = settings.load_contacts()
    today = date.today()
    known = 0
    for ran_as, found in scanning.execute(runs, scan, base, root, looked_for):
        for f in found:
            if f.check == "secrets" and ran_as.target == pub.system:
                weak = any(fnmatchcase(r, p) for r in f.rules for p in ran_as.tool.vague)
                f.vague = weak or publication.is_program(pub.system / f.path)
            if f.check == "personal-data" and not next(iter(f.rules)).startswith("email:"):
                f.vague = publication.compiled_line(ran_as.target / f.path, f.line)
            f.path = f"{ran_as.within}!/{f.path}" if ran_as.within else pub.shown(f.path)
            rule = next(iter(f.rules))
            if f.check == "terms":
                colour, _dash, n = rule.partition("-")
                if colour == "red" and terms.verdict_of(terms.red[int(n) - 1], today):
                    known += 1
                    continue
                f.rules = {rule: "critical" if colour == "black" else "high"}
                f.title = f"A {colour}-listed term (no. {n} of the {colour} terms)"
                if colour == "red" and terms.too_far(terms.red[int(n) - 1], today):
                    f.title += f"; its decision does not count: at most until {settings.last_day(today)}"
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
    if args.contents or args.release:
        _contents(pub, jobs, scan, base, args.contents)
    scan.found = reports.published(scan.found, source.name if source.is_file() else "", label)
    if args.path.startswith(images.ENGINE):  # the file's name was this program's own
        for f in scan.found:
            f.path = f.path.removeprefix(f"{source.name}!/")
        scan.unread = [u.removeprefix(f"{source.name}!/") for u in scan.unread]
    return scan, pub


def _contents(pub: publication.Publication, jobs: list, scan: scanning.Scan, base: Path, to: str | None) -> None:
    """Have a tool list what each image holds (SBOM), and write it into the folder `to`, one file each architecture."""
    tool = next((t for _check, t in jobs if t.contents), None)
    if not pub.images or not tool or not tool.contents:
        scan.incomplete.append("no list of contents was written: there is no image, or no tool here that lists it")
        return
    walls = scanning.walls_of(scanning.Scan(), runner.private(base / "contents-walls"))
    for n, image in enumerate(pub.images, 1):
        own = runner.private(base / f"contents-{n}")
        ran = runner.run(tool, tool.contents, image.layout, project(), own, "", walls)
        try:
            listed = json.loads(ran.report)
            listed["metadata"]["component"]["name"] = image.name  # the tool names the private folder it was given
        except (ValueError, KeyError, TypeError):
            scan.incomplete.append(f"the contents of the image for {image.platform}: {ran.why or 'not a list'}")
            continue
        pub.contents.append((image.platform, listed))
        if to is None:
            continue
        where = Path(to)
        where.mkdir(parents=True, exist_ok=True)
        name = f"{image.name.rsplit('/', 1)[-1]}.{image.platform.replace('/', '-')}.{n}.cdx.json"
        (where / name).write_text(json.dumps(listed, indent=1), encoding="utf-8")
        scan.notes.append(f"the contents of the image for {image.platform} are listed in {where / name}")


def cmd_publish_check(args: argparse.Namespace) -> int:
    """Check the exact files about to be published, for who will receive them."""
    root, today = project(), date.today()
    rules = settings.load(definitions.load())
    target = _target(args.target) if args.record or args.target or args.release else None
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
        if released.kept(target["id"]):  # an older release may still have the flaw: `watch` closes it
            checked.discard(released.CHECK)
        _keep(args, target, kept, mine, checked, rules, today)
    if args.release and target:
        _release(args, target, pub, code, "" if engine or source.is_file() else None)
    return code


def _release(args: argparse.Namespace, target: dict, pub: publication.Publication, code: int, name: str | None) -> None:
    """Keep what a release holds, unless something stops it. `name` replaces the image's own when the release is one
    image, whose file is named differently each time."""
    out = sys.stderr if args.json else sys.stdout
    if code == BLOCKED:
        print(f"\nRelease {args.release} is not kept: something stops it.", file=out)
        return
    if not pub.contents or len(pub.contents) != len(pub.images):
        raise SecurityError(f"release {args.release} is not kept: what it holds could not be listed whole")
    if name is not None:
        for _platform, listed in pub.contents:
            listed["metadata"]["component"]["name"] = name
    released.keep(target["id"], args.release, pub.contents, args.signer)
    print(f"\nRelease {args.release} is kept: `watch` checks it again until it is no longer supported.", file=out)


def _destination(to: str | None, scan: scanning.Scan, today: date) -> str:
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
        copy = runner.private(base / "files")
        only = snapshot.changed(root) if args.changed else None
        whole = args.path == "." and not args.changed
        snap = snapshot.take(root, copy, args.path, only)
        scan = scanning.files(snap, base, root, "all" if whole else None, args.refresh)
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
    matches = [m for m in matches if not m.finding.refused]  # decided on in the lists
    written = [i for m in matches if (i := records.record(m, target["id"], rules, today, args.signer))]
    seen = {m.record.id for m in matches if m.record}
    gone = [r for r in known if r.status in ("Open", "Accepted") and r.id not in seen and r.check in checked]
    for r in gone:
        records.close(r, args.signer)
    print(f"\nRecorded: {len(written)} new or changed, {len(gone)} fixed.", file=out)


def _print_json(scan: scanning.Scan, matches: list[records.Match], code: int, more: dict | None = None) -> None:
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


def _print(
    scan: scanning.Scan,
    matches: list[records.Match],
    details: bool,
    checks: tuple[str, ...],
    refused: str = "",
    known: int = 0,
) -> None:
    """The scan for a person. Without `details` (a build log anyone may read), counts only. `known` is how many more
    findings there are, which the caller tells about."""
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
        people = sum(m.finding.check == "personal-data" for m in waiting)
        for n, what in (
            (packages, "packages with medium or low flaws nobody has fixed yet"),
            (people, "numbers or words that look like personal data in code a build wrote"),
            (len(waiting) - packages - people, "weak signs of a secret in files of the system and installed packages"),
        ):
            if n:
                print(f"        and {n} {what} (`--json` lists them)")
    elif matches:
        counts = {s: sum(m.finding.severity == s for m in matches) for s in SEVERITIES}
        print(", ".join(f"{n} {s}" for s, n in counts.items() if n) + " (`--details` shows them: not in a public log)")
    if refused:
        print(f"BLOCKS {clean(refused)}")
    unread = scan.unread if details else [f"{len(scan.unread)} files could not be read"] * bool(scan.unread)
    if len(unread) > SHOWN:
        unread = [*unread[:SHOWN], f"{len(unread) - SHOWN} more files (`--json` names them)"]
    for line in (*scan.incomplete, *unread):
        print(f"NOT CHECKED: {line}")
    blocking = sum(m.blocks for m in matches)
    print()
    if scan.incomplete or scan.unread:
        print("The scan is incomplete: what is listed as not checked may hide problems.")
    if blocking:
        print(f"{blocking} finding{'s' * (blocking > 1)} block{'s' * (blocking == 1)}.")
    elif not scan.incomplete and not scan.unread and not refused:
        print("Complete. Nothing blocks." if matches or known else "Complete. Nothing found by the tools chosen.")


# --- models ---------------------------------------------------------------------
def cmd_models(args: argparse.Namespace) -> int:
    """The AI models the project's files name, and whether each may be used here."""
    root, today = project(), date.today()
    base = Path(tempfile.mkdtemp(prefix="catalyst-security-"))  # readable by this user only
    try:
        snap = snapshot.take(root, runner.private(base / "files"))
        scan = scanning.files(snap, base, root, None, checks=(models.CHECK,))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    listed = settings.load_lists()["models"]
    try:
        here = models.managed()
    except SecurityError:
        here = None  # the scan says so
    rows: dict[str, dict] = {}
    for f in scan.models:
        kind, why = models.verdict(f.model, listed, here, today)
        row = rows.setdefault(f.model, {"model": f.model, "verdict": kind, "why": why, "places": []})
        row["places"].append(f.place)
    order = ("black", "red", "unknown", "allow")
    found = sorted(rows.values(), key=lambda r: (order.index(r["verdict"]), r["model"].lower()))
    refused = any(r["verdict"] in ("black", "red") for r in found)
    code = BLOCKED if refused else INCOMPLETE if scan.incomplete or scan.unread else OK
    speaks = [n for n, on in (("security/lists.yaml", listed.used), (here.source if here else "", here)) if on]
    if args.json:
        missing = [*scan.incomplete, *scan.unread]
        print(json.dumps({"models": found, "lists": speaks, "not_checked": missing}, indent=2))
        return code
    words = {"black": "REFUSED", "red": "REFUSED", "unknown": "not known", "allow": "allowed"}
    for r in found:
        print(f"{words[r['verdict']]:<10} {clean(r['model'])}{'  ' + clean(r['why']) if r['why'] else ''}")
        places = r["places"][:5] + [f"and {len(r['places']) - 5} more"] * (len(r["places"]) > 5)
        print("".join(f"             {clean(p)}\n" for p in places), end="")
    print(f"\nDecided by: {' and '.join(speaks) or 'nothing, no list here is about models'}.")
    if not speaks:
        print("To say which are allowed, list them under `models`, `allowed`, in security/lists.yaml.")
    for line in (*scan.incomplete, *scan.unread):
        print(f"NOT CHECKED: {line}")
    print("Only models named in the files are seen, not one chosen while the program runs.")
    return code


# --- gate, watch, released ------------------------------------------------------
def _older(matches: list[records.Match]) -> str:
    """How many findings are not worth a line of their own."""
    states = [m.state for m in matches]
    return ", ".join(f"{states.count(s)} {s}" for s in dict.fromkeys(states))


def cmd_gate(args: argparse.Namespace) -> int:
    """Check what a pull request would merge, and stop it for what it brings. Nothing is recorded: it may never land."""
    root, rules = project(), settings.load(definitions.load())
    start, last = snapshot.branch_point(root, args.range)
    base = Path(tempfile.mkdtemp(prefix="catalyst-security-"))  # readable by this user only
    try:
        scan = gate.look(root, base, start, last, args.refresh)
        known = [r for r in records.load() if not r.published]
        # only the commits it adds were read: a record known by an older commit is recognized by its place
        matches = records.compare(scan.found, known, rules, False, date.today())
        scan.incomplete += gate.compare(root, base, start, matches, rules)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    code = _code(scan, matches)
    details = args.details or not os.environ.get("CI")
    if args.json:
        _print_json(scan, matches, code, {"from": start, "to": last})
        return code
    print(f"From {start[:12]} to {last[:12]}\n")
    shown = [m for m in matches if m.blocks or m.state in ("new", "back", "changed")]
    _print(scan, shown, details, SCAN_CHECKS, known=len(matches) - len(shown))
    if len(shown) < len(matches):
        rest = [m for m in matches if m not in shown]
        print(f"Not of this pull request: {_older(rest)}. `catalyst security scan` shows them.")
    if code == BLOCKED and not details:
        print(f"To see what blocks, on your machine: catalyst security gate {start[:12]}..{last[:12]}")
    return code


def _code(scan: scanning.Scan, matches: list[records.Match]) -> int:
    """The exit code of a scan."""
    return BLOCKED if any(m.blocks for m in matches) else INCOMPLETE if scan.incomplete or scan.unread else OK


def _whole() -> dict:
    """The scan target of the project itself, when it is the only one whose path is all of it."""
    found = [t for t in records.targets() if t.get("Path", "").strip().strip("`") == "."]
    return found[0] if len(found) == 1 else _target(None)


def cmd_watch(args: argparse.Namespace) -> int:
    """The daily check: the project, and every released image still supported, with today's lists."""
    root, today, rules = project(), date.today(), settings.load(definitions.load())
    target = (_target(args.target) if args.target else _whole()) if args.record else None
    base = Path(tempfile.mkdtemp(prefix="catalyst-security-"))  # readable by this user only
    try:
        snap = snapshot.take(root, runner.private(base / "files"))
        scan = scanning.files(snap, runner.private(base / "project"), root, "all", True)
        checked = {c for c in SCAN_CHECKS if rules.use[c]} - scan.unfinished
        images_found, whole = released.check(base, root, scan)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    known = records.load()
    ours = [r for r in known if not r.published]
    matches = records.compare(scan.found, ours, rules, scan.history, today)
    by_target = {
        t: records.compare(f, released.current(known, t), rules, False, today) for t, f in images_found.items()
    }
    everything = [*matches, *(m for found in by_target.values() for m in found)]
    code = _code(scan, everything)
    late = [r for r in known if r.status == "Open" and r.due and r.due < today]
    ending = [r for r in known if r.status == "Accepted" and r.until and today <= r.until <= today + SOON]
    details = args.details or not os.environ.get("CI")
    if args.json:
        more = {"overdue": [r.id for r in late], "ending": [r.id for r in ending]}
        _print_json(scan, everything, code, more)
    else:
        news = ("new", "back", "changed", "fix available")
        changed = [m for m in everything if m.blocks or m.state in news]
        _print(scan, changed, details, (*SCAN_CHECKS, released.CHECK), known=len(everything) - len(changed))
        if len(changed) < len(everything):
            print(f"Already known: {_older([m for m in everything if m not in changed])}.")
        for what, rows in (("Overdue", late), ("Accepted, and ending within two weeks", ending)):
            if rows:
                print(f"{what}: {', '.join(r.id for r in rows) if details else len(rows)}")
    if target:
        _keep(args, target, matches, ours, checked, rules, today)
        for t, found in by_target.items():
            kept = [m for m in found if m.record or not _waiting(m.finding)]
            _keep(
                args,
                {"id": t},
                kept,
                released.current(known, t),
                {released.CHECK} if t in whole else set(),
                rules,
                today,
            )
    return code


def cmd_released(args: argparse.Namespace) -> int:
    """The released images that are checked every day; `--end` stops one."""
    if not args.end:
        kept = released.kept()
        if args.json:
            print(json.dumps({t: {r: [f.name for f in files] for r, files in rs.items()} for t, rs in kept.items()}))
            return OK
        for target, releases in kept.items():
            for release, files in releases.items():
                print(f"{target}  {release}  {', '.join(f.name.split('-', 1)[1][:-9] for f in files)}")
        print(f"{sum(len(r) for r in kept.values())} releases are checked every day.")
        return OK
    reason = clean(args.reason or "", 1000)
    if len(reason) < 10:
        raise SecurityError("--reason says why, in a sentence")
    target = args.target or _target(None)["id"]
    if args.end not in released.kept(target).get(target, {}):
        raise SecurityError(f"{clean(args.end)} is not a supported release of {clean(target)}")
    if not args.yes:
        print(f"Release {args.end} of {target} would no longer be checked for new flaws.\nReason: {reason}")
        print("\nThis is a person's decision. Once they have made it, run this again with --yes")
        return ASK
    released.end(target, args.end, reason, args.signer)
    print(f"Release {args.end} of {target} is no longer checked.")
    return OK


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
    """Record a person's decision on findings; asks until they have made it. Repeating one that was interrupted
    finishes it: what is already written is not written again."""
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
    if until and (long := [r for r in rows if until > r.last_day(today)]):
        most = "; ".join(f"{r.id} ({r.severity}) until {r.last_day(today)}" for r in long)
        raise SecurityError(f"accepted for too long. At most: {most}. A person may accept it again then")
    if not args.accept and args.until:
        raise SecurityError("--until goes with --accept")
    settled = [r for r in rows if r.settled(state, reason, until)]
    rows = [r for r in rows if r not in settled]
    if closed := [r.id for r in rows if r.status not in ("Open", "Accepted")]:
        raise SecurityError(f"{', '.join(closed)}: already closed, there is nothing to decide")
    ending = f" until {until}" if until else ""
    for row in settled:
        print(f"{row.id} is already {state}{ending}.")
    if not rows:
        return OK
    if not args.yes:
        for row in rows:
            print(f"{row.id}  {row.severity}, {row.status.lower()}\n    {clean(row.title)}\n    {clean(row.place)}")
        them = "It" if len(rows) == 1 else f"These {len(rows)}"
        print(f"\n{them} would become {state}{ending}, and stop blocking.\nReason: {reason}")
        print("\nThis is a person's decision. Once they have made it, run this again with --yes")
        return ASK
    signed = ["--command", "/security-triage", "--tier", "finding", *(["--as", args.signer] if args.signer else [])]
    fields = [f"--field=Accepted until={until}", f"--field=Due={until}"] if until else []
    decision = f"{state} on {today}: {reason}"
    for row in rows:
        if not row.reads(decision, until):  # catalyst refuses an edit that changes nothing
            records.catalyst("edit", row.id, *fields, f"--section=Decision={decision}", "--intent", reason, *signed)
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
    p = add("models", cmd_models, "the AI models the project names, and whether each may be used here")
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
    p.add_argument("--release", metavar="VERSION", help="it is published as this: keep what it holds, for `watch`")
    p = add("gate", cmd_gate, "check a pull request: what it would merge, and every commit it adds")
    p.add_argument("range", nargs="?", help="<base>..<head> (default: from the remote's main branch to what is here)")
    p.add_argument("--refresh", action="store_true", help="first download the public lists that are missing or too old")
    p.add_argument("--details", action="store_true", help="show the findings in a build log too, not only counts")
    p.add_argument("--json", action="store_true", help="machine-readable output, always with the findings")
    p = add("watch", cmd_watch, "the daily check: the project and the released images, with today's lists")
    p.add_argument("--record", action="store_true", help="keep what is found as FIND- records, and close what is gone")
    p.add_argument("--target", metavar="SCAN-ID", help="with --record, the project's scan target, when it is not clear")
    p.add_argument("--details", action="store_true", help="show the findings in a build log too, not only counts")
    p.add_argument("--json", action="store_true", help="machine-readable output, always with the findings")
    p.add_argument("--as", dest="signer", metavar="USER", help="you, as logged in")
    p = add("released", cmd_released, "the released images that `watch` checks")
    p.add_argument("--end", metavar="VERSION", help="stop checking a release that is no longer supported")
    p.add_argument("--target", metavar="SCAN-ID", help="with --end, whose release it is, when there are several")
    p.add_argument("--reason", help="with --end, why; kept beside the release")
    p.add_argument("--yes", action="store_true", help="the person has decided")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--as", dest="signer", metavar="USER", help="you, as logged in")
    p = add("findings", cmd_findings, "the recorded findings, most severe first")
    p.add_argument("--all", action="store_true", help="also those fixed or found false")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p = add("triage", cmd_triage, "record a person's decision on a finding")
    p.add_argument("ids", metavar="FIND-ID", nargs="+", help="one or more with the same cause")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--accept", action="store_true", help="the risk is accepted, until a date")
    what.add_argument("--false-positive", action="store_true", help="it is not a real problem")
    p.add_argument(
        "--until",
        metavar="YYYY-MM-DD",
        help="with --accept, when the risk is decided on again: at most 90 days for critical and high, a year for others",
    )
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
