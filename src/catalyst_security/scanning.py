"""Having the chosen tools check a folder: which can run, running them side by side, and reading what they say."""

from __future__ import annotations

import os
import secrets as randomness
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import SecurityError, clean, definitions, models, reports, runner, settings, snapshot, store
from .definitions import CHECKS, SCAN_CHECKS, Tool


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
    models: list[reports.Finding] = field(default_factory=list)  # every line that names one, allowed or not


def jobs(
    use: dict[str, list[str]],
    tools: dict[str, Tool],
    scan: Scan,
    files: list[str],
    checks: tuple[str, ...],
    lists: bool = True,
) -> list[tuple[str, Tool]]:
    """The tools that can run, by check. One that cannot makes the scan incomplete; so does an entry in a list this
    version cannot apply, unless `lists` says it was already told."""
    refused = settings.load_lists()
    for name, part in refused.items():
        if lists and name not in settings.APPLIED and part.used:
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


def refresh(names: list[str], tools: dict[str, Tool], files: list[str]) -> None:
    """Download the public lists these tools need for these files, where they are missing or too old."""
    for data in {n: tools[n].data for n in names}.values():
        if data:
            for name in store.stale_lists(data, store.needed_lists(data, files)):
                store.refresh(data, name)


def files(
    snap: snapshot.Snapshot,
    base: Path,
    root: Path,
    history: str | None,
    fresh: bool = False,
    checks: tuple[str, ...] = SCAN_CHECKS,
    last: str | None = None,
) -> Scan:
    """Have every tool that can run check a copy of the project. `history` says which commits are read too: `all`,
    those a file lists, up to `last`, or None for none."""
    tools = definitions.load()
    use = settings.load(tools).use
    scan = Scan(notes=list(snap.notes))
    if not snap.files and not snap.unread:
        scan.notes.append("there are no files to scan")
    for name in snap.unread:
        scan.unread.append(f"{clean(name)}: it could not be read")
        scan.unfinished |= set(CHECKS)
    if fresh:
        refresh([n for c in checks for n in use[c]], tools, snap.files)
    ready = jobs(use, tools, scan, snap.files, checks)
    runs = [Run(check, tool, tool.run[check], "files", snap.root) for check, tool in ready]
    commands = [(c, t, t.history if history == "all" else t.commits) for c, t in ready if c == "secrets" and history]
    if any(command for _c, _t, command in commands):
        copy = runner.private(base / "history")
        why = snapshot.history_problem(root) or snapshot.history(root, copy, last)
        root = copy
        for check, tool, command in commands:
            if not command:
                continue
            if why:
                scan.incomplete.append(f"{check}, {tool.name}: the git history was not read: {why}")
                scan.unfinished.add(check)
            else:
                what, commits = ("git history", "") if history == "all" else ("commits", history or "")
                runs.append(Run(check, tool, command, what, snap.root, commits=commits))
    for run, found in execute(runs, scan, base, root):
        scan.found += found
        scan.history |= run.what != "files"
    reports.mark(scan.found, snap.root)
    scan.found = reports.merge(scan.found)
    judge_models(scan)
    return scan


def judge_models(scan: Scan) -> None:
    """Keep, of the models found, those refused here; the inventory itself stays in `scan.models`."""
    scan.models = [f for f in scan.found if f.check == models.CHECK]
    if not scan.models:
        return
    try:
        here = models.managed()
    except SecurityError as exc:
        here = None
        scan.incomplete.append(f"{models.CHECK}: {exc}")
    refused, unknown = models.judge(scan.models, settings.load_lists()["models"], here, date.today())
    scan.found = [f for f in scan.found if f.check != models.CHECK] + refused
    if unknown:
        scan.notes.append(
            f"no list says whether {unknown} of the AI models used here {'is' if unknown == 1 else 'are'} allowed: "
            "`catalyst security models` names them"
        )


@dataclass(frozen=True)
class Run:
    """One tool to run for one check, on one folder."""

    check: str
    tool: Tool
    command: list[str]
    what: str  # what it reads, for a person
    target: Path
    within: str = ""  # the image `target` is one architecture of
    commits: str = ""  # the file that lists the commits it reads, when it reads some


def walls_of(scan: Scan, base: Path) -> runner.Cage:
    """How tools are kept from the network here; said when they cannot be."""
    walls = runner.cage(runner.private(base / "probe"))
    if not walls.how:
        scan.notes.append("this system cannot cut a tool off from the network: each one was only told to stay offline")
    return walls


def execute(
    runs: list[Run], scan: Scan, base: Path, root: Path, terms: Path | None = None
) -> list[tuple[Run, list[reports.Finding]]]:
    """Run every tool, a few at a time, and read what each one says. What goes wrong is on the scan's list."""
    walls = walls_of(scan, base)
    key = randomness.token_hex(16)

    def one(n: int) -> runner.Ran:
        """Run one job in its own private folder."""
        r = runs[n]
        return runner.run(
            r.tool, r.command, r.target, root, runner.private(base / f"run-{n}"), key, walls, terms, r.commits
        )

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
