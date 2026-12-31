"""The images already released: the list of what each holds, kept in the criterion when it was published, and checked
again against today's vulnerabilities. The image itself is not fetched: the list gives the same answer."""

from __future__ import annotations

import json
import re
import shutil
from datetime import date
from pathlib import Path
from typing import Any

from . import SecurityError, clean, definitions, records, reports, runner, scanning, settings

CHECK = "image-packages"
"""The one check whose answer changes while the image does not."""

ENDED = "no-longer-supported.txt"
"""Says, beside a release's lists, since when and why it is not checked any more."""


def folder() -> Path:
    """Where the lists are, by scan target and release."""
    return settings.folder() / "released"


def _place(target: str, release: str) -> Path:
    """One release's folder."""
    if not re.fullmatch(r"[A-Za-z0-9][\w.+-]{0,99}", release) or release.endswith("."):
        raise SecurityError(f"{clean(release)}: a release is named with letters, digits, `.`, `+`, `-` and `_`")
    return folder() / target / release


def kept(target: str | None = None) -> dict[str, dict[str, list[Path]]]:
    """The lists of every supported release: target -> release -> files."""
    out: dict[str, dict[str, list[Path]]] = {}
    for place in sorted(p for p in folder().glob("*/*") if p.is_dir() and not (p / ENDED).exists()):
        if target in (None, place.parent.name):
            out.setdefault(place.parent.name, {})[place.name] = sorted(place.glob("*.cdx.json"))
    return out


def _journal(action: str, target: str, release: str, why: str, files: list[Path], signer: str | None) -> None:
    """Record a change to the lists."""
    root = settings.folder().parent
    named = [part for f in files for part in ("--file", f".criterion/{f.relative_to(root).as_posix()}")]
    signed = ["--as", signer] if signer else []
    records.catalyst(
        "journal", "append", "--command", "/security-publish-check", "--action", action, "--artifact",
        f"security/released/{target}/{release}", "--target", target, "--tier", "chore", "--intent", why, *named, *signed,
    )  # fmt: skip


def keep(target: str, release: str, contents: list[tuple[str, dict[str, Any]]], signer: str | None) -> Path:
    """Keep what each architecture of a release holds."""
    place = _place(target, release)
    if place.exists():
        raise SecurityError(
            f"release {release} of {target} is already kept: a release does not change, name the new one"
        )
    fresh = place.with_name(f".{place.name}.new")
    shutil.rmtree(fresh, ignore_errors=True)
    fresh.mkdir(parents=True)
    for n, (platform, listed) in enumerate(contents, 1):
        name = f"{n}-{re.sub(r'[^A-Za-z0-9]+', '-', platform)}.cdx.json"
        (fresh / name).write_text(json.dumps(listed, indent=1) + "\n", encoding="utf-8")
    fresh.replace(place)
    files = sorted(place.iterdir())
    _journal(
        "create", target, release, f"release {release} is published: what it holds is checked every day", files, signer
    )
    return place


def end(target: str, release: str, why: str, signer: str | None) -> None:
    """Stop checking a release nobody supports any more. Its lists stay."""
    if release not in kept(target).get(target, {}):
        raise SecurityError(f"{clean(release)} is not a supported release of {clean(target)}")
    said = _place(target, release) / ENDED
    said.write_text(f"Not checked since {date.today()}: {why}\n", encoding="utf-8")
    _journal("retire", target, release, why, [said], signer)


def check(base: Path, root: Path, scan: scanning.Scan) -> tuple[dict[str, list[reports.Finding]], set[str]]:
    """Check every supported release: each target's findings, and the targets that were checked whole."""
    lists = kept()
    if not lists:
        return {}, set()
    tools = definitions.load()
    use = settings.load(tools).use
    files = [f for releases in lists.values() for found in releases.values() for f in found]
    java = any(b"pkg:maven/" in f.read_bytes() for f in files)
    needed = ["Dockerfile", *(["x.jar"] if java else [])]
    names = [n for n in use[CHECK] if tools[n].released]
    scanning.refresh(names, tools, needed)
    ready = [t for _check, t in scanning.jobs(use, tools, scan, needed, (CHECK,), lists=False)]
    runs, about = [], {}
    for tool in ready:
        if not tool.released:
            scan.incomplete.append(f"{CHECK}, {tool.name}: it cannot check an image already released")
            continue
        for target, releases in lists.items():
            for release, found in releases.items():
                for f in found:
                    run = scanning.Run(CHECK, tool, tool.released, f"contents of {target} {release} ({f.stem[:-4]})", f)
                    runs.append(run)
                    about[id(run)] = (target, release, _name(f))
    out: dict[str, list[reports.Finding]] = {t: [] for t in lists}
    done = dict.fromkeys(lists, 0)
    for run, found in scanning.execute(runs, scan, runner.private(base / "released"), root):
        target, release, name = about[id(run)]
        done[target] += 1
        for f in found:
            f.path = f"{name}!/{f.path}"
            f.releases = {release}
        out[target] += found
    wanted = {t: sum(max(len(f), 1) for f in r.values()) * max(len(ready), 1) for t, r in lists.items()}
    for target, releases in lists.items():
        for release, found in releases.items():
            if not found:
                scan.incomplete.append(f"{CHECK}: nothing is kept of what {target} {release} holds")
    whole = {t for t in lists if done[t] == wanted[t] and ready}
    return {t: reports.published(f, "", t) for t, f in out.items()}, whole


def _name(listed: Path) -> str:
    """The image's own name in its release; empty when the release was one file."""
    try:
        return str(json.loads(listed.read_bytes())["metadata"]["component"]["name"])
    except (ValueError, KeyError, TypeError):
        return ""


def current(rows: list[records.Record], target: str) -> list[records.Record]:
    """The recorded flaws of one target's images."""
    return [
        r for r in rows if r.published and r.check == CHECK and r.fields.get("Target", "").strip().strip("`") == target
    ]
