"""What is scanned: a private copy of the project's files, so a tool never touches the project.

It holds what could be committed: the files git tracks, and new ones it does not ignore. What is left out is said.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import SecurityError


@dataclass
class Snapshot:
    """A copy of the files to scan, and what could not be part of it."""

    root: Path
    files: list[str] = field(default_factory=list)  # from the project's root, with `/`
    notes: list[str] = field(default_factory=list)  # left out on purpose
    unread: list[str] = field(default_factory=list)  # should have been read: the scan is incomplete


def git(project: Path, *args: str) -> str | None:
    """What git answers in the project; None when it fails or there is no git."""
    try:
        done = subprocess.run(["git", *args], cwd=project, capture_output=True, check=False)
    except OSError:
        return None
    return os.fsdecode(done.stdout) if done.returncode == 0 else None


def _listed(project: Path, path: str) -> list[str] | None:
    """The files under `path` git tracks or does not ignore; None outside a repository."""
    out = git(project, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate", "--", path)
    return None if out is None else [f for f in out.split("\0") if f]


def _walked(project: Path, path: Path) -> list[str]:
    """Every file under `path`, git's own folders left out: a build's output, which git ignores."""
    if path.is_file():
        return [path.relative_to(project).as_posix()]
    out = []
    for folder, folders, names in os.walk(path):
        folders[:] = sorted(d for d in folders if d != ".git")
        # a link to a folder is not entered; listed, it is noted with the other links
        out += [(Path(folder) / n).relative_to(project).as_posix() for n in names]
        out += [(Path(folder) / d).relative_to(project).as_posix() for d in folders if (Path(folder) / d).is_symlink()]
    return sorted(out)


def changed(project: Path) -> list[str]:
    """The files changed since the last commit, new ones included, deleted ones not."""
    if git(project, "rev-parse", "--verify", "HEAD") is None:
        raise SecurityError("--changed compares with the last commit, and there is none here")
    diff = git(project, "diff", "--name-only", "--relative", "--diff-filter=d", "-z", "HEAD")
    new = git(project, "ls-files", "-z", "--others", "--exclude-standard")
    if diff is None or new is None:
        raise SecurityError("git could not say what changed")
    return sorted({f for f in f"{diff}\0{new}".split("\0") if f})


def take(project: Path, to: Path, path: str = ".", only: list[str] | None = None) -> Snapshot:
    """Copy what is under `path` (or just the files in `only`) into `to`."""
    target = (project / path).resolve()
    if not target.is_relative_to(project.resolve()):
        raise SecurityError(f"{path} is outside the project")
    if not target.exists():
        raise SecurityError(f"{path} does not exist")
    rel = target.relative_to(project.resolve()).as_posix()
    files = only if only is not None else _listed(project, f":(literal){rel}" if rel != "." else ".")
    if not files and only is None:
        files = _walked(project.resolve(), target)
    snap = Snapshot(to)
    links = nested = 0
    for name in files or []:
        source = project / name
        if source.is_symlink():
            links += 1
        elif source.is_dir():
            nested += 1
        elif source.exists():
            copy = to / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copyfile(source, copy)
                snap.files.append(name)
            except (OSError, shutil.SpecialFileError):
                snap.unread.append(name)
        elif only is not None or git(project, "ls-files", "--deleted", "--", f":(literal){name}") in (None, ""):
            snap.unread.append(name)
    if links:
        snap.notes.append(f"{links} symbolic link{'s' * (links > 1)} not followed")
    if nested:
        snap.notes.append(f"{nested} nested repositor{'ies' if nested > 1 else 'y'} not scanned: scan each on its own")
    return snap


def history_problem(project: Path) -> str | None:
    """Why the whole history cannot be read here; None when it can."""
    answer = git(project, "rev-parse", "--is-shallow-repository")
    if answer is None:
        return "this is not a git repository"
    if git(project, "rev-parse", "--verify", "HEAD") is None:
        return "there is no commit yet"
    if answer.strip() == "true":
        return "this copy has only part of the history (`git fetch --unshallow` gets the rest)"
    return None
