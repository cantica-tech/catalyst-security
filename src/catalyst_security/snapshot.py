"""What is scanned: a private copy of the project's files, so a tool never touches the project.

It holds what could be committed: the files git tracks, and new ones it does not ignore. What is left out is said.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import SecurityError, clean

OWN = {
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_PREFIX",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_QUARANTINE_PATH",
    "GIT_SHALLOW_FILE",
}
"""What names a repository to git, whatever folder it runs in."""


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
    _say(snap, links, nested)
    return snap


def commit(project: Path, name: str) -> str:
    """The full ID of a commit git knows here."""
    found = git(project, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
    if not found:
        raise SecurityError(f"{clean(name)} is not a commit this copy has (a build needs the whole history)")
    return found.strip()


def branch_point(project: Path, given: str | None) -> tuple[str, str]:
    """The commit a pull request starts from and its last one, from `<base>..<head>`, or from the branch the remote
    names as its main one and what is checked out."""
    base, _dots, head = (given or "").partition("..")
    if (given and not (base and head)) or head.startswith("."):
        raise SecurityError("say what the pull request is as <base>..<head>")
    if not given:
        named = git(project, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
        if not named:
            raise SecurityError("say what the pull request is as <base>..<head>: the remote's main branch is not known")
        base, head = named.strip(), "HEAD"
    last = commit(project, head)
    start = git(project, "merge-base", commit(project, base), last)
    if not start:
        raise SecurityError("this copy does not have the commits the two have in common (a build needs all of them)")
    return start.strip(), last


def commits(project: Path, start: str, last: str) -> str:
    """The commits a pull request adds, one a line: git says which, so no tool has to work it out."""
    listed = git(project, "rev-list", f"{start}..{last}")
    if listed is None:
        raise SecurityError("git could not list the pull request's commits")
    return listed


def tree(project: Path, at: str, to: Path) -> Snapshot:
    """The project's files as the commit `at` has them, byte for byte: no filter runs, and no attribute leaves one out."""
    listed = git(project, "ls-tree", "-r", "-z", at)
    if listed is None:
        raise SecurityError("git could not list the commit's files")
    snap, links, nested = Snapshot(to), 0, 0
    wanted: list[tuple[str, str]] = []
    for entry in filter(None, listed.split("\0")):
        about, _tab, name = entry.partition("\t")
        mode, _kind, blob = about.split()
        links += mode == "120000"
        nested += mode == "160000"
        if mode.startswith("100"):
            wanted.append((blob, name))
    with subprocess.Popen(
        ["git", "cat-file", "--batch"],
        cwd=project,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as reader:
        assert reader.stdin and reader.stdout  # noqa: S101 - both are pipes
        for blob, name in wanted:
            reader.stdin.write(f"{blob}\n".encode())
            reader.stdin.flush()
            said = reader.stdout.readline().split()
            if len(said) != 3 or said[1] != b"blob":
                snap.unread.append(name)
                continue
            data = reader.stdout.read(int(said[2]))
            reader.stdout.read(1)
            copy = to / name
            try:
                if ".." in Path(name).parts or not copy.resolve().is_relative_to(to.resolve()):
                    raise OSError
                copy.parent.mkdir(parents=True, exist_ok=True)
                with copy.open("xb") as f:  # two names this system cannot tell apart: the second is said
                    f.write(data)
                snap.files.append(name)
            except OSError:
                snap.unread.append(name)
        reader.stdin.close()
    _say(snap, links, nested)
    return snap


def _say(snap: Snapshot, links: int, nested: int) -> None:
    """What a copy leaves out on purpose."""
    if links:
        snap.notes.append(f"{links} symbolic link{'s' * (links > 1)} not followed")
    if nested:
        snap.notes.append(f"{nested} nested repositor{'ies' if nested > 1 else 'y'} not scanned: scan each on its own")


def history(project: Path, to: Path, last: str | None = None) -> str | None:
    """Copy the project's commits into `to`, packed by git itself: a tool may not read every way git keeps them (packs
    that `git maintenance` names, a linked worktree). `last` is a commit no branch may hold. Why it cannot; or None."""
    where = git(project, "rev-parse", "--absolute-git-dir")
    if where is None:
        return "git could not copy it"
    wanted = ["+refs/*:refs/*", "+HEAD:refs/catalyst-security/head"]
    if last:
        wanted.append(f"+{last}:refs/catalyst-security/last")
    # what this copy lacks is not asked of a server; version 2 lets a commit be asked for by its ID
    fetch = ["-c", "protocol.version=2", "fetch", "--quiet", "--no-tags", where.rstrip("\n"), *wanted]
    # inside a git hook these name the project's own repository, which must not be the one written to
    env = {k: v for k, v in os.environ.items() if k not in OWN} | {"GIT_NO_LAZY_FETCH": "1"}
    for args in (["init", "--quiet", "--bare", "--template=", str(to)], fetch):
        if subprocess.run(["git", *args], cwd=to, env=env, capture_output=True, check=False).returncode:
            return "git could not copy it"
    return None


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
