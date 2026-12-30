"""Running one tool: from its definition, on the private copy, without the network where the system can cut it off."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from . import SecurityError, clean, store
from .definitions import PUBLISH_CHECKS, Tool


@dataclass(frozen=True)
class Cage:
    """How this system keeps a tool from the network: the words put before its command, given its own folder."""

    how: str  # empty: it cannot
    wrap: Callable[[Path], list[str]]


def _mac(own: Path) -> list[str]:
    """macOS: no network, and nothing written outside the tool's own folder."""
    where = str(own.resolve()).replace("\\", "\\\\").replace('"', '\\"')
    rules = (
        "(version 1)(allow default)(deny network*)(deny file-write*)"
        f'(allow file-write* (subpath "{where}") (literal "/dev/null") (literal "/dev/tty") (subpath "/dev/fd"))'
    )
    return ["/usr/bin/sandbox-exec", "-p", rules]


def _linux(_own: Path) -> list[str]:
    """Linux: a network of its own, with nothing on it."""
    return ["unshare", "--user", "--map-current-user", "--net", "--"]


def cage(own: Path) -> Cage:
    """The one that works here, tried on a program that does nothing."""
    for name, how, wrap in (("darwin", "sandbox-exec", _mac), ("linux", "unshare", _linux)):
        if sys.platform.startswith(name):
            try:
                tried = subprocess.run([*wrap(own), "/usr/bin/true"], capture_output=True, check=False, timeout=20)
            except (OSError, subprocess.TimeoutExpired):
                break
            if tried.returncode == 0:
                return Cage(how, wrap)
    return Cage("", lambda _own: [])


@dataclass(frozen=True)
class Ran:
    """What one run of a tool came to."""

    outcome: str  # `done`, `nothing`, or `failed`
    report: bytes = b""
    why: str = ""  # with `failed`


def environment(tool: Tool, own: Path, values: dict[str, str]) -> dict[str, str]:
    """The tool's environment: no token and none of the user's settings, only what a program needs to start."""
    git = shutil.which("git")
    path = [str(Path(git).parent)] if git else []
    env = {
        "PATH": os.pathsep.join([*path, "/usr/bin", "/bin"]) if os.name != "nt" else os.environ.get("PATH", ""),
        "HOME": str(own),
        "TMPDIR": str(own),
        "LC_ALL": "C.UTF-8" if sys.platform.startswith("linux") else "en_US.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "NO_COLOR": "1",
    }
    if os.name == "nt":
        env |= {k: os.environ[k] for k in ("SYSTEMROOT", "PATHEXT", "COMSPEC") if k in os.environ}
        env |= {"TEMP": str(own), "TMP": str(own), "USERPROFILE": str(own)}
    return env | {k: v.format(**values) for k, v in tool.env.items()}


def run(
    tool: Tool,
    command: list[str],
    target: Path,
    repo: Path,
    own: Path,
    key: str,
    walls: Cage,
    terms: Path | None = None,
    commits: str = "",
) -> Ran:
    """Run `command` of `tool` in `own`, its private folder, and return its report. An exit code its definition does
    not list, a missing report or a timeout is `failed`, never clean. `terms` is the listed terms' configuration,
    `commits` a file that lists them."""
    scratch = own / "scratch"
    scratch.mkdir(parents=True)
    empty = own / "empty"
    empty.touch()
    report = own / tool.report.get("name", "report")
    values = {
        "tool": str(store.program(tool)),
        "target": str(target),
        "repo": str(repo),
        "report": str(report),
        "files": str(store.tool_folder(tool) / "files"),
        "data": str(store.data_folder(tool.data)) if tool.data else "",
        "empty": str(empty),
        "scratch": str(scratch),
        "key": key,
        "terms": str(terms or ""),
        "commits": commits,
        "rules": str(own / "rules"),
    }
    if any("{rules}" in part for part in command):  # this program is one file: its rules are written out for the tool
        (own / "rules").mkdir()
        for f in (resources.files(__package__) / "rules").iterdir():
            (own / "rules" / f.name).write_bytes(f.read_bytes())
    try:
        done = subprocess.run(
            [*walls.wrap(own), *(part.format(**values) for part in command)],
            cwd=scratch,
            env=environment(tool, scratch, values),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=tool.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Ran("failed", why=f"it was still running after {tool.timeout // 60} minutes")
    except OSError as exc:
        return Ran("failed", why=f"it could not start: {exc.strerror}")
    outcome = tool.exit.get(done.returncode)
    if outcome is None:
        last = done.stderr.decode("utf-8", "replace").strip().splitlines()
        # what such a tool says of a failure may quote what it was reading
        said = f": {clean(last[-1])}" if last and not set(tool.checks) & set(PUBLISH_CHECKS) else ""
        return Ran("failed", why=f"it stopped with exit code {done.returncode}{said}")
    if outcome == "nothing":
        return Ran("nothing")
    if tool.report["from"] == "stdout":
        return Ran("done", done.stdout)
    try:
        return Ran("done", report.read_bytes())
    except OSError:
        return Ran("failed", why="it wrote no report")


def private(folder: Path) -> Path:
    """A folder only this user can read."""
    try:
        folder.mkdir(mode=0o700, parents=True)
    except OSError as exc:
        raise SecurityError(f"no private folder to work in: {exc}") from None
    return folder
