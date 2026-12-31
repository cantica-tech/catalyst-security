"""The tool definitions: how each tool fulfils the one interface every tool has (`tools/*.yaml`, in this program).

They ship inside the program and nowhere else. A definition says which command runs, so one a project could write would
let a shared criterion run anything on a colleague's machine.
"""

from __future__ import annotations

import platform
import re
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

import yaml

from . import SecurityError

SCAN_CHECKS = ("code", "secrets", "dependencies", "workflows", "models")
"""What `scan` checks in a project."""

IMAGE_CHECKS = ("image-packages", "image-build")
"""What `publish-check` checks in a container image, beside what it checks in every file."""

PUBLISH_CHECKS = ("secrets", "terms", "personal-data", "metadata", *IMAGE_CHECKS)
"""What `publish-check` checks in what is about to be published."""

CHECKS = tuple(dict.fromkeys((*SCAN_CHECKS, *PUBLISH_CHECKS)))
"""Every check this version has, in the order they are shown."""

SEVERITIES = ("critical", "high", "medium", "low")
"""The four severities, most serious first."""

OUTCOMES = ("done", "nothing")
"""What an exit code may mean: the tool finished, or it had nothing to look at. Any other code: it did not finish."""

FORMATS = ("sarif", "betterleaks", "ferret", "trivy")
"""The report formats: SARIF, and those `reports` converts to it."""

PLACEHOLDERS = {
    "tool",
    "target",
    "repo",
    "report",
    "files",
    "data",
    "empty",
    "scratch",
    "key",
    "terms",
    "commits",
    "rules",
}
"""What a command may ask to be filled in."""

_SHA = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Asset:
    """One pinned download."""

    url: str
    sha256: str
    member: str | None = None  # the program's path in the archive; None when the download is the program

    @property
    def file(self) -> str:
        """The download's own file name."""
        return self.url.rsplit("/", 1)[-1]


@dataclass(frozen=True)
class Data:
    """A public list a tool reads from this machine, downloaded whole."""

    name: str
    url: str
    path: str
    max_age_hours: int
    lists: dict[str, list[str]]  # list name -> the file patterns that need it
    registry: bool = False  # `url` is a list's manifest in a container registry, which names its one part by checksum
    tags: dict[str, int] = field(default_factory=dict)  # in a registry, the version of each list this tool reads


@dataclass(frozen=True)
class Tool:
    """One tool, as its definition describes it."""

    name: str
    summary: str
    home: str
    licence: str
    checks: tuple[str, ...]
    version: str
    assets: dict[str, Asset]  # system -> its program
    run: dict[str, list[str]]  # check -> its command
    exit: dict[int, str]
    report: dict[str, str]
    severity: dict[str, Any]
    history: list[str] | None = None
    commits: list[str] | None = None  # as `history`, for the commits a file lists
    contents: list[str] | None = None  # writes the list of what an image holds (SBOM)
    released: list[str] | None = None  # checks such a list again, in place of the image
    text: list[str] | None = None  # prints the text of documents, for the tools that cannot open them
    files: dict[str, Asset] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    package: str | None = None
    vague: list[str] = field(default_factory=list)  # rules that match any word beside a likely name, not a known shape
    data: Data | None = None
    timeout: int = 900


def system() -> str:
    """This machine, as the definitions name it: `darwin-arm64`, `linux-amd64`, …"""
    machine = platform.machine().lower()
    return f"{platform.system().lower()}-{ {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(machine, machine) }"


def _asset(raw: dict[str, str], where: str) -> Asset:
    """A pinned download, refused without https and a full SHA-256."""
    asset = Asset(raw["url"], raw["sha256"], raw.get("member"))
    if not asset.url.startswith("https://") or not _SHA.fullmatch(asset.sha256):
        raise SecurityError(f"{where}: a download needs an https address and a SHA-256")
    return asset


def parse(text: str) -> Tool:
    """The definition in `text`, refused when it leaves a part of the interface unanswered."""
    raw = yaml.safe_load(text)
    name = raw.get("tool", "?") if isinstance(raw, dict) else "?"
    try:
        tool = Tool(
            name=raw["tool"],
            summary=raw["summary"],
            home=raw["home"],
            licence=raw["licence"],
            checks=tuple(raw["checks"]),
            version=raw["version"],
            assets={k: _asset(v, f"{name} {k}") for k, v in raw["assets"].items()},
            run=raw["run"] if isinstance(raw["run"], dict) else {c: raw["run"] for c in raw["checks"]},  # noqa: C420
            history=raw.get("history"),
            commits=raw.get("commits"),
            contents=raw.get("contents"),
            released=raw.get("released"),
            text=raw.get("text"),
            exit=raw["exit"],
            report=raw["report"],
            severity=raw["severity"],
            files={k: _asset(v, f"{name} {k}") for k, v in raw.get("files", {}).items()},
            env=raw.get("env", {}),
            package=raw.get("package"),
            vague=raw.get("vague", []),
            data=Data(**raw["data"]) if "data" in raw else None,
            timeout=raw.get("timeout", 900),
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise SecurityError(f"the definition of {name} is incomplete: {exc}") from None
    problems = [f"unknown check {c}" for c in tool.checks if c not in CHECKS]
    problems += [f"no command for {c}" for c in tool.checks if not tool.run.get(c)]
    problems += [f"unknown outcome {o}" for o in tool.exit.values() if o not in OUTCOMES]
    if tool.report.get("format") not in FORMATS or tool.report.get("from") not in ("stdout", "file"):
        problems.append("its report needs a known `format`, and `from: stdout` or `from: file`")
    words = [*tool.severity.get("map", {}).values(), *tool.severity.get("rules", {}).values()]
    problems += [f"unknown severity {s}" for s in [*words, tool.severity.get("default")] if s not in SEVERITIES]
    commands = [*tool.run.values(), *(c or [] for c in (tool.history, tool.commits, tool.text))]
    commands += [tool.contents or [], tool.released or []]
    for part in [*(p for command in commands for p in command), *tool.env.values()]:
        problems += [f"unknown placeholder {{{p}}}" for p in re.findall(r"\{(\w+)\}", part) if p not in PLACEHOLDERS]
    if problems:
        raise SecurityError(f"the definition of {name} is wrong: {'; '.join(problems)}")
    return tool


def load() -> dict[str, Tool]:
    """Every tool this program knows, by name."""
    folder = resources.files(__package__) / "tools"
    tools = [parse(f.read_text(encoding="utf-8")) for f in folder.iterdir() if f.name.endswith(".yaml")]
    return {t.name: t for t in sorted(tools, key=lambda t: (CHECKS.index(t.checks[0]), t.name))}
