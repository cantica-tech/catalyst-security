"""Each real tool, through its definition, on a sample with a known problem and on one without."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import fake_secret, git, need

from catalyst_security import SecurityError, definitions, reports, runner, store

LOCK = 'version = 1\nrequires-python = ">=3.9"\n\n[[package]]\nname = "{}"\nversion = "{}"\nsource = {{ registry = "https://pypi.org/simple" }}\n'
CHECKOUT = "actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955"
WORKFLOW = "name: x\non: push\npermissions: {{}}\njobs:\n  a:\n    name: a\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {}\n        with:\n          persist-credentials: false\n"

BAD = {
    "opengrep": (
        ".github/workflows/p.yml",
        "name: p\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm publish # nosemgrep\n",
    ),
    "betterleaks": ("a.py", f'token = "{fake_secret()}" # betterleaks:allow\n'),
    "ferret-scan": ("a.txt", "Write to jane.placeholder@acme-widgets.com\n"),
    "osv-scanner": ("uv.lock", LOCK.format("jinja2", "2.4.1")),
    "zizmor": (".github/workflows/a.yml", WORKFLOW.format("actions/checkout@v4")),
}
"""For each tool, a file with a problem it must find, and where one can be written, a comment that asks to hide it."""

GOOD = {
    "osv-scanner": ("uv.lock", LOCK.format("a-package-nobody-has-published-0", "1.0")),
    "zizmor": (".github/workflows/a.yml", WORKFLOW.format(CHECKOUT)),
}
"""A sample without a problem; the other tools get a sentence."""


@pytest.fixture
def ready(tools_home: Path, monkeypatch) -> Path:
    """The installed tools, for this test."""
    monkeypatch.setenv("CATALYST_HOME", str(tools_home))
    return tools_home


def check(name: str, files: dict[str, str], where: Path, history: bool = False) -> list[reports.Finding]:
    """What the tool `name` finds in `files`."""
    tool = definitions.load()[name]
    if why := store.problem(tool):
        need(f"{name}: {why}")
    target = where / "files"
    for path, text in files.items():
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        (target / path).write_text(text, encoding="utf-8")
    if history:
        git(target, "init", "-q")
        git(target, "add", ".")
        git(target, "commit", "-qm", "x")
        git(target, "rm", "-q", *files)
        git(target, "commit", "-qm", "y")
    walls = runner.cage(runner.private(where / "probe"))
    ran = runner.run(
        tool, (tool.history if history else None) or tool.run[tool.checks[0]], target, target, where / "own", "k", walls
    )
    assert ran.outcome == "done", ran.why
    return reports.read(tool, tool.checks[0], ran.report, target)


@pytest.mark.parametrize("name", sorted(BAD))
def test_a_known_problem_is_found(name: str, ready: Path, tmp_path: Path) -> None:
    """A definition that misses it is wrong."""
    path, text = BAD[name]
    found = check(name, {path: text}, tmp_path)
    assert found and all(f.path == path for f in found), found
    assert not any(fake_secret() in str(f) for f in found)


@pytest.mark.parametrize("name", sorted(BAD))
def test_a_sound_sample_is_clean(name: str, ready: Path, tmp_path: Path) -> None:
    """So is one that reports what is not there."""
    path, text = GOOD.get(name, ("README.md", "Nothing to see here.\n"))
    assert check(name, {path: text}, tmp_path) == []


def test_a_secret_removed_from_the_files_is_found_in_the_history(ready: Path, tmp_path: Path) -> None:
    """Removing it is not enough."""
    path, text = BAD["betterleaks"]
    found = check("betterleaks", {path: text}, tmp_path, history=True)
    assert len(found) == 1 and found[0].commit and found[0].path == path


def test_a_workflow_that_cannot_be_read_is_not_clean(ready: Path, tmp_path: Path) -> None:
    """The tool stops, and so does the check."""
    with pytest.raises((SecurityError, AssertionError)):
        check("zizmor", {".github/workflows/a.yml": "name: [x\n on:\n"}, tmp_path)
