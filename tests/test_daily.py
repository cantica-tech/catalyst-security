"""A pull request judged for what it brings, and the daily check of the project and of what was released."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest
from conftest import Deployment, fake_secret, git
from test_images import OLD, layer, oci, parts_of

from catalyst_security import SecurityError, released, settings, snapshot
from catalyst_security.reports import Finding

FLOW = "name: {}\non: push\npermissions: {{}}\njobs:\n  a:\n    name: a\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-node@v4\n"
"""A workflow with one flaw that blocks: an action named by its tag."""


def at(where: Path, name: str = "HEAD") -> str:
    """A commit's full ID."""
    return subprocess.run(
        ["git", "rev-parse", name], cwd=where, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(where: Path, files: dict[str, str | None], message: str = "x") -> str:
    """Write, or delete, files and commit them."""
    for name, text in files.items():
        path = where / name
        if text is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        git(where, "add", "-A", "--", name)
    git(where, "commit", "-qm", message)
    return at(where)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository with one commit."""
    where = tmp_path / "repo"
    where.mkdir()
    git(where, "init", "-q", "-b", "main")
    commit(
        where,
        {"a.txt": "a\r\nb\n", "sub/b.txt": "b", ".gitattributes": "sub/b.txt export-ignore\na.txt text eol=crlf\n"},
    )
    return where


# --- a commit's files ------------------------------------------------------------------
def test_a_commit_is_read_as_it_is(repo: Path, tmp_path: Path) -> None:
    """Byte for byte, whatever the folder holds now, and nothing left out because an attribute asks for it."""
    (repo / "a.txt").write_text("changed")
    (repo / "new.txt").write_text("new")
    snap = snapshot.tree(repo, at(repo), tmp_path / "copy")
    assert sorted(snap.files) == [".gitattributes", "a.txt", "sub/b.txt"] and not snap.unread
    stored = subprocess.run(["git", "show", "HEAD:a.txt"], cwd=repo, check=True, capture_output=True).stdout
    assert (tmp_path / "copy/a.txt").read_bytes() == stored


@pytest.mark.skipif(os.name == "nt", reason="links need a right on Windows")
def test_a_commit_s_links_are_not_followed(repo: Path, tmp_path: Path) -> None:
    """They are counted, like in a scan."""
    (repo / "link").symlink_to("/etc/hosts")
    git(repo, "add", "link")
    git(repo, "commit", "-qm", "l")
    snap = snapshot.tree(repo, at(repo), tmp_path / "copy")
    assert "link" not in snap.files and "1 symbolic link not followed" in snap.notes


def test_where_a_pull_request_starts(repo: Path) -> None:
    """The commit both have in common, not the main branch's last one; a mistyped range is refused, never read as an
    option or as nothing."""
    start = at(repo)
    git(repo, "checkout", "-qb", "topic")
    last = commit(repo, {"c.txt": "c"})
    git(repo, "checkout", "-q", "main")
    commit(repo, {"d.txt": "d"})
    assert snapshot.branch_point(repo, "main..topic") == (start, last)
    for bad in ("main", "main..", "..topic", "main...topic", "main..nowhere", "--all..topic", None):
        with pytest.raises(SecurityError):
            snapshot.branch_point(repo, bad)


def test_the_history_is_copied_however_git_keeps_it(repo: Path, tmp_path: Path, monkeypatch) -> None:
    """From a linked worktree on a commit no branch holds, with a pack `git maintenance` named, inside a git hook; and
    the project's own repository is not written to."""
    first = at(repo)
    git(repo, "config", "maintenance.auto", "false")  # after a commit it would write there in the background
    git(repo, "config", "gc.auto", "0")
    git(repo, "gc", "-q")
    for part in list((repo / ".git/objects/pack").glob("pack-*")):
        part.rename(part.with_name(part.name.replace("pack-", "loose-", 1)))
    linked = tmp_path / "linked"
    git(repo, "worktree", "add", "-q", "--detach", str(linked))
    head = commit(linked, {"c.txt": "c"})
    git(linked, "checkout", "-q", "--detach", first)
    git(linked, "commit", "-q", "--allow-empty", "-m", "now")
    monkeypatch.setenv("GIT_DIR", str(repo / ".git/worktrees/linked"))
    before = sorted(p.as_posix() for p in (repo / ".git").rglob("*"))
    copy = tmp_path / "copy"
    copy.mkdir()
    assert snapshot.history(linked, copy, head) is None
    assert sorted(p.as_posix() for p in (repo / ".git").rglob("*")) == before
    monkeypatch.delenv("GIT_DIR")
    for wanted in (first, head, at(linked)):
        assert snapshot.git(copy, "cat-file", "-e", wanted) is not None
    assert not list((copy / "objects/pack").glob("loose-*"))
    other = tmp_path / "other"
    other.mkdir()
    assert snapshot.history(linked, other, "0" * 40) == "git could not copy it"


def test_an_unfixed_flaw_of_a_package_is_listed_not_blocking() -> None:
    """Where the tool says what is fixed; where it does not, a serious flaw blocks."""
    rules = settings.Settings({})
    f = Finding("image-packages", {"CVE-1": "critical", "CVE-2": "low"}, "p", "t", {"x"}, package="p", fixed={"CVE-2"})
    assert not rules.blocks_any(f, f.rules)
    f.fixed = {"CVE-1"}
    assert rules.blocks_any(f, f.rules)
    f.fixed = None
    assert rules.blocks_any(f, f.rules)


@pytest.mark.parametrize("name", ["../x", "", ".", "a/b", "-x", "1.0."])
def test_a_release_is_never_a_path(name: str, tmp_path: Path, monkeypatch) -> None:
    """Its name becomes a folder's."""
    monkeypatch.setenv("CATALYST_CRITERION", str(tmp_path))
    with pytest.raises(SecurityError):
        released.keep("SCAN-1", name, [], None)
    assert not list(tmp_path.iterdir())


# --- the commands ------------------------------------------------------------------------
@pytest.fixture(scope="module")
def ready(deployment: Deployment, tools_home: Path) -> Deployment:
    """The deployment with the tools, and a project with one old flaw nobody recorded."""
    here = deployment.home / "security"
    if not here.exists():
        here.symlink_to(tools_home / "security", target_is_directory=True)
    commit(deployment.project, {".github/workflows/old.yml": FLOW.format("old"), "readme.txt": "Hello\n"})
    return deployment


def ran(d: Deployment, *args: str, code: int) -> dict:
    """A command's JSON, with the exit code it must have."""
    done = d.run("security", *args, "--json")
    assert done.returncode == code, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_pull_request_answers_for_what_it_brings(ready: Deployment) -> None:
    """A sound one passes beside an old flaw; one that brings a flaw, or a secret it removes again, does not. What is in
    the folder and not committed is not part of it."""
    where = ready.project
    start = at(where)
    main = subprocess.run(["git", "branch", "--show-current"], cwd=where, check=True, capture_output=True, text=True).stdout.strip()  # fmt: skip
    git(where, "checkout", "-qb", "topic")
    sound = commit(
        where, {"readme.txt": "Hello again\n", ".github/workflows/old.yml": "# a line above\n" + FLOW.format("old")}
    )
    (where / "loose.py").write_text(f'token = "{fake_secret(3)}"\n')
    try:
        result = ran(ready, "gate", f"{start}..{sound}", code=0)
        assert result["complete"] and (result["from"], result["to"]) == (start, sound)
        assert {f["state"] for f in result["findings"]} == {"there before"}
        assert "Nothing blocks" in ready.run("security", "gate", f"{start}..{sound}").stdout
        commit(where, {"b.py": f'token = "{fake_secret(4)}"\n'})
        last = commit(where, {"b.py": None, ".github/workflows/new.yml": FLOW.format("new")})
        result = ran(ready, "gate", f"{start}..{last}", code=2)
        stopped = {(f["check"], f["place"].split(" in commit")[0]) for f in result["findings"] if f["blocks"]}
        assert ("secrets", "b.py:1") in stopped and {c for c, _p in stopped} == {"secrets", "workflows"}
        assert {p.split(":")[0] for c, p in stopped if c == "workflows"} == {".github/workflows/new.yml"}
        log = ready.run("security", "gate", f"{start}..{last}", CI="true")
        assert log.returncode == 2 and "new.yml" not in log.stdout and "b.py" not in log.stdout
        assert f"catalyst security gate {start[:12]}..{last[:12]}" in log.stdout
    finally:
        (where / "loose.py").unlink()
        git(where, "checkout", "-q", main)
        git(where, "branch", "-qD", "topic")  # the daily check reads every branch, and would find its secret


def test_the_daily_check_says_what_changed_and_what_is_late(ready: Deployment) -> None:
    """New the first day, known the second, late after its date; and closed once it is gone."""
    first = ran(ready, "watch", code=2)
    assert first["complete"] and {f["state"] for f in first["findings"]} == {"new"}
    ran(ready, "watch", "--record", code=2)
    second = ran(ready, "watch", code=0)
    assert {f["state"] for f in second["findings"]} == {"open"} and second["overdue"] == []
    assert "Already known: " in ready.ok("security", "watch")
    find = second["findings"][0]["record"]
    past = (date.today() - timedelta(days=1)).isoformat()
    ready.ok("edit", find, "--field", f"Due={past}", "--intent", "a date gone by, for the test", "--tier", "finding")
    assert ran(ready, "watch", code=0)["overdue"] == [find]
    commit(ready.project, {".github/workflows/old.yml": None})
    ran(ready, "watch", "--record", code=0)
    states = {r["status"] for r in json.loads(ready.ok("security", "findings", "--all", "--json"))}
    assert states == {"Fixed"}


def test_a_released_image_is_checked_until_it_is_no_longer_supported(ready: Deployment) -> None:
    """From the list kept when it was published; a release something stops is not kept."""
    target = json.loads(ready.ok("list", "SCAN", "--json"))[0]["id"]
    image = ready.project / "app.tar"
    old, top = parts_of([layer(OLD)])
    image.write_bytes(oci(old, [top]))
    to = ("--target", target, "--release", "1.0")
    stopped = ready.run("security", "publish-check", "app.tar", *to)
    assert stopped.returncode == 2 and "not kept: something stops it" in stopped.stdout
    # an internal audience takes it as it is
    ready.ok("edit", target, "--field", "Audience=Internal", "--intent", "internal, for the test", "--tier", "target")
    kept = ready.run("security", "publish-check", "app.tar", *to)
    assert kept.returncode == 0 and "Release 1.0 is kept" in kept.stdout, kept.stdout + kept.stderr
    image.unlink()
    again = ready.run("security", "released")
    assert f"{target}  1.0  linux-amd64" in again.stdout

    ran(ready, "watch", "--record", code=2)
    found = [f for f in ran(ready, "watch", code=0)["findings"] if f["check"] == "image-packages"]
    assert found and all(f["place"].endswith("in release 1.0") and f["state"] == "open" for f in found)
    assert any("no longer gets security fixes" in f["title"] for f in found)

    end = ("security", "released", "--end", "1.0", "--reason", "nobody runs it any more, for the test")
    assert ready.run(*end).returncode == 3
    ready.ok(*end, "--yes")
    assert "0 releases" in ready.ok("security", "released") and ready.run(*end, "--yes").returncode == 1
    assert "0 error(s)" in ready.ok("check")
