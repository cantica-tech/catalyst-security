"""The module on a real kernel, and a finding's whole life there: found, recorded, decided on, fixed, back again."""

from __future__ import annotations

import json
import os
from datetime import date, timedelta
from pathlib import Path

import pytest
from conftest import ROOT, Deployment, fake_secret, git


def test_it_installs_checks_and_passes_the_role_audit(deployment: Deployment) -> None:
    """With its settings in the criterion and nothing of its own in the project."""
    assert (deployment.criterion / "security/security.yaml").read_text().startswith("# What")
    assert "0 error(s)" in deployment.ok("check")
    deployment.ok("module", "audit", str(ROOT), "--kernel", os.environ["CATALYST_KERNEL"])


def test_wrong_words_never_exit_as_blocking(deployment: Deployment) -> None:
    """Exit code 2 means findings block, so a mistyped command is 1."""
    assert deployment.run("security", "scna").returncode == 1
    assert deployment.run("security", "scan", "nowhere").returncode == 1


def test_a_half_done_triage_is_finished_by_repeating_it(deployment: Deployment) -> None:
    """On the real kernel: one finding is decided, the next has only its decision's text, the last has nothing."""
    target = json.loads(deployment.ok("list", "SCAN", "--json"))[0]["id"]
    fields = {"Target": target, "Check": "Code", "Severity": "Low", "Tool": "t", "Rule": "r", "Place": "a.py:1"}
    ids = []
    for n in range(3):
        given = {**fields, "Fingerprint": f"half-done-{n}", "First seen": date.today().isoformat()}
        said = deployment.ok(
            "new", "FIND", "--title", f"Made up {n}", *(f"--field={k}={v}" for k, v in given.items()),
            "--command", "/security-scan", "--tier", "finding", "--json",
        )  # fmt: skip
        ids.append(json.loads(said)["id"])
    reason = "made up, for this test"
    how = ("--false-positive", "--reason", reason, "--yes")
    deployment.ok("security", "triage", ids[0], *how)
    text = f"--section=Decision=False positive on {date.today()}: {reason}"
    deployment.ok("edit", ids[1], text, "--command", "/security-triage", "--tier", "finding")
    said = deployment.ok("security", "triage", *ids, *how)
    assert f"{ids[0]} is already False positive" in said
    rows = {r["id"]: r["Status"] for r in json.loads(deployment.ok("list", "FIND", "--json"))}
    assert [rows[i] for i in ids] == ["False positive"] * 3
    assert "0 error(s)" in deployment.ok("check")


def scan(d: Deployment, *args: str, code: int = 0) -> dict:
    """A scan's JSON, with the exit code it must have."""
    done = d.run("security", "scan", "--json", *args)
    assert done.returncode == code, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def life(deployment: Deployment, tools_home: Path) -> Deployment:
    """The deployment with the tools, and one secret committed."""
    (deployment.home / "security").symlink_to(tools_home / "security", target_is_directory=True)
    (deployment.project / "a.py").write_text(f'token = "{fake_secret()}"\n')
    git(deployment.project, "add", "a.py")
    git(deployment.project, "commit", "-qm", "a")
    return deployment


def test_a_finding_lives_and_ends(life: Deployment) -> None:
    """Found, recorded once, accepted by a person, still quiet; a second secret is not covered."""
    first = scan(life, code=2)
    assert first["complete"], first["not_checked"]
    assert [(f["state"], f["place"]) for f in first["findings"]] == [("new", "a.py:1")]
    scan(life, "--record", code=2)
    recorded = scan(life, "--record", code=2)["findings"]
    assert [f["state"] for f in recorded] == ["open"]
    assert fake_secret() not in "".join(p.read_text() for p in (life.criterion / "findings").rglob("*.md"))
    find = recorded[0]["record"]

    late = (date.today() + timedelta(days=91)).isoformat()
    refused = life.run("security", "triage", find, "--accept", "--until", late, "--reason", "too long, for this test", "--yes")  # fmt: skip
    assert refused.returncode == 1 and "too long" in refused.stderr + refused.stdout
    until = (date.today() + timedelta(days=30)).isoformat()
    accept = ("security", "triage", find, "--accept", "--until", until, "--reason", "a made-up key, for this test")
    assert life.run(*accept).returncode == 3 and scan(life, code=2)
    life.ok(*accept, "--yes")
    assert "Accepted" in life.ok("security", "findings")
    assert [f["state"] for f in scan(life)["findings"]] == ["accepted"]

    (life.project / "a.py").write_text(f'other = "{fake_secret(8)}"\n\ntoken = "{fake_secret()}"\n')
    git(life.project, "commit", "-qam", "b")
    after = scan(life, code=2)["findings"]
    assert {(f["place"], f["state"], f["blocks"]) for f in after} == {
        ("a.py:1", "new", True),
        ("a.py:3", "accepted", False),
    }
    assert "0 error(s)" in life.ok("check")


def test_a_finding_that_is_gone_is_closed_and_comes_back_open(life: Deployment) -> None:
    """Only a complete scan of the whole project closes one; the same problem later reopens its record."""
    flow = life.project / ".github/workflows/a.yml"
    flow.parent.mkdir(parents=True)
    text = "name: x\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-node@v4\n"
    flow.write_text(text)

    def states() -> dict[str, str]:
        """The workflow findings' records and states."""
        rows = json.loads(life.ok("security", "findings", "--all", "--json"))
        return {r["id"]: r["status"] for r in rows if r["check"] == "workflows"}

    scan(life, "--record", code=2)
    before = states()
    assert before and set(before.values()) == {"Open"}
    flow.unlink()
    scan(life, "a.py", "--record", code=2)
    assert states() == before  # one path says nothing about the rest
    scan(life, "--record", code=2)
    assert set(states().values()) == {"Fixed"}
    flow.write_text(text)
    back = scan(life, "--record", code=2)["findings"]
    assert {f["state"] for f in back if f["check"] == "workflows"} == {"back"}
    assert states() == before
    flow.unlink()
    scan(life, "--record", code=2)


def test_a_list_it_cannot_check_or_a_black_tool_makes_the_scan_incomplete(life: Deployment) -> None:
    """Rather than clean; and a build log shows counts, not places."""
    lists = life.criterion / "security/lists.yaml"
    before = lists.read_text()
    try:
        lists.write_text(
            before.replace("packages: {}", "packages: {black: [x]}").replace("tools: {}", "tools: {black: [zizmor]}")
        )
        result = scan(life, code=2)
        assert not result["complete"] and len(result["not_checked"]) == 2
        shown = life.run("security", "scan", CI="true")
        assert "a.py" not in shown.stdout and "critical" in shown.stdout and "NOT CHECKED: workflows" in shown.stdout
    finally:
        lists.write_text(before)
