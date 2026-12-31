"""The program's own judgement, with stand-in tools: what makes a scan incomplete, what is one finding, what blocks."""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path

import pytest
from conftest import git

from catalyst_security import SecurityError, cli, definitions, records, reports, runner, settings, snapshot, store
from catalyst_security.records import Record
from catalyst_security.reports import Finding

TODAY = date(2026, 12, 30)
NO_CAGE = runner.Cage("", lambda _own: [])


def sarif(*results: dict, **run: object) -> bytes:
    """A SARIF report of `results`."""
    return json.dumps(
        {"version": "2.1.0", "runs": [{"tool": {"driver": {}}, "results": list(results), **run}]}
    ).encode()


def result(rule: str, path: str, line: int = 1, text: str = "bad", **more: object) -> dict:
    """One SARIF result."""
    spot = {"artifactLocation": {"uri": path}, "region": {"startLine": line}}
    return {"ruleId": rule, "message": {"text": text}, "locations": [{"physicalLocation": spot}], **more}


def ferret(kind: str, path: str, text: str = "[HIDDEN]", confidence: str = "HIGH") -> bytes:
    """A Ferret Scan report of one result, `kind` being `<check>:<type>`."""
    validator, _colon, of = kind.partition(":")
    one = {"filename": path, "line_number": 1, "validator": validator, "type": of, "text": text}
    return json.dumps({"results": [{**one, "confidence_level": confidence}]}).encode()


def tool(name: str) -> definitions.Tool:
    """A definition the program ships."""
    return definitions.load()[name]


def recorded(f: Finding, status: str = "Open", until: date | None = None, **more: object) -> Record:
    """The record of `f`, as a scan would have written it."""
    r = Record(
        "FIND-1", f.title, status, f.check, f.severity, set(f.rules), f.path, set(f.marks), set(f.past), None, until
    )
    return replace(r, **more)


# --- a run that did not finish ---------------------------------------------------
@pytest.mark.parametrize(
    ("code", "outcome"),
    [("sys.exit(0)", "done"), ("sys.exit(3)", "nothing"), ("sys.exit(9)", "failed"), ("time.sleep(30)", "failed")],
)
def test_only_a_listed_exit_code_is_a_result(tmp_path: Path, monkeypatch, code: str, outcome: str) -> None:
    """An exit code the definition does not list, or no exit at all, is a failure."""
    monkeypatch.setattr(store, "program", lambda _t: Path(sys.executable))
    stand_in = replace(
        tool("zizmor"),
        run={"workflows": ["{tool}", "-c", f"import sys, time; {code}"]},
        timeout=2 if "sleep" in code else 60,
    )
    ran = runner.run(stand_in, stand_in.run["workflows"], tmp_path, tmp_path, tmp_path / "own", "k", NO_CAGE)
    assert ran.outcome == outcome


def test_a_tool_gets_no_token_and_a_secret_scanner_is_not_quoted(tmp_path: Path, monkeypatch) -> None:
    """A tool's environment has none of the user's variables; what a failing secret scanner said is left out."""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setattr(store, "program", lambda _t: Path(sys.executable))
    say = "import os, sys; print('SECRET', os.environ.get('GITHUB_TOKEN'), file=sys.stderr); sys.exit(9)"
    quiet = runner.run(tool("betterleaks"), ["{tool}", "-c", say], tmp_path, tmp_path, tmp_path / "a", "k", NO_CAGE)
    loud = runner.run(tool("zizmor"), ["{tool}", "-c", say], tmp_path, tmp_path, tmp_path / "b", "k", NO_CAGE)
    assert "SECRET" not in quiet.why and "SECRET None" in loud.why


def test_a_tool_is_cut_off_from_the_network_or_the_scan_says_so(tmp_path: Path) -> None:
    """Where the system can do it, a connection fails even to this machine."""
    import socket
    import subprocess

    walls = runner.cage(runner.private(tmp_path / "own"))
    if not walls.how:
        pytest.skip("this system cannot, and a scan notes it")
    with socket.create_server(("127.0.0.1", 0)) as server:
        dial = f"import socket; socket.create_connection(('127.0.0.1', {server.getsockname()[1]}), 5)"
        assert subprocess.run([sys.executable, "-c", dial], capture_output=True, check=False).returncode == 0
        assert subprocess.run(
            [*walls.wrap(tmp_path / "own"), sys.executable, "-c", dial], capture_output=True, check=False
        ).returncode


@pytest.mark.parametrize(
    "report",
    [
        b"", b"[]", b'{"version": "2.1.0", "runs": []}', b'{"version": "2.1.0", "runs": [{"tool": {}}]}',
        sarif(invocations=[{"executionSuccessful": False}]),
        sarif(invocations=[{"executionSuccessful": True, "toolExecutionNotifications": [{"level": "error"}]}]),
        sarif({"ruleId": "x", "message": {"text": "no place"}}),
        sarif(result("x", "file:///etc/hosts")),
        sarif(result("x", "../up")),
    ],
)  # fmt: skip
def test_a_report_that_is_broken_or_says_it_failed_is_not_clean(tmp_path: Path, report: bytes) -> None:
    """An empty, partial or failed report is an error, never `no findings`."""
    with pytest.raises(SecurityError):
        reports.read(tool("zizmor"), "workflows", report, tmp_path)


def test_a_secret_scan_that_stopped_early_is_not_clean(tmp_path: Path) -> None:
    """Betterleaks once read part of a history and reported nothing: its own state is checked."""
    report = json.dumps({"scan": {"state": "partial"}, "findings": []}).encode()
    with pytest.raises(SecurityError, match="did not finish"):
        reports.read(tool("betterleaks"), "secrets", report, tmp_path)


# --- one problem, one finding -----------------------------------------------------
def leak(path: str, line: int, value: str, commit: str = "") -> dict:
    """One Betterleaks result."""
    return {
        "rule_id": "key", "description": "d", "confidence": "high", "location": {"path": path, "start_line": line},
        "match": {"fingerprint": value, "full": "REDACTED"}, "attributes": {"git.sha": commit} if commit else {},
    }  # fmt: skip


def leaks(tmp_path: Path, *found: dict) -> list[Finding]:
    """Those results as merged findings."""
    report = json.dumps({"scan": {"state": "complete"}, "findings": list(found)}).encode()
    out = reports.read(tool("betterleaks"), "secrets", report, tmp_path)
    reports.mark(out, tmp_path)
    return reports.merge(out)


def test_a_secret_in_the_files_and_in_the_history_is_one_finding(tmp_path: Path) -> None:
    """The same value, file and rule is one finding; another value in the same file is another."""
    found = leaks(
        tmp_path, leak("a", 1, "v1"), leak("a", 1, "v1", "c1"), leak("a", 1, "v1", "c2"), leak("a", 9, "v2", "c3")
    )
    assert [(f.place, len(f.past)) for f in found] == [("a:1", 2), ("a:9 in commit c3", 1)]


def test_nothing_kept_about_a_secret_comes_from_its_value(tmp_path: Path) -> None:
    """Two different secrets at one place and rule leave the same marks."""
    one, two = (leaks(tmp_path, leak("a", 1, v))[0] for v in ("v1", "v2"))
    assert one.marks == two.marks and "v1" not in one.title + one.place


def test_two_tools_on_one_secret_are_one_finding(tmp_path: Path) -> None:
    """The same file and line, reported by another tool."""
    first = reports.read(
        tool("betterleaks"),
        "secrets",
        json.dumps({"scan": {"state": "complete"}, "findings": [leak("a", 1, "v")]}).encode(),
        tmp_path,
    )
    second = reports.read(tool("ferret-scan"), "secrets", ferret("secrets:TOKEN", "a"), tmp_path)
    reports.mark(both := first + second, tmp_path)
    merged = reports.merge(both)
    assert len(merged) == 1 and merged[0].tools == {"betterleaks", "ferret-scan"}


def advisory(rule: str, score: str, **more: object) -> tuple[dict, dict]:
    """An OSV-Scanner result and its rule."""
    text = f"Package '@a/lib@1.0' is vulnerable to '{rule}' (also known as 'x')."
    return result(rule, "ui/package-lock.json", 0, text), {
        "id": rule,
        "properties": {"security-severity": score},
        **more,
    }


def dependency(*advisories: tuple[dict, dict]) -> Finding:
    """The one finding these advisories make."""
    report = sarif(*[r for r, _ in advisories], tool={"driver": {"rules": [k for _, k in advisories]}})
    found = reports.read(tool("osv-scanner"), "dependencies", report, Path("/nowhere"))
    assert len(found) == 1
    return found[0]


def test_a_dependency_is_one_finding_as_serious_as_its_worst_advisory() -> None:
    """Scores become words; a malicious package has no score and is critical."""
    f = dependency(advisory("CVE-1", "5.0"), advisory("CVE-2", "9.8"))
    assert (f.severity, f.package, set(f.rules)) == ("critical", "@a/lib", {"CVE-1", "CVE-2"})
    assert (
        dependency(advisory("CVE-1", "5.0")).severity == "medium"
        and dependency(advisory("MAL-1", "")).severity == "critical"
    )


def test_a_dependency_message_the_definition_does_not_know_is_not_clean() -> None:
    """When a tool changes its wording, the scan stops rather than losing the package's name."""
    with pytest.raises(SecurityError, match="does not know"):
        reports.read(
            tool("osv-scanner"), "dependencies", sarif(result("CVE-1", "l", 1, "new wording")), Path("/nowhere")
        )


def test_a_finding_is_recognized_after_its_line_moves(tmp_path: Path) -> None:
    """A code finding is known by its line's text, not its number."""
    marks = []
    for before in ("", "\n\n"):
        (tmp_path / "a.yml").write_text(f"{before}uses: x@v1\n")
        found = reports.read(tool("zizmor"), "workflows", sarif(result("r", "a.yml", len(before) + 1)), tmp_path)
        reports.mark(found, tmp_path)
        marks.append(found[0].marks)
    assert marks[0] == marks[1]


# --- what blocks -----------------------------------------------------------------
RULES = settings.Settings(use={}, due={"critical": 7, "high": 30})


def judged(f: Finding, *known: Record, history: bool = False, rules: settings.Settings = RULES) -> records.Match:
    """How one finding is judged against the records."""
    return records.compare([f], list(known), rules, history, TODAY)[0]


def test_new_and_serious_blocks_and_recorded_does_not() -> None:
    """`block.new: high`: a new high blocks, a new medium does not, a recorded one is listed."""
    high = Finding("code", {"r": "high"}, "a", "t", {"x"}, marks={"m"})
    assert judged(high).blocks and not judged(replace(high, rules={"r": "medium"})).blocks
    assert not judged(high, recorded(high)).blocks
    assert not judged(high, rules=replace(RULES, new="never")).blocks


def test_a_secret_blocks_until_a_person_decides() -> None:
    """Recording it is not a decision; accepting it is, until its date."""
    f = Finding("secrets", {"key": "critical"}, "a", "t", {"x"}, marks={"m"})
    assert judged(f, recorded(f)).blocks
    assert not judged(f, recorded(f, "Accepted", TODAY)).blocks and not judged(f, recorded(f, "False positive")).blocks
    assert judged(f, recorded(f, "Accepted", TODAY - timedelta(days=1))).blocks


def test_a_fixed_problem_that_comes_back_blocks_again() -> None:
    """A closed record does not cover it."""
    f = Finding("code", {"r": "high"}, "a", "t", {"x"}, marks={"m"})
    assert judged(f, recorded(f, "Fixed")).blocks


def test_a_decision_does_not_cover_a_later_advisory_but_knows_its_other_names() -> None:
    """A new advisory reopens the question; the same one under a second name does not."""
    before = dependency(advisory("GHSA-1", "9.8"))
    accepted = recorded(before, "Accepted", TODAY + timedelta(days=9))
    more = judged(dependency(advisory("GHSA-1", "9.8"), advisory("CVE-9", "7.5")), accepted)
    assert more.blocks and more.state == "changed" and set(more.fresh) == {"CVE-9"}
    renamed = judged(dependency(advisory("CVE-1", "9.8", deprecatedIds=["CVE-1", "GHSA-1"])), accepted)
    assert not renamed.blocks and not renamed.fresh


@pytest.mark.parametrize(("severity", "days"), [("critical", 90), ("high", 90), ("medium", 365), ("low", 365)])
def test_a_risk_accepted_for_too_long_is_not_accepted(severity: str, days: int) -> None:
    """However the date was written; the day more is for a machine whose clock is on the day before."""
    f = Finding("secrets", {"r": severity}, "a", "t", {"x"}, marks={"m"})
    until = {n: recorded(f, "Accepted", TODAY + timedelta(days=n)) for n in (days, days + 1, days + 2)}
    assert until[days].last_day(TODAY) == TODAY + timedelta(days=days)
    assert [judged(f, r).blocks for r in until.values()] == [False, False, True]


def flaw(rules: dict[str, str], *fixed: str) -> Finding:
    """An image's package with these flaws, some of them fixed in a newer version."""
    f = Finding("image-packages", rules, "p", "", {"trivy"}, package="p", versions={"1"}, fixed=set(fixed), marks={"m"})
    f.name_package()
    return f


class Written:
    """Stands in for catalyst, and keeps what was asked of it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Take the place of `records.catalyst`."""
        self.calls: list[tuple[str, ...]] = []
        monkeypatch.setattr(records, "catalyst", lambda *a: self.calls.append(a) or '{"id": "FIND-1"}')

    def due(self, f: Finding, *known: Record, today: date = TODAY) -> str | None:
        """The due date recording `f` writes; None when it writes none."""
        self.calls.clear()
        match = records.compare([f], list(known), RULES, False, today)[0]
        records.record(match, "SCAN-1", RULES, today, None)
        said = [a.removeprefix("--field=Due=") for c in self.calls for a in c if a.startswith("--field=Due=")]
        return said[0] if said else None


def test_a_flaw_is_due_from_the_day_a_fix_exists(monkeypatch) -> None:
    """None while nobody can fix it; then its days start, once, and a later fix of a worse flaw only shortens them."""
    written, both = Written(monkeypatch), {"C-1": "critical", "H-1": "high"}
    week, month = (TODAY + timedelta(days=n) for n in (7, 30))
    assert written.due(flaw(both)) is None and "no fix" not in str(written.calls)
    assert written.due(flaw(both), recorded(flaw(both))) is None and not written.calls
    assert written.due(flaw(both, "H-1")) == month.isoformat()  # new, and only the high one can be fixed
    assert judged(flaw(both, "H-1"), recorded(flaw(both))).state == "fix available"
    assert written.due(flaw(both, "H-1"), recorded(flaw(both))) == month.isoformat()
    since = recorded(flaw(both), due=month)
    assert written.due(flaw(both, "H-1"), since, today=TODAY + timedelta(days=5)) is None and not written.calls
    assert written.due(flaw(both, "H-1", "C-1"), since) == week.isoformat()


def test_an_ended_decision_leaves_no_date_nobody_can_meet(monkeypatch) -> None:
    """The finding is open again, and due only if it can be fixed."""
    ended = recorded(flaw({"C-1": "critical"}), "Accepted", TODAY - timedelta(days=1), due=TODAY - timedelta(days=1))
    written = Written(monkeypatch)
    assert written.due(flaw({"C-1": "critical"}), ended) == records.NONE_YET
    assert [c[0] for c in written.calls] == ["edit", "status"]
    assert written.calls[-1][:4] == ("status", "set", "FIND-1", "Open")
    assert written.due(flaw({"C-1": "critical"}, "C-1"), ended) == (TODAY + timedelta(days=7)).isoformat()


def test_a_reopening_that_was_interrupted_is_finished_by_the_next_scan(monkeypatch) -> None:
    """Its status comes last, so what is left still reads as closed; but new advisories are never written while the old
    decision holds, because it would then cover them."""
    written, found = Written(monkeypatch), flaw({"C-1": "critical"}, "C-1")
    due = TODAY + timedelta(days=7)
    assert written.due(found, recorded(found, "Fixed", due=TODAY - timedelta(days=9))) == due.isoformat()
    assert [c[0] for c in written.calls] == ["edit", "status"]
    left = recorded(found, "Fixed", due=due)
    left.fields = {"Due": due.isoformat(), "Severity": "Critical", "Tool": "trivy", "Rule": "C-1", "Place": found.place}
    left.fields["Fingerprint"] = "m"
    written.due(found, left)
    assert [c[:4] for c in written.calls] == [("status", "set", "FIND-1", "Open")]

    accepted = recorded(found, "Accepted", TODAY + timedelta(days=30))
    written.due(flaw({"C-1": "critical", "C-2": "critical"}, "C-1"), accepted)
    assert [c[0] for c in written.calls] == ["status", "edit"]


class Kept:
    """Stands in for catalyst with findings in files: like it, it refuses an edit that changes nothing. `stop_after`
    commands that write, it is killed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, criterion: Path, *ids: str) -> None:
        """Take the place of `records.catalyst`, with open findings `ids`."""
        self.rows = {i: {"id": i, "Status": "Open", "Severity": "High", "file": f"{i}.md"} for i in ids}
        self.criterion, self.calls, self.stop_after = criterion, [], 99
        for i in ids:
            (criterion / f"{i}.md").write_text(
                f"# {i}\n\n## Decision\n\nWhy.\n\n## Related\n\nNone.\n", encoding="utf-8"
            )
        monkeypatch.setenv("CATALYST_CRITERION", str(criterion))
        monkeypatch.setattr(records, "catalyst", self)

    def __call__(self, *args: str) -> str:
        """Run one command."""
        if args[0] == "list":
            return json.dumps(list(self.rows.values()))
        if len(self.calls) == self.stop_after:
            raise KeyboardInterrupt
        self.calls.append(args)
        if args[0] == "status":
            self.rows[args[2]]["Status"] = args[3]
            return ""
        row, file = self.rows[args[1]], self.criterion / f"{args[1]}.md"
        before = (dict(row), file.read_text(encoding="utf-8"))
        row.update(a.removeprefix("--field=").split("=", 1) for a in args if a.startswith("--field="))
        said = next(a for a in args if a.startswith("--section=Decision=")).removeprefix("--section=Decision=")
        text = re.sub(r"(?s)(## Decision\n\n).*?(\n\n## )", lambda m: m[1] + said + m[2], before[1])
        file.write_text(text, encoding="utf-8")
        if (row, text) == before:
            raise SecurityError(f"catalyst edit {args[1]}: already reads so: nothing to edit")
        return ""

    def states(self) -> list[str]:
        """Each finding's status."""
        return [r["Status"] for r in self.rows.values()]


@pytest.mark.parametrize("state", ["False positive", "Accepted"])
@pytest.mark.parametrize("stop_after", [1, 2, 3])
def test_a_triage_that_was_interrupted_can_be_repeated(
    tmp_path: Path, monkeypatch, state: str, stop_after: int
) -> None:
    """The same words finish it, wherever it stopped, and write nothing twice."""
    kept = Kept(monkeypatch, tmp_path, "FIND-1", "FIND-2", "FIND-3")
    until = (date.today() + timedelta(days=30)).isoformat()
    how = ["--false-positive"] if state == "False positive" else ["--accept", "--until", until]
    words = ["triage", "FIND-1", "FIND-2", "FIND-3", *how, "--reason", "made up, for this test", "--yes"]
    kept.stop_after = stop_after
    assert cli.main(words) != 0
    assert kept.states() != [state] * 3
    kept.stop_after = 99
    assert cli.main(words) == 0
    assert kept.states() == [state] * 3 and len(kept.calls) == 6
    assert cli.main(words) == 0 and len(kept.calls) == 6


def test_another_decision_on_a_closed_finding_is_still_refused(tmp_path: Path, monkeypatch, capsys) -> None:
    """Only the very decision that was made may be repeated."""
    kept = Kept(monkeypatch, tmp_path, "FIND-1")
    words = ["triage", "FIND-1", "--false-positive", "--yes", "--reason"]
    assert cli.main([*words, "made up, for this test"]) == 0
    assert cli.main([*words, "for quite another reason"]) == 1
    assert "already closed" in capsys.readouterr().err and len(kept.calls) == 2


def test_another_secret_never_takes_over_a_decision(tmp_path: Path) -> None:
    """A second secret put before an accepted one in the same file blocks, whichever comes first."""
    old = leaks(tmp_path, leak("a", 1, "v1"), leak("a", 1, "v1", "c1"))[0]
    accepted = recorded(old, "Accepted", TODAY + timedelta(days=9))
    now = leaks(tmp_path, leak("a", 1, "v2"), leak("a", 5, "v1"), leak("a", 5, "v1", "c1"))
    judged_now = {m.finding.line: m.blocks for m in records.compare(now, [accepted], RULES, True, TODAY)}
    assert judged_now == {1: True, 5: False}
    replaced = leaks(tmp_path, leak("a", 1, "v2"))
    assert records.compare(replaced, [accepted], RULES, True, TODAY)[0].blocks


# --- the lists --------------------------------------------------------------------
def test_black_beats_an_accepted_entry_and_red_waits_for_one() -> None:
    """The order of the lists, and an accepted entry that has ended."""
    let = [{"entry": "a*", "reason": "tried", "until": TODAY}]
    assert settings.Refusals(["ab"], ["ab"], let).verdict("ab", TODAY)[0] == "black"
    assert settings.Refusals([], ["a*"], let).verdict("ab", TODAY)[0] == "allow"
    assert settings.Refusals([], ["a*"], let).verdict("ab", TODAY + timedelta(days=1))[0] == "red"
    assert settings.Refusals(unlisted="black", red=["a"]).verdict("b", TODAY)[0] == "black"


def test_a_red_entry_is_let_through_for_a_year_at_most() -> None:
    """A later end does not count, and the answer says the last day; the day more is for a clock on the day before."""
    for days, kind in ((365, "allow"), (366, "allow"), (367, "red")):
        let = [{"entry": "a", "reason": "tried", "until": TODAY + timedelta(days=days)}]
        listed = settings.Refusals([], ["a"], let)
        verdict, why = listed.verdict("a", TODAY)
        assert (verdict, listed.verdict_of("a", TODAY), listed.too_far("a", TODAY)) == (
            kind,
            kind != "red",
            kind == "red",
        )
    assert "later than 2027-12-30, the latest allowed" in why
    ended = settings.Refusals([], ["a"], [{"entry": "a", "reason": "r", "until": TODAY - timedelta(days=1)}])
    assert ended.verdict("a", TODAY)[0] == "red" and not ended.too_far("a", TODAY)
    both = settings.Refusals([], ["a"], [*let, {"entry": "a*", "reason": "tried", "until": TODAY}])
    assert both.verdict("a", TODAY)[0] == "allow"  # another decision in force


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("security", "use: {code: [opengrep]}"),
        (
            "security",
            "use: {code: [rm], secrets: [], dependencies: [], workflows: [], models: [], terms: [], personal-data: [], metadata: []}\npublish: {public: [secrets], customers: [secrets], internal: [secrets]}",
        ),
        (
            "security",
            "use: {code: [zizmor], secrets: [], dependencies: [], workflows: [], models: [], terms: [], personal-data: [], metadata: []}\npublish: {public: [secrets], customers: [secrets], internal: [secrets]}",
        ),
        (
            "security",
            "use: {code: [], secrets: [], dependencies: [], workflows: [], models: [], terms: [], personal-data: [], metadata: []}\npublish: {public: [secrets], customers: [secrets], internal: [secrets]}\nblok: {}",
        ),
        (
            "security",
            "use: {code: [], secrets: [], dependencies: [], workflows: [], models: [], terms: [], personal-data: [], metadata: []}\npublish: {public: [secrets], customers: [secrets], internal: [secrets]}\nblock: {new: hihg}",
        ),
        ("lists", "terms: {unlisted: red}"),
        ("lists", "tool: {black: [x]}"),
        ("lists", "tools: {blak: [x]}"),
        ("lists", "tools: {red: [x], accepted: [{entry: x, until: 2027-01-01}]}"),
    ],
)
def test_a_wrong_setting_stops_the_scan(tmp_path: Path, monkeypatch, name: str, text: str) -> None:
    """A misspelt or unknown setting is an error, never ignored."""
    (tmp_path / "security").mkdir()
    (tmp_path / f"security/{name}.yaml").write_text(text)
    monkeypatch.setenv("CATALYST_CRITERION", str(tmp_path))
    with pytest.raises(SecurityError):
        settings.load(definitions.load()) if name == "security" else settings.load_lists()


# --- the copy, and the store --------------------------------------------------------
@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository with one commit."""
    here = tmp_path / "repo"
    (here / "sub").mkdir(parents=True)
    (here / "a.txt").write_text("a")
    (here / "sub/b [1].txt").write_text("b")
    (here / ".gitignore").write_text("out/\n")
    git(here, "init", "-q")
    git(here, "add", ".")
    git(here, "commit", "-qm", "x")
    return here


def test_the_copy_has_what_could_be_committed(repo: Path, tmp_path: Path) -> None:
    """New files are in it, ignored and deleted ones are not, and a link is noted, not followed."""
    (repo / "new.txt").write_text("n")
    (repo / "out").mkdir()
    (repo / "out/site.html").write_text("s")
    (repo / "a.txt").unlink()
    if os.name != "nt":
        (repo / "link").symlink_to("/etc/hosts")
    snap = snapshot.take(repo, tmp_path / "copy")
    assert sorted(snap.files) == [".gitignore", "new.txt", "sub/b [1].txt"] and not snap.unread
    assert os.name == "nt" or snap.notes == ["1 symbolic link not followed"]
    assert snapshot.take(repo, tmp_path / "out", "out").files == ["out/site.html"]  # a build's output, asked for
    assert snapshot.take(repo, tmp_path / "one", "sub/b [1].txt").files == ["sub/b [1].txt"]
    with pytest.raises(SecurityError, match="outside"):
        snapshot.take(repo, tmp_path / "up", "..")


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file permissions")
def test_an_unreadable_file_is_said(repo: Path, tmp_path: Path) -> None:
    """It is on the list that makes the scan incomplete."""
    (repo / "a.txt").chmod(0)
    assert snapshot.take(repo, tmp_path / "copy").unread == ["a.txt"]


def test_changed_files_and_a_partial_history(repo: Path, tmp_path: Path) -> None:
    """`--changed` is what differs from the last commit; a shallow clone's history is not the whole history."""
    (repo / "a.txt").write_text("changed")
    (repo / "new.txt").write_text("n")
    assert snapshot.changed(repo) == ["a.txt", "new.txt"]
    git(repo, "commit", "-qam", "y")
    assert snapshot.history_problem(repo) is None
    git(tmp_path, "clone", "-q", "--depth", "1", repo.as_uri(), "shallow")
    assert "only part" in str(snapshot.history_problem(tmp_path / "shallow"))


def test_a_file_with_another_checksum_is_never_kept(tmp_path: Path, monkeypatch) -> None:
    """A pinned download that is not the pinned file is deleted; a changed program is refused before a scan."""
    monkeypatch.setenv("CATALYST_HOME", str(tmp_path))
    monkeypatch.setattr(definitions, "system", lambda: "linux-amd64")
    monkeypatch.setattr(store, "system", lambda: "linux-amd64")
    monkeypatch.setattr(
        store, "_fetch", lambda _url, to: (to.parent.mkdir(parents=True, exist_ok=True), to.write_bytes(b"other"))
    )
    osv = tool("osv-scanner")
    with pytest.raises(SecurityError, match="not the file its definition pins"):
        store.install(osv)
    assert not store.program(osv).exists()
    store.program(osv).write_bytes(b"other")
    assert "not the file" in str(store.problem(osv))


def test_an_old_list_is_stale(tmp_path: Path, monkeypatch) -> None:
    """A list is used for a day; one from the future is not trusted either."""
    monkeypatch.setenv("CATALYST_HOME", str(tmp_path))
    data = tool("osv-scanner").data
    assert data and store.stale_lists(data, ["PyPI"]) == ["PyPI"]
    here = store._list_file(data, "PyPI")
    here.parent.mkdir(parents=True)
    here.touch()
    assert store.stale_lists(data, ["PyPI"]) == []
    for hours in (-25, 2):
        when = here.stat().st_ctime + hours * 3600
        os.utime(here, (when, when))
        assert store.stale_lists(data, ["PyPI"]) == ["PyPI"], hours
