"""The AI models a project names, and who says whether they are allowed."""

from __future__ import annotations

import json
import plistlib
import sys
from datetime import date
from pathlib import Path

import pytest
from conftest import Deployment
from test_daily import at, commit, ran, ready  # noqa: F401 - a fixture

from catalyst_security import SecurityError, definitions, models, records, reports, scanning, settings, snapshot
from catalyst_security.models import Managed, managed, names, verdict
from catalyst_security.reports import Finding
from catalyst_security.settings import Refusals

TODAY = date(2027, 1, 1)
"""The day of these tests."""


# --- names -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "written",
    [
        "claude-opus-5-6",
        "Claude-Opus-5-6",
        "us.anthropic.claude-opus-5-6-v1:0",
        "anthropic/claude-opus-5-6",
        "claude-opus-5-6-20261101",
        "claude-opus-5-6@20261101",
        "claude-opus-5-6[1m]",
        "claude-opus-5-6-latest",
    ],
)
def test_a_model_is_known_however_it_is_written(written: str) -> None:
    """A list's entry covers the names every provider gives the same model."""
    assert "claude-opus-5-6" in names(written)
    assert verdict(written, Refusals(black=["claude-opus-5-6"]), None, TODAY)[0] == "black"


def test_a_size_is_not_another_model() -> None:
    """An entry without it covers every size; one with it covers that size."""
    assert {"llama3.2:3b", "llama3.2"} <= set(names("llama3.2:3b"))
    assert "bge-small-en-v1.5" in names("BAAI/bge-small-en-v1.5")


# --- the project's list --------------------------------------------------------------------
def test_with_a_list_of_allowed_models_any_other_is_red(tmp_path: Path, monkeypatch) -> None:
    """Black wins, a person's dated decision lets a red one through, and no list at all is "not known", never allowed."""
    monkeypatch.setenv("CATALYST_CRITERION", str(tmp_path))
    (tmp_path / "security").mkdir()
    where = tmp_path / "security/lists.yaml"
    where.write_text(
        "models: {allowed: ['Claude-*'], black: ['*-preview'], accepted: ["
        "{entry: gpt-4o, reason: until it is replaced, until: 2027-02-01},"
        "{entry: gpt-4, reason: it ended, until: 2026-02-01}]}"
    )
    listed = settings.load_lists()["models"]
    said = {m: verdict(m, listed, None, TODAY)[0] for m in ("claude-opus-5-6", "claude-6-preview", "gpt-4o", "gpt-4")}
    assert said == {"claude-opus-5-6": "allow", "claude-6-preview": "black", "gpt-4o": "allow", "gpt-4": "red"}
    assert verdict("gpt-4o", Refusals(), None, TODAY)[0] == "unknown"
    where.write_text("tools: {allowed: [zizmor]}")
    with pytest.raises(SecurityError):  # only models have such a list
        settings.load_lists()


# --- this machine's ------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("policy", "allowed", "refused"),
    [
        ({"availableModels": ["sonnet"]}, ["claude-sonnet-5-6", "sonnet", "gpt-4o"], ["claude-opus-5-6", "opus"]),
        ({"availableModels": ["claude-opus-5"]}, ["claude-opus-5", "claude-opus-5-6", "opus"], ["claude-opus-4-8"]),
        (
            {"availableModels": ["claude-opus-5"], "availableModelsMatch": "exact"},
            ["claude-opus-5", "claude-opus-5-20260101"],
            ["claude-opus-5-6"],
        ),
        ({"availableModels": ["sonnet", "claude-sonnet-4-5"]}, ["claude-sonnet-4-5"], ["claude-sonnet-5-6"]),
        ({"availableModels": []}, ["gpt-4o"], ["claude-opus-5-6", "haiku"]),
        ({"deniedModels": ["claude-opus-5-5"]}, ["claude-opus-5-6", "opus"], ["us.anthropic.claude-opus-5-5-v1:0"]),
        ({"deniedModels": ["claude-opus-5-0"]}, ["claude-opus-5-6"], ["claude-opus-5"]),
        ({"deniedModels": ["opus", 3]}, ["claude-sonnet-5-6"], ["opus", "claude-opus-5-6", "claude-3-opus-20240229"]),
    ],
)
def test_claude_code_s_managed_settings_are_read_by_its_own_rules(
    policy: dict, allowed: list[str], refused: list[str], tmp_path: Path
) -> None:
    """They speak of Claude models only, and the project cannot let through what they refuse."""
    (tmp_path / "managed-settings.json").write_text(json.dumps(policy))
    here = managed(tmp_path, tmp_path / "none")
    assert here
    assert not [m for m in allowed if here.refuses(m)]
    assert not [m for m in refused if not here.refuses(m)]
    everything = Refusals(allowed=["*"], unlisted="red")
    assert {verdict(m, everything, here, TODAY)[0] for m in refused} == {"black"}


def test_managed_settings_in_several_files_and_unreadable_ones(tmp_path: Path) -> None:
    """The parts are merged; one that cannot be read is said, never taken for "everything is allowed"."""
    assert managed(tmp_path, tmp_path) is None
    (tmp_path / "managed-settings.json").write_text('{"cleanupPeriodDays": 5}')
    assert managed(tmp_path, tmp_path) is None
    (tmp_path / "managed-settings.d").mkdir()
    (tmp_path / "managed-settings.d/10-a.json").write_text('{"deniedModels": ["opus"]}')
    (tmp_path / "managed-settings.d/20-b.json").write_text('{"deniedModels": ["haiku"]}')
    here = managed(tmp_path, tmp_path)
    assert here and here.denied == ["opus", "haiku"] and here.allowed is None
    (tmp_path / "managed-settings.d/30-c.json").write_text("{")
    with pytest.raises(SecurityError):
        managed(tmp_path, tmp_path)


@pytest.mark.skipif(sys.platform != "darwin", reason="a macOS configuration profile")
def test_a_configuration_profile_comes_before_the_files(tmp_path: Path) -> None:
    """Claude Code reads one source only."""
    (tmp_path / "managed-settings.json").write_text('{"deniedModels": ["opus"]}')
    (tmp_path / "com.anthropic.claudecode.plist").write_bytes(plistlib.dumps({"deniedModels": ["haiku"]}))
    here = managed(tmp_path, tmp_path)
    assert here and here.denied == ["haiku"]


def test_a_refused_model_blocks_and_is_never_a_record() -> None:
    """It is decided on in the list."""
    f = Finding("models", {"models": "low"}, "a.py", "gpt-4", {"t"}, 3, model="gpt-4")
    kept, unknown = models.judge([f], Refusals(allowed=["claude-*"], unlisted="red"), Managed("x"), TODAY)
    assert unknown == 0 and [k.refused for k in kept] == ["red"] and "gpt-4" in kept[0].title
    match = records.compare(kept, [], settings.Settings({}, new="never"), False, TODAY)[0]
    assert match.blocks and match.record is None


def test_two_rules_that_know_a_name_give_one_result(tmp_path: Path) -> None:
    """The tool's message is the name, and a line names a model once."""
    where = {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}
    results = [{"ruleId": r, "message": {"text": "bge-small-en"}, "locations": [where]} for r in ("open", "loaded")]
    report = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": results}]}
    found = reports.read(definitions.load()["opengrep"], "models", json.dumps(report).encode(), tmp_path)
    assert [f.model for f in found] == ["bge-small-en"]


# --- the real tool ---------------------------------------------------------------------------
USED = {
    "a.py": """'''We used claude-opus-4-1 and gpt-4 before: prose is not use.'''
M = "claude-sonnet-5-6"
client.create(model='gpt-4o')
SentenceTransformer("BAAI/bge-small-en-v1.5")
AutoModel.from_pretrained("acme/private-thing")
ollama.chat(model="llama3.2:3b")
NOT = ["llama-index", "claude-code", "https://example.com/gpt-guide", "gemini-cli", "mistralai"]
""",
    "c.yaml": "llm:\n  model: claude-fable-5-2\nuses: anthropics/claude-code-action@v1\n",
    "s.json": '{"model": "us.anthropic.claude-opus-5-6-v1:0"}',
    "x.env": "OPENAI_MODEL=gpt-5.2-mini\n",
    "Dockerfile": "FROM python\nENV MODEL=claude-opus-4-8\n",
    "docs/r.md": "We tried `claude-opus-4-1` once.\n",
    ".claude/agents/a.md": "---\nmodel: opus\n---\nhi\n",
    "car.yaml": "model: opus\n",
}
"""Files that use models, and names that only look like one."""


def test_the_tool_names_the_models_in_use(tools_home: Path, tmp_path: Path, monkeypatch) -> None:
    """In code, settings, a build file and an agent's; not in prose, nor in a library's name."""
    monkeypatch.setenv("CATALYST_HOME", str(tools_home))
    project = tmp_path / "p"
    for name, text in USED.items():
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text(text)
    (tmp_path / "copy").mkdir()
    snap = snapshot.take(project, tmp_path / "copy")
    tool = definitions.load()["opengrep"]
    scan = scanning.Scan()
    run = scanning.Run("models", tool, tool.run["models"], "files", snap.root)
    ((_run, found),) = scanning.execute([run], scan, tmp_path, project)
    assert not scan.incomplete
    assert {(f.path, f.model) for f in found} == {
        ("a.py", "claude-sonnet-5-6"),
        ("a.py", "gpt-4o"),
        ("a.py", "BAAI/bge-small-en-v1.5"),
        ("a.py", "acme/private-thing"),
        ("a.py", "llama3.2:3b"),
        ("c.yaml", "claude-fable-5-2"),
        ("s.json", "us.anthropic.claude-opus-5-6-v1:0"),
        ("x.env", "gpt-5.2-mini"),
        ("Dockerfile", "claude-opus-4-8"),
        (".claude/agents/a.md", "opus"),
    }


# --- the commands ----------------------------------------------------------------------------
def test_a_project_s_models_are_listed_and_a_pull_request_answers_for_a_new_one(ready: Deployment) -> None:  # noqa: F811
    """Not known without a list; refused once a list leaves it out; and only a black one stops a pull request that did
    not bring it."""
    where, lists = ready.project, ready.criterion / "security/lists.yaml"
    before = lists.read_text(encoding="utf-8")
    start = commit(where, {"use.py": 'M = "gpt-4o"\n'})
    try:
        said = ran(ready, "models", code=0)
        assert [(m["model"], m["verdict"], m["places"]) for m in said["models"]] == [
            ("gpt-4o", "unknown", ["use.py:1"])
        ]
        lists.write_text(before.replace("models: {}", "models: {allowed: ['claude-*']}"), encoding="utf-8")
        assert ran(ready, "models", code=2)["models"][0]["verdict"] == "red"
        found = ran(ready, "scan", "use.py", code=2)["findings"]
        assert [(f["check"], f["blocks"], f["record"]) for f in found] == [("models", True, None)]
        last = commit(where, {"use.py": '# a line above\nM = "gpt-4o"\nN = "claude-opus-5-6"\n'})
        states = {f["check"]: f["state"] for f in ran(ready, "gate", f"{start}..{last}", code=0)["findings"]}
        assert states["models"] == "there before"
        last = commit(where, {"new.py": 'M = "gemini-2.5-pro"\n'})
        stopped = [f["place"] for f in ran(ready, "gate", f"{start}..{last}", code=2)["findings"] if f["blocks"]]
        assert stopped == ["new.py:1"]
        lists.write_text(before.replace("models: {}", "models: {black: ['gpt-*']}"), encoding="utf-8")
        ran(ready, "gate", f"{start}..{at(where)}", code=2)
    finally:
        lists.write_text(before, encoding="utf-8")
