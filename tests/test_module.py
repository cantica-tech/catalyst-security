"""The module as it is declared: its files agree, its definitions answer the whole interface, its program is built."""

from __future__ import annotations

import re

import build_program
import pytest
import yaml
from conftest import ROOT

from catalyst_security import SecurityError, definitions, settings, store


def test_the_module_and_its_version_file_agree() -> None:
    """One version, and the first kernel that runs a command group."""
    module = yaml.safe_load((ROOT / "module.yaml").read_text(encoding="utf-8"))
    assert (ROOT / "version.txt").read_text().strip() == module["version"]
    assert module["kernel_version"] == ">=0.143.0"


def test_the_program_is_built_from_these_sources() -> None:
    """The committed program is what the sources give, byte for byte."""
    assert build_program.PROGRAM.read_bytes() == build_program.build()


def test_every_check_has_a_tool_and_every_tool_is_pinned() -> None:
    """Each definition gives every system it names an https address and a checksum, and its version is in its address."""
    tools = definitions.load()
    assert {c for t in tools.values() for c in t.checks} == set(definitions.CHECKS)
    for tool in tools.values():
        assert {"darwin-arm64", "linux-amd64"} <= set(tool.assets), tool.name
        assert all(tool.version in a.url for a in tool.assets.values()), tool.name


def test_the_project_cannot_hide_a_finding_from_a_tool() -> None:
    """Each tool is told to ignore the project's own ignore comments and configuration."""
    tools = definitions.load()
    assert {"--disable-nosem", "--x-ignore-semgrepignore-files"} <= set(tools["opengrep"].run["code"])
    assert all("--no-allow-signatures" in c for c in tools["betterleaks"].run.values())
    assert "--no-config" in tools["zizmor"].run["workflows"]
    assert "{empty}" in tools["osv-scanner"].run["dependencies"]


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("https://", "http://", "https"),
        ("checks: [workflows]", "checks: [taste]", "unknown check"),
        ("0: done", "0: clean", "unknown outcome"),
        ("default: medium", "default: bad", "unknown severity"),
        ("{target}", "{home}", "unknown placeholder"),
        ("version: 1.34.0\n", "", "incomplete"),
    ],
)
def test_a_definition_that_leaves_the_interface_unanswered_is_refused(old: str, new: str, why: str) -> None:
    """Every part of the interface is checked when a definition is read."""
    text = (ROOT / "src/catalyst_security/tools/zizmor.yaml").read_text(encoding="utf-8")
    with pytest.raises(SecurityError, match=why):
        definitions.parse(text.replace(old, new))


def test_the_template_settings_are_valid(tmp_path, monkeypatch) -> None:
    """A new project's settings load, choose one tool for each check and refuse nothing."""
    (tmp_path / "security").mkdir()
    for name in ("security", "lists"):
        text = (ROOT / f"templates/{name}.template.yaml").read_text(encoding="utf-8")
        (tmp_path / f"security/{name}.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setenv("CATALYST_CRITERION", str(tmp_path))
    loaded = settings.load(definitions.load())
    assert all(loaded.use[c] for c in definitions.CHECKS) and loaded.new == "high" and loaded.secrets == "always"
    assert not any(part.used for part in settings.load_lists().values())


def test_no_definition_names_a_list_whose_file_it_does_not_know() -> None:
    """A lock file asks for its own list, wherever it is in the project."""
    data = definitions.load()["osv-scanner"].data
    assert data
    assert store.needed_lists(data, ["app/uv.lock", "requirements-dev.txt"]) == ["PyPI"]
    assert store.needed_lists(data, [".github/workflows/a.yml", "ui/package-lock.json"]) == ["npm", "GitHub Actions"]
    assert store.needed_lists(data, ["README.md"]) == []


def test_the_documents_name_every_command() -> None:
    """The code of conduct has an entry and a procedure for each command the module declares."""
    module = yaml.safe_load((ROOT / "module.yaml").read_text(encoding="utf-8"))
    conduct = (ROOT / "code-of-conduct.module.md").read_text(encoding="utf-8")
    for command in module["commands"]:
        assert re.search(rf"^- `/{command['name']}[ `]", conduct, re.M)
        assert re.search(rf"^When the user enters `/{command['name']}[ `]", conduct, re.M)
