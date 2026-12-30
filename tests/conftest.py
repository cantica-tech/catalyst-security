"""Shared fixtures: the module's files, its program's code, and a scratch deployment of this checkout on a kernel.

The first two need Python, pytest and PyYAML. The install tests need a catalyst that has command groups (0.143.0 or
later): `CATALYST_PYZ` and `CATALYST_KERNEL` name its `catalyst.pyz` and its unzipped kernel. The tool tests need the
real tools: `CATALYST_SECURITY_HOME` names a CATALYST_HOME where `catalyst security setup --yes` has run. Without them
those tests are skipped, unless `CATALYST_SECURITY_REQUIRE=1` makes that a failure.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

GIT_ENV = {
    "GIT_AUTHOR_NAME": "catalyst-ci",
    "GIT_AUTHOR_EMAIL": "catalyst-ci@localhost",
    "GIT_COMMITTER_NAME": "catalyst-ci",
    "GIT_COMMITTER_EMAIL": "catalyst-ci@localhost",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def need(reason: str) -> None:
    """Skip, or fail where everything is required."""
    if os.environ.get("CATALYST_SECURITY_REQUIRE") == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def git(where: Path, *args: str) -> None:
    """Run git in `where` as the tests' own person."""
    subprocess.run(["git", *args], cwd=where, env={**os.environ, **GIT_ENV}, check=True, capture_output=True)


def fake_secret(n: int = 7) -> str:
    """A string shaped like a key and never one: made here so that this repository holds none."""
    import random
    import string

    return "ghp_" + "".join(random.Random(n).choices(string.ascii_letters + string.digits, k=36))  # noqa: S311 - not a real key


@dataclass
class Deployment:
    """A scratch project with this checkout as its only module."""

    project: Path
    home: Path
    pyz: Path
    rule: str = ""

    @property
    def criterion(self) -> Path:
        """The project's criterion."""
        return self.home / "projects" / "ci" / "criterion"

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        """`catalyst <args>` in the project."""
        full = {k: v for k, v in os.environ.items() if k != "CI"}
        full |= {"CATALYST_HOME": str(self.home), "CATALYST_ALLOW_STATIC_IDENTITY": "1", **GIT_ENV, **env}
        return subprocess.run(
            [sys.executable, str(self.pyz), *args],
            cwd=self.project,
            env=full,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def ok(self, *args: str) -> str:
        """The same, failing the test when it fails."""
        done = self.run(*args)
        if done.returncode != 0:
            pytest.fail(f"catalyst {' '.join(args)}: exit {done.returncode}\n{done.stdout}{done.stderr}")
        return done.stdout


@pytest.fixture(scope="session")
def deployment(tmp_path_factory: pytest.TempPathFactory) -> Deployment:
    """This checkout installed on the kernel under test, its program trusted, with one rule and one scan target."""
    pyz, kernel = os.environ.get("CATALYST_PYZ"), os.environ.get("CATALYST_KERNEL")
    if not (pyz and kernel):
        need("set CATALYST_PYZ and CATALYST_KERNEL to a catalyst 0.143.0 or later")
    root = tmp_path_factory.mktemp("sec")
    project = root / "project"
    project.mkdir()
    git(project, "init", "-q")
    git(project, "commit", "-q", "--allow-empty", "-m", "scratch")
    d = Deployment(project, root / "home", Path(str(pyz)))
    d.ok(
        "init", "--kernel", str(kernel), "--name", "ci", "--module", "security", "--module-dir", str(ROOT),
        "--user", "CI", "--git-username", "catalyst-ci", "--agent", "claude-code", "--no-runtime", "--yes",
    )  # fmt: skip
    rules = d.criterion / "rules"
    domain, index, doc = rules / "domains" / "SAFE-safe.md", rules / "domains" / "domains.md", rules / "ci-rules.md"
    domain.write_text(
        "# `SAFE` — Safe\n\n**Document:** ci-rules.md\n**Name:** What is kept safe\n**Defined:** 2026-12-30\n"
        "**Parent:** none\n**Sub-domains:** none\n\n## Scope\n\nWhat reaches users.\n",
        encoding="utf-8",
    )
    with index.open("a", encoding="utf-8") as f:
        f.write("| `SAFE` | [SAFE-safe.md](SAFE-safe.md) | 2026-12-30 |\n")
    d.rule = d.ok("id", "next-rule", "br", "SAFE").strip()
    rule = (
        f"### `{d.rule}` What users receive is safe\n\n- **Domain**: `SAFE`\n- **Status**: ❌ not yet implemented\n"
        "- **Strength**: must\n\nWhat users receive has no known weakness."
    )
    doc.write_text(doc.read_text(encoding="utf-8").replace("*(no rules yet)*", rule, 1), encoding="utf-8")
    files = [part for p in (domain, index, doc) for part in ("--file", str(p))]
    d.ok(
        "journal", "append", "--command", "/rule", "--action", "create", "--artifact", d.rule, "--tier", "chore",
        "--intent", "a domain and its rule, for the tests", *files,
    )  # fmt: skip
    d.ok("module", "trust", "security", "--yes")
    d.ok(
        "new", "SCAN", "--title", "The whole project", "--field", f"Protects={d.rule}", "--field", "Path=.",
        "--field", "Audience=Public", "--command", "/security-setup", "--tier", "target",
    )  # fmt: skip
    return d


@pytest.fixture(scope="session")
def tools_home() -> Path:
    """A CATALYST_HOME whose tools are installed and whose vulnerability lists are fresh."""
    home = os.environ.get("CATALYST_SECURITY_HOME")
    if not home or not (Path(home) / "security" / "tools").is_dir():
        need("set CATALYST_SECURITY_HOME to a CATALYST_HOME where `catalyst security setup --yes` has run")
    return Path(str(home))
