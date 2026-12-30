"""What is about to be published: every archive opened, every file read or said, and listed terms found but not shown."""

from __future__ import annotations

import io
import json
import os
import tarfile
import unicodedata
import zipfile
from datetime import date, timedelta
from pathlib import Path

import pytest
from conftest import Deployment, fake_secret, git

from catalyst_security import SecurityError, definitions, publication, reports, runner
from catalyst_security.publication import NAMES
from catalyst_security.settings import Refusals


def zipped(**files: bytes) -> bytes:
    """A zip archive; `__` in a name is a slash and `_` a dot."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name.replace("__", "/").replace("_", "."), data)
    return out.getvalue()


def take(tmp_path: Path, source: Path) -> publication.Publication:
    """The copy of `source`."""
    base = tmp_path / "work"
    base.mkdir()
    return publication.take(source, base)


# --- the copy ----------------------------------------------------------------------
def test_every_archive_is_opened_and_a_document_is_not(tmp_path: Path) -> None:
    """An archive in an archive too; what is ignored or hidden is part of what is published."""
    site = tmp_path / "site"
    site.mkdir()
    (site / ".env").write_text("x")
    (site / "a.docx").write_bytes(zipped(word_xml=b"x"))
    (site / "app.whl").write_bytes(zipped(in__b_txt=b"b", more_zip=zipped(c_txt=b"c")))
    with tarfile.open(site / "t.tgz", "w:gz") as t:
        t.add(site / ".env", "d.txt")
    pub = take(tmp_path, site)
    assert sorted(pub.names) == [".env", "a.docx", "app.whl!/in/b.txt", "app.whl!/more.zip!/c.txt", "t.tgz!/d.txt"]
    assert pub.count == 4 and not pub.unread
    assert (pub.text / NAMES).read_text().splitlines() == pub.names


@pytest.mark.parametrize("name", ["../../evil.txt", "/evil.txt", "a/../../../evil.txt", "..\\..\\evil.txt"])
def test_an_archive_writes_nothing_outside_its_folder(tmp_path: Path, name: str) -> None:
    """A path that climbs is refused, and the archive is reported as not read; a leading slash is dropped."""
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr(name, "x")
    pub = take(tmp_path, bad)
    assert not [p for p in tmp_path.rglob("evil.txt") if not p.is_relative_to(pub.files / "bad.zip!")]
    assert ("bad.zip" in pub.unread) == (".." in name)


def test_what_cannot_be_opened_is_said(tmp_path: Path, monkeypatch) -> None:
    """A damaged archive, one that unpacks too far, a link, and a repository's history."""
    site = tmp_path / "site"
    (site / ".git").mkdir(parents=True)
    (site / ".git/config").write_text("x")
    whole = zipped(a_txt=b"a" * 5000)
    damaged = bytearray(whole)
    damaged[40] ^= 0xFF
    (site / "damaged.zip").write_bytes(damaged)
    (site / "big.zip").write_bytes(zipped(a_txt=b"a" * 200_000))
    if os.name != "nt":
        (site / "link").symlink_to("/etc")
    monkeypatch.setattr(publication, "MAX_BYTES", 100_000)
    base = tmp_path / "work"
    base.mkdir()
    pub = publication.take(site, base)
    assert set(pub.unread) == {".git", "damaged.zip", "big.zip", *(["link"] if os.name != "nt" else [])}
    assert "more than can be unpacked" in pub.unread["big.zip"]


def test_a_file_is_read_only_when_a_tool_says_so(tmp_path: Path) -> None:
    """A file the tool leaves out, or whose text it could not get, is not read; a font the project allows is noted."""
    site = tmp_path / "site"
    site.mkdir()
    for name in ("a.txt", "b.pdf", "c.exe", "d.ttf", "e.png", "empty"):
        (site / name).write_bytes(b"" if name == "empty" else b"x")
    pub = take(tmp_path, site)

    def block(name: str, processor: str, body: str = "t") -> str:
        """What Ferret Scan prints for one file."""
        return f"=== FILE: {pub.files / name} ===\nProcessor: {processor}\nStatus: Success\nContent: 1\n\n{body}\n\n"

    said = block("a.txt", "Plain Text Preprocessor") + block("b.pdf", "pdf_metadata") + block("e.png", "image_metadata")
    publication.add_text(pub, said.encode(), ["*.ttf"])
    assert set(pub.unread) == {"b.pdf", "c.exe"} and len(pub.notes) == 2
    assert (pub.text / "b.pdf").exists() and not (pub.text / "a.txt").exists()


def test_a_document_s_parts_are_the_document(tmp_path: Path) -> None:
    """A tool that opens the document itself names a part of it."""
    site = tmp_path / "site"
    site.mkdir()
    (site / "a.zip").write_bytes(zipped(x_docx=zipped(word_xml=b"x")))
    pub = take(tmp_path, site)
    assert pub.shown("a.zip!/x.docx!word/document.xml") == "a.zip!/x.docx"
    assert pub.shown("a.zip!/plain.txt") == "a.zip!/plain.txt"


def test_a_decision_holds_for_the_next_version_of_one_file(tmp_path: Path) -> None:
    """A package is another file each time; its name is not part of what is recognized."""

    def marks(name: str) -> set[str]:
        """The marks of one address in the package `name`."""
        f = reports.Finding("personal-data", {"email:X": "high"}, f"{name}!/a.txt", "t", {"x"}, 3, value="v")
        return reports.published([f], name, "SCAN-1")[0].marks

    assert marks("app-1.0.whl") == marks("app-1.1.whl") and all(m.startswith("p:") for m in marks("a.whl"))


def test_code_a_build_wrote_is_not_a_data_file(tmp_path: Path) -> None:
    """Only a long line of a script; and one plain place keeps the finding whole."""
    long = b"short\n" + b"x" * 1200 + b"\n"
    for name in ("a.js", "a.json", "a.csv"):
        (tmp_path / name).write_bytes(long)
    assert publication.compiled_line(tmp_path / "a.js", 2) and not publication.compiled_line(tmp_path / "a.js", 1)
    assert not any(publication.compiled_line(tmp_path / n, 2) for n in ("a.json", "a.csv", "none.js"))
    two = [
        reports.Finding("personal-data", {"ssn:SSN": "high"}, "a.js", "t", {"x"}, n, value="v", vague=n == 2)
        for n in (2, 1)
    ]
    assert [f.vague for f in reports.published(two, "", "SCAN-1")] == [False]


# --- listed terms -------------------------------------------------------------------
@pytest.mark.parametrize(
    ("term", "found", "not_found"),
    [
        (
            "Project Bluebird",
            ["the PROJECT  bluebird.", "x\nproject\nbluebird"],
            ["Project Bluebirds", "aproject bluebird"],
        ),
        ("Élan", ["(Élan)", unicodedata.normalize("NFD", "élan!")], ["Élanor"]),
        ("a.b+c (d)", ["a.b+c (d) x"], ["aXb+c (d)"]),
        ("Acme*", ["AcmeCorp now", "acme"], ["Pacme"]),
        ('q"t\\n', ['q"t\\n'], ["qt"]),
    ],
)
def test_a_term_is_found_as_a_word_and_never_shown(
    tools_home: Path, tmp_path: Path, monkeypatch, term: str, found: list[str], not_found: list[str]
) -> None:
    """Whatever its case, spacing and accents, by the real tool, from a list with another term before it."""
    monkeypatch.setenv("CATALYST_HOME", str(tools_home))
    tool = definitions.load()["betterleaks"]
    config = tmp_path / "terms.toml"
    config.write_text(publication.terms_config(Refusals(["something else"], [term])), encoding="utf-8")
    target = tmp_path / "files"
    target.mkdir()
    for n, text in enumerate([*found, *not_found]):
        (target / f"{n}.txt").write_text(text, encoding="utf-8")
    cage = runner.cage(runner.private(tmp_path / "probe"))
    ran = runner.run(tool, tool.run["terms"], target, target, tmp_path / "own", "k", cage, config)
    assert ran.outcome == "done", ran.why
    results = reports.read(tool, "terms", ran.report, target)
    assert sorted({f.path for f in results}) == [f"{n}.txt" for n in range(len(found))]
    assert {next(iter(f.rules)) for f in results} == {"red-1"} and term not in str(results)


def test_a_term_too_short_to_mean_anything_is_refused() -> None:
    """It would be found everywhere; the message says which one by its number."""
    with pytest.raises(SecurityError, match=r"black term no\. 2"):
        publication.terms_config(Refusals(["fine", "*x"]))


# --- the command ----------------------------------------------------------------------
@pytest.fixture(scope="module")
def ready(deployment: Deployment, tools_home: Path) -> Deployment:
    """The deployment with the tools and a list of terms."""
    here = deployment.home / "security"
    if not here.exists():
        here.symlink_to(tools_home / "security", target_is_directory=True)
    until = (date.today() + timedelta(days=9)).isoformat()
    lists = deployment.criterion / "security/lists.yaml"
    text = lists.read_text(encoding="utf-8")
    terms = f'terms: {{black: ["Bluebird"], red: ["Acme", "Zed Ltd"], accepted: [{{entry: Acme, reason: r, until: {until}}}]}}'
    lists.write_text(
        text.replace("terms: {}", terms).replace("destinations: {}", 'destinations: {black: ["*.paste.example"]}')
    )
    listed = ("--file", str(lists), "--intent", "terms and destinations for the tests")
    deployment.ok(
        "journal",
        "append",
        "--command",
        "/security-setup",
        "--action",
        "update",
        "--artifact",
        "security/lists.yaml",
        "--tier",
        "chore",
        *listed,
    )
    (deployment.project / ".gitignore").write_text("dist/\n")
    return deployment


def check(d: Deployment, *args: str, code: int) -> dict:
    """The check's JSON, with the exit code it must have."""
    done = d.run("security", "publish-check", "--json", *args)
    assert done.returncode == code, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_package_is_checked_for_who_receives_it(ready: Deployment) -> None:
    """The same package stops for the public and for customers, for different reasons; nothing shows what was found."""
    dist = ready.project / "dist"
    dist.mkdir()
    inside = zipped(
        readme_txt=b"Acme and Zed Ltd use it. Write to jane.placeholder@acme-widgets.com or help@example.com\n",
        code_txt=f"key = '{fake_secret()}'\n".encode(),
        notes_txt=b"the bluebird plan\n",
        built_js=b"/* " + b"x" * 1200 + b" */ var ssn = '536-90-3412', by = 'jo.placeholder@acme-widgets.com';\n",
    )
    (dist / "app-1.0.zip").write_bytes(inside)
    result = check(ready, "dist/app-1.0.zip", "--to", "example.org", code=2)
    assert result["complete"], result["not_checked"]
    kinds = sorted((f["check"], f["place"].split("!/")[1], f["blocks"]) for f in result["findings"])
    assert kinds == [
        ("personal-data", "built.js:1", False),
        ("personal-data", "built.js:1", True),
        ("personal-data", "readme.txt:1", True),
        ("secrets", "code.txt:1", True),
        ("terms", "notes.txt:1", True),
        ("terms", "readme.txt:1", True),
    ]
    shown = json.dumps(result).lower()
    assert "jane" not in shown and "bluebird" not in shown and "zed" not in shown and fake_secret().lower() not in shown
    inner = check(ready, "dist/app-1.0.zip", "--to", "example.org", "--audience", "internal", code=2)
    assert sorted(f["check"] for f in inner["findings"] if f["blocks"]) == ["secrets", "terms"]


def test_a_sound_publication_passes_and_says_what_it_is(ready: Deployment) -> None:
    """With its checksum; not to a refused place, nor without saying where when places are listed."""
    good = ready.project / "dist/good.txt"
    good.write_text("Nothing to hide. Write to help@example.com\n")
    result = check(ready, "dist/good.txt", "--to", "example.org", code=0)
    assert result["findings"] == [] and len(result["publication"]["sha256"]) == 64
    assert check(ready, "dist/good.txt", "--to", "a.paste.example", code=2)["publication"]["refused"]
    assert not check(ready, "dist/good.txt", code=1)["complete"]
    assert ready.run("security", "publish-check", ".").returncode == 1


def test_a_file_no_tool_can_read_is_not_clean(ready: Deployment) -> None:
    """A program, for instance."""
    (ready.project / "dist/tool.bin").write_bytes(b"\x7fELF" + bytes(range(256)) * 9)
    result = check(ready, "dist/tool.bin", "--to", "example.org", code=1)
    assert result["not_checked"] == ["tool.bin: no tool here can read it"]


def test_a_decision_on_a_publication_holds_and_a_scan_leaves_it_alone(ready: Deployment) -> None:
    """Recorded still blocks, accepted does not, a scan of the project closes nothing of it, a clean version does."""
    package = ready.project / "dist/lib-1.zip"
    package.write_bytes(zipped(readme_txt=b"Write to jane.placeholder@acme-widgets.com\n"))
    target = json.loads(ready.ok("list", "SCAN", "--json"))[0]["id"]
    to = ("--to", "example.org", "--target", target)
    check(ready, "dist/lib-1.zip", *to, "--record", code=2)
    found = check(ready, "dist/lib-1.zip", *to, code=2)["findings"][0]
    assert found["state"] == "open" and found["blocks"]
    ready.ok(
        "security", "triage", found["record"], "--false-positive", "--reason", "a made-up person, for the test", "--yes"
    )
    package.rename(ready.project / "dist/lib-2.zip")
    assert check(ready, "dist/lib-2.zip", *to, code=0)["findings"][0]["state"] == "false positive"

    (ready.project / "dist/lib-2.zip").write_bytes(
        zipped(readme_txt=b"Write to jane.placeholder@acme-widgets.com or john.placeholder@acme-widgets.com\n")
    )
    check(ready, "dist/lib-2.zip", *to, "--record", code=2)
    git(ready.project, "add", ".gitignore")
    git(ready.project, "commit", "-qm", "i")
    ready.run("security", "scan", "--record")

    def states() -> list[str]:
        """The recorded personal data's states."""
        rows = json.loads(ready.ok("security", "findings", "--all", "--json"))
        return sorted(r["status"] for r in rows if r["check"] == "personal-data")

    assert states() == ["False positive", "Open"]
    (ready.project / "dist/lib-2.zip").write_bytes(zipped(readme_txt=b"Hello\n"))
    check(ready, "dist/lib-2.zip", *to, "--record", code=0)
    assert states() == ["False positive", "Fixed"]
    assert "0 error(s)" in ready.ok("check")
