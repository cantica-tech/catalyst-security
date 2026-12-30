"""A container image about to be published: every layer and architecture read, its packages judged by whether a fix
exists. The images are made here, so no test needs Docker."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from conftest import Deployment, fake_secret, need

from catalyst_security import SecurityError, definitions, images, publication, reports, runner, store

OLD = {
    "etc/os-release": b'ID=alpine\nVERSION_ID=3.10.0\nPRETTY_NAME="Alpine Linux v3.10"\n',
    "etc/alpine-release": b"3.10.0\n",
    "lib/apk/db/installed": b"P:musl\nV:1.1.22-r2\nA:x86_64\no:musl\n\n",
    "app/lib/python3.12/site-packages/jinja2-2.4.1.dist-info/METADATA": b"Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.4.1\n",
}
"""The files of an image whose system is no longer supported, with an old package whose flaws have a fix."""


def layer(files: dict[str, bytes], pack: str = "gz") -> bytes:
    """One layer: a tar of `files`."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=f"w:{pack}") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def digest(data: bytes) -> str:
    """As an image names its parts."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def parts_of(layers: list[bytes], arch: str = "amd64", history: bool = True) -> tuple[dict[str, bytes], dict]:
    """The parts of one architecture, and its manifest's descriptor."""
    diffs = []
    for data in layers:
        diffs.append(digest(gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data))
    config = json.dumps(
        {
            "os": "linux",
            "architecture": arch,
            "rootfs": {"type": "layers", "diff_ids": diffs},
            "config": {},
            "history": [{"created_by": "COPY . / # buildkit"}] * len(layers) if history else [],
        }
    ).encode()

    def described(kind: str, data: bytes) -> dict:
        """One part's descriptor."""
        return {"mediaType": kind, "digest": digest(data), "size": len(data)}

    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": images.MANIFEST,
            "config": described(images.CONFIG, config),
            "layers": [described(f"{images.LAYER}+gzip", d) for d in layers],
        }
    ).encode()
    blobs = {digest(d): d for d in (*layers, config, manifest)}
    return blobs, {**described(images.MANIFEST, manifest), "platform": {"os": "linux", "architecture": arch}}


def oci(blobs: dict[str, bytes], tops: list[dict]) -> bytes:
    """An image's file in the current format."""
    files = {f"blobs/sha256/{k.split(':')[1]}": v for k, v in blobs.items()}
    files["index.json"] = json.dumps({"schemaVersion": 2, "manifests": tops}).encode()
    files["oci-layout"] = images.LAYOUT.encode()
    return layer(files, "")


def older(layers: list[bytes]) -> bytes:
    """The same in Docker's older format."""
    files = {f"l{n}/layer.tar": d for n, d in enumerate(layers)}
    files["c.json"] = json.dumps({"os": "linux", "architecture": "amd64", "rootfs": {"type": "layers"}}).encode()
    files["manifest.json"] = json.dumps([{"Config": "c.json", "RepoTags": ["x:1"], "Layers": [f"l{n}/layer.tar" for n in range(len(layers))]}]).encode()  # fmt: skip
    return layer(files, "")


def take(tmp_path: Path, data: bytes, name: str = "i.tar") -> publication.Publication:
    """The copy of the image `data`."""
    base = tmp_path / "work"
    base.mkdir(parents=True)
    (tmp_path / name).write_bytes(data)
    return publication.take(tmp_path / name, base, ["usr/lib/*"])


LAYERS = [
    layer({"app/.env": b"old", "app/a.txt": b"first", "tmp/x/y.txt": b"y", "usr/lib/z.txt": b"z"}),
    layer({"app/.wh..env": b"", "app/a.txt": b"second", "tmp/x/.wh..wh..opq": b"", "app/b.txt": b"b"}),
]
"""A file deleted, one replaced, a folder emptied, and one of the system's."""


@pytest.mark.parametrize("form", ["oci", "older"])
def test_what_a_later_layer_hides_is_read_too(tmp_path: Path, form: str) -> None:
    """It still ships; its path says that the image as it runs does not show it."""
    if form == "oci":
        blobs, top = parts_of(LAYERS)
        pub = take(tmp_path, oci(blobs, [top]))
        assert pub.digests == [top["digest"]]
    else:
        pub = take(tmp_path, older(LAYERS))
    assert not pub.unread and [i.platform for i in pub.images] == ["linux/amd64"]
    own = {n.removeprefix("i.tar!/") for n in pub.names if "json" not in n}
    assert own == {
        "app/a.txt",
        "app/b.txt",
        "(deleted by a later layer)/app/.env",
        "(deleted by a later layer)/tmp/x/y.txt",
        "(replaced by a later layer)/app/a.txt",
    }
    assert (pub.files / "i.tar!/app/a.txt").read_text() == "second"
    assert pub.system_names == ["i.tar!/usr/lib/z.txt"] and (pub.system / pub.system_names[0]).read_text() == "z"
    assert any("settings and history" in n for n in pub.names)


def test_every_architecture_is_taken_and_a_missing_one_is_said(tmp_path: Path) -> None:
    """Each in a folder of its own that holds nothing of the others; the same file is read once."""
    one, first = parts_of([layer({"app/a.txt": b"same", "app/b.txt": b"1"})])
    two, second = parts_of([layer({"app/a.txt": b"same", "app/b.txt": b"2"})], "arm64")
    absent = {**first, "digest": digest(b"?"), "platform": {"os": "linux", "architecture": "s390x"}}
    index = json.dumps({"schemaVersion": 2, "manifests": [first, second, absent]}).encode()
    top = {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest(index), "size": len(index)}
    pub = take(tmp_path, oci({**one, **two, digest(index): index}, [top]))
    assert [i.platform for i in pub.images] == ["linux/amd64", "linux/arm64"] and pub.digests == [digest(index)]
    assert [len(list(i.layout.rglob("blobs/sha256/*"))) for i in pub.images] == [3, 3]
    assert pub.unread == {"i.tar!/linux/s390x": "it is not in this file"} and pub.part_missing
    assert "i.tar!/(another version)/app/b.txt" in pub.names and "i.tar!/(another version)/app/a.txt" not in pub.names


def test_an_image_that_is_not_what_it_says_is_not_sound(tmp_path: Path) -> None:
    """A layer with other content than its name says, and a file that would be written outside the image."""
    blobs, top = parts_of([layer({"../../evil.txt": b"x", "a.txt": b"a"}), layer({"b.txt": b"b"})])
    changed = digest(layer({"b.txt": b"b"}))
    blobs[changed] += b"more"
    pub = take(tmp_path, oci(blobs, [top]))
    assert set(pub.unread) == {"i.tar!/../../evil.txt", "i.tar!/linux/amd64, layer 2"}
    assert not list(tmp_path.rglob("evil.txt"))


def test_an_image_in_a_release_or_as_a_folder_is_found(tmp_path: Path) -> None:
    """A compressed one inside a folder of files too; an ordinary archive is not taken for one."""
    blobs, top = parts_of([layer({"app/a.txt": b"a"})])
    out = tmp_path / "release"
    (out / "unpacked").mkdir(parents=True)
    (out / "image.tar.gz").write_bytes(gzip.compress(oci(blobs, [top])))
    (out / "plain.tar").write_bytes(layer({"manifest.json": b"{}", "x.txt": b"x"}, ""))
    with tarfile.open(fileobj=io.BytesIO(oci(blobs, [top]))) as t:
        t.extractall(out / "unpacked", filter="data")
    base = tmp_path / "work"
    base.mkdir()
    pub = publication.take(out, base)
    assert sorted(i.name for i in pub.images) == ["image.tar.gz", "unpacked"] and not pub.unread
    assert "plain.tar!/x.txt" in pub.names and "unpacked!/app/a.txt" in pub.names


@pytest.mark.parametrize("name", ["docker:--help", "docker:", "docker:a b", "docker:$(x)"])
def test_only_an_image_s_name_reaches_docker(tmp_path: Path, name: str) -> None:
    """Never an option or anything else."""
    with pytest.raises(SecurityError, match="not the name of an image"):
        images.save(name, tmp_path / "x.tar")


# --- what the scanner says ------------------------------------------------------------
def report(**more) -> bytes:
    """A Trivy report on a system with one flaw fixed in one package, and one not fixed in another."""
    flaws = [
        {"VulnerabilityID": "CVE-1", "PkgID": "libc6@1", "PkgName": "libc6", "InstalledVersion": "1", "Severity": "CRITICAL"},
        {"VulnerabilityID": "CVE-2", "PkgID": "ssl@1", "PkgName": "ssl", "InstalledVersion": "1", "Severity": "MEDIUM", "FixedVersion": "2"},
        {"VulnerabilityID": "CVE-3", "PkgID": "ssl@1", "PkgName": "ssl", "InstalledVersion": "1", "Severity": "HIGH"},
    ]  # fmt: skip
    part = {
        "Target": "/tmp/x (debian 13)",
        "Class": "os-pkgs",
        "Vulnerabilities": flaws,
        "Packages": [{"ID": "libc6@1", "SrcName": "glibc"}],
    }
    whole = {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {"OS": {"Family": "debian", "Name": "13"}}, "Results": [part]}  # fmt: skip
    return json.dumps({**whole, **more}).encode()


def read(data: bytes) -> list[reports.Finding]:
    """What the report says."""
    return reports.read(definitions.load()["trivy"], "image-packages", data, Path("/x"))


def test_a_flaw_counts_as_serious_only_when_it_has_a_fix() -> None:
    """Its severity stays; what may stop the publication is the worst of those that are fixed."""
    found = {f.package: f for f in read(report())}
    assert set(found) == {"glibc", "ssl"} and all(f.path == reports.SYSTEM for f in found.values())
    assert (found["glibc"].severity, found["glibc"].fixable) == ("critical", "")
    assert (found["ssl"].severity, found["ssl"].fixable) == ("high", "medium")
    assert found["glibc"].title.endswith("no fix yet") and "1 fixed" in found["ssl"].title


def test_a_system_without_fixes_or_unknown_is_said() -> None:
    """It has no known flaws in the lists, and would look clean."""
    ended = read(report(Metadata={"OS": {"Family": "debian", "Name": "9", "EOSL": True}}, Results=[]))
    assert [(f.severity, f.fixable) for f in ended] == [("high", "high")] and "debian 9" in ended[0].title
    assert [next(iter(f.rules)) for f in read(report(Metadata={}, Results=[]))] == ["unknown-system"]
    with pytest.raises(SecurityError):
        read(report(ArtifactType="filesystem"))


def test_a_package_in_two_architectures_is_one_finding() -> None:
    """With the flaws and versions of both."""
    both = [*read(report()), *read(report().replace(b"CVE-3", b"CVE-4").replace(b'"1"', b'"1.1"'))]
    found = {f.package: f for f in reports.published(both, "", "SCAN-1")}
    assert len(found) == 2 and set(found["ssl"].rules) == {"CVE-2", "CVE-3", "CVE-4"}
    assert found["ssl"].versions == {"1", "1.1"}


# --- its list of vulnerabilities --------------------------------------------------------
def test_a_list_from_a_registry_is_checked_and_replaced_whole(tmp_path: Path, monkeypatch) -> None:
    """Its archive has the checksum its manifest gives, or the list already here stays."""
    monkeypatch.setenv("CATALYST_HOME", str(tmp_path))
    data = definitions.load()["trivy"].data
    assert data
    served: dict[str, bytes] = {}

    def serve(files: dict[str, bytes], honest: bool = True) -> None:
        """Put a list in the registry."""
        archive = layer(files)
        url = data.url.format(list="db", tag=2)
        served[url] = json.dumps({"layers": [{"digest": digest(archive)}]}).encode()
        served[url.replace("manifests/2", f"blobs/{digest(archive)}")] = archive if honest else archive + b"x"

    monkeypatch.setattr(store, "_fetch", lambda url, to, accept="": to.write_bytes(served[url]))
    serve({"metadata.json": b"1", "trivy.db": b"1"})
    store.refresh(data, "db")
    here = store.data_folder(data) / "db"
    assert sorted(p.name for p in here.iterdir()) == ["metadata.json", "trivy.db"] and not store.stale_lists(
        data, ["db"]
    )
    for bad in ({"metadata.json": b"2"}, {"other": b"2"}):
        serve(bad, honest="other" in bad)
        with pytest.raises(SecurityError):
            store.refresh(data, "db")
        assert (here / "metadata.json").read_bytes() == b"1" and [p.name for p in here.parent.iterdir()] == ["db"]


# --- the real tool ----------------------------------------------------------------------
@pytest.fixture
def ready(tools_home: Path, monkeypatch) -> definitions.Tool:
    """The installed tool."""
    monkeypatch.setenv("CATALYST_HOME", str(tools_home))
    tool = definitions.load()["trivy"]
    if why := store.problem(tool) or (tool.data and store.stale_lists(tool.data, ["db"])):
        need(f"trivy: {why}")
    return tool


def test_the_scanner_finds_old_packages_and_how_it_is_built(ready: definitions.Tool, tmp_path: Path) -> None:
    """In an image made here: an ended system, a package with a fix, and no user of its own; one that keeps no history says so."""
    blobs, top = parts_of([layer(OLD)])
    pub = take(tmp_path, oci(blobs, [top]))
    walls = runner.cage(runner.private(tmp_path / "probe"))

    def ran(command: list[str], name: str, where: Path) -> bytes:
        """One run's report."""
        done = runner.run(ready, command, where, where, tmp_path / name, "k", walls)
        assert done.outcome == "done", done.why
        return done.report

    layout = pub.images[0].layout
    found = reports.read(ready, "image-packages", ran(ready.run["image-packages"], "a", layout), layout)
    assert "end-of-life" in {r for f in found for r in f.rules}
    jinja = next(f for f in found if f.package.lower() == "jinja2")
    assert jinja.fixable and not jinja.path.startswith("/")
    built = reports.read(ready, "image-build", ran(ready.run["image-build"], "b", layout), layout)
    assert "DS-0002" in {r for f in built for r in f.rules} and {f.path for f in built} == {reports.BUILD}
    blobs, top = parts_of([layer(OLD)], history=False)
    silent = take(tmp_path / "silent", oci(blobs, [top])).images[0].layout
    built = reports.read(ready, "image-build", ran(ready.run["image-build"], "d", silent), silent)
    assert [r for f in built for r in f.rules] == ["no-build-history"]
    assert ready.contents
    listed = json.loads(ran(ready.contents, "c", layout))
    assert "jinja2" in {c["name"].lower() for c in listed["components"]}


def test_an_image_is_checked_by_the_command(deployment: Deployment, ready: definitions.Tool, tools_home: Path) -> None:
    """A secret a later layer deleted stops it, and so does a flaw with a fix; the list of its contents is written."""
    here = deployment.home / "security"
    if not here.exists():
        here.symlink_to(tools_home / "security", target_is_directory=True)
    first = layer(
        {**OLD, "app/.env": f"key = '{fake_secret()}'\n".encode(), "usr/share/x.txt": b"password = 'hunter2hunter2'\n"}
    )
    blobs, top = parts_of([first, layer({"app/.wh..env": b""})])
    (deployment.project / "image.tar").write_bytes(oci(blobs, [top]))
    done = deployment.run(
        "security", "publish-check", "image.tar", "--json", "--contents", "sbom", "--to", "example.org"
    )
    assert done.returncode == 2, done.stdout + done.stderr
    result = json.loads(done.stdout)
    assert result["complete"], result["not_checked"]
    assert result["publication"]["images"] == [{"platform": "linux/amd64", "digest": top["digest"]}]
    stopped = {(f["check"], f["place"]) for f in result["findings"] if f["blocks"]}
    assert ("secrets", "image.tar!/(deleted by a later layer)/app/.env:1") in stopped
    assert {"image-packages", "secrets"} == {c for c, _ in stopped}
    assert not any("usr/share" in p for _c, p in stopped) and fake_secret() not in done.stdout
    listed = json.loads(next((deployment.project / "sbom").iterdir()).read_text())
    assert listed["metadata"]["component"]["name"] == "image.tar"
