"""A container image about to be published: each architecture put in a folder of its own for the image scanners, and the
files of every layer copied out for the others. What a later layer deletes or replaces still ships, so it is read too."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import IO, Any

from . import SecurityError, clean

LAYOUT = '{"imageLayoutVersion": "1.0.0"}'
"""What the file `oci-layout` says."""

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar"
"""The types written when an archive has Docker's older format, which names none."""

ENGINE = "docker:"
"""What a publication's path starts with when it is an image in Docker on this machine."""

DELETED, REPLACED, OTHER = "(deleted by a later layer)", "(replaced by a later layer)", "(another version)"
"""The folders of files that are not in the image as it runs."""

MAX_JSON = 32 << 20
"""How large an image's own description may be."""

_BLOB = re.compile(r"(?:.*/)?blobs/sha256/([0-9a-f]{64})")
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
_UNSAFE = re.compile(r'[\x00-\x1f<>:"\\|?*]')


@dataclass
class Image:
    """One architecture of an image."""

    name: str  # the file the image is in
    platform: str  # `linux/amd64`
    digest: str
    layout: Path  # an OCI layout that holds it and nothing else


@dataclass
class Taken:
    """What an image came to."""

    images: list[Image]
    digests: list[str]  # what a registry will name it by
    files: list[str]  # its own files
    system: list[str]  # those of its system and installed packages
    missing: dict[str, str]  # what could not be read -> why
    inside: list[str]  # the path of every file, archives not opened


class Room:
    """Where an image is unpacked, and how much still may be."""

    def __init__(self, store: Path, files: Path, system: Path, installed: list[str], spend: Callable[[int], None]):
        """`store` for its parts, `files` and `system` for its files; `installed` says which are the system's."""
        self.store, self.files, self.system, self.installed, self.spend = store, files, system, installed, spend
        self.blobs = store / "blobs"
        self.other = store / "other"

    def write(self, source: IO[bytes], to: Path) -> str:
        """Copy `source` to `to`, and return its SHA-256."""
        to.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        with to.open("wb") as f:
            while block := source.read(1 << 20):
                self.spend(len(block))
                digest.update(block)
                f.write(block)
        return digest.hexdigest()

    def blob(self, digest: str) -> Path | None:
        """A part of the image by its digest; None when the file does not hold it."""
        named = _DIGEST.fullmatch(digest)
        path = self.blobs / named[1] if named else None
        return path if path and path.is_file() else None

    def read(self, path: Path) -> Any:
        """A part that is JSON."""
        if path.stat().st_size > MAX_JSON:
            raise SecurityError("its description is too large")
        try:
            return json.loads(path.read_bytes())
        except ValueError:
            raise SecurityError("its description cannot be read") from None


def is_folder(folder: Path) -> bool:
    """Whether a folder is an image (an OCI layout)."""
    return (folder / "oci-layout").is_file() and (folder / "index.json").is_file()


def is_archive(path: Path) -> bool:
    """Whether a tar file is an image, as `docker save` or a build writes it."""
    try:
        if not tarfile.is_tarfile(path):
            return False
        with tarfile.open(path) as t:
            tops = {m.name.removeprefix("./") for m in t if m.isfile() and "/" not in m.name.removeprefix("./")}
            if {"oci-layout", "index.json"} <= tops:
                return True
            if "manifest.json" not in tops:
                return False
            entry = next(m for m in t if m.name.removeprefix("./") == "manifest.json")
            source = t.extractfile(entry) if entry.size <= MAX_JSON else None
            listed = json.load(source) if source else None
            return isinstance(listed, list) and all(isinstance(e, dict) and "Layers" in e for e in listed)
    except (OSError, EOFError, ValueError, tarfile.TarError):
        return False


def save(reference: str, to: Path) -> None:
    """Have Docker write an image it holds into the file `to`. Nothing is pulled: only what is here can be saved."""
    name = reference.removeprefix(ENGINE)
    if not re.fullmatch(r"[A-Za-z0-9][\w./:@-]*", name):
        raise SecurityError(f"{clean(name)} is not the name of an image")
    docker = shutil.which("docker")
    if not docker:
        raise SecurityError("docker is not installed here: give the image as a file (`docker save -o image.tar …`)")
    try:
        done = subprocess.run(
            [docker, "save", "-o", str(to), name],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=900,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise SecurityError(f"docker could not save {name}") from None
    if done.returncode != 0 or not to.is_file():
        raise SecurityError(f"docker could not save {name}: {clean(done.stderr, 200) or 'it gave no reason'}")


def _load(source: Path, room: Room) -> None:
    """Put the image's parts in the store. One whose content is not what its name says is left out, so it is missing."""

    def keep(name: str, data: IO[bytes]) -> None:
        """One file of the archive or folder."""
        named = _BLOB.fullmatch(name)
        if not named:
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if parts and ".." not in parts:
                room.write(data, room.other / "/".join(_UNSAFE.sub("_", p) for p in parts))
            return
        to = room.blobs / named[1]
        if room.write(data, to) != named[1]:
            to.unlink()

    if source.is_dir():
        for folder, _folders, names in os.walk(source):
            for n in names:
                path = Path(folder) / n
                if path.is_file() and not path.is_symlink():
                    with path.open("rb") as f:
                        keep(path.relative_to(source).as_posix(), f)
        return
    with tarfile.open(source) as t:
        for member in t.getmembers():
            # an older `docker save` links a layer it already wrote
            data = t.extractfile(member) if member.isfile() or member.issym() or member.islnk() else None
            if data:
                keep(member.name, data)


def _older(room: Room, entry: dict[str, Any]) -> dict[str, Any]:
    """Docker's older description of one image, as the descriptor of a manifest written for it."""

    def part(name: str, kind: str) -> dict[str, Any]:
        """One file it names, moved among the parts."""
        named = _BLOB.fullmatch(name)
        here = room.blobs / named[1] if named else room.other / name
        if ".." in name.split("/") or not here.is_file():
            raise SecurityError("a part it names is not in this file")
        with here.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        if not named:
            to = room.blobs / digest
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(here, to)  # another image in the file may name it too
        return {"mediaType": kind, "digest": f"sha256:{digest}", "size": (room.blobs / digest).stat().st_size}

    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": part(entry["Config"], CONFIG),
        "layers": [part(n, LAYER) for n in entry["Layers"]],
    }
    data = json.dumps(manifest).encode()
    digest = hashlib.sha256(data).hexdigest()
    (room.blobs / digest).write_bytes(data)
    return {"mediaType": MANIFEST, "digest": f"sha256:{digest}", "size": len(data)}


def _manifests(
    room: Room, described: dict[str, Any], out: Taken, name: str, depth: int = 0
) -> Iterator[dict[str, Any]]:
    """The descriptors of every manifest a descriptor leads to. One this file does not hold is missing."""
    platform = described.get("platform") or {}
    path = room.blob(str(described.get("digest")))
    if path is None:
        if platform.get("os") != "unknown":  # a build's own notes on an image that is missing itself
            out.missing[f"{name}!/{_platform(platform) or 'one of its images'}"] = "it is not in this file"
        return
    document = room.read(path)
    if "manifests" in document:
        if depth > 4:
            raise SecurityError("its lists of images are nested too deeply")
        for inner in document["manifests"]:
            yield from _manifests(room, inner, out, name, depth + 1)
        return
    yield described


def _platform(p: dict[str, Any]) -> str:
    """`linux/arm64/v8`; empty when nothing says it."""
    return clean("/".join(str(p[k]) for k in ("os", "architecture", "variant") if p.get(k)), 60)


def _layers(room: Room, layers: list[Path], out: Taken, name: str, seen: dict[str, set[str]]) -> None:
    """Copy the files of one architecture's layers, the last one first: that is the file as the image runs."""
    gone: set[str] = set()  # what the layers above delete
    hidden: set[str] = set()  # folders whose older content they hide
    there: set[str] = set()  # what they hold
    staged = room.store / "staged"
    for path in layers:
        deleted, emptied, held = set(), set(), set()
        with tarfile.open(path) as t:
            for member in t:
                parts = [_UNSAFE.sub("_", p) for p in member.name.split("/") if p not in ("", ".")]
                if not parts or ".." in parts:
                    if parts:
                        out.missing[f"{name}!/{clean(member.name)}"] = "it would be written outside its image"
                    continue
                inner = "/".join(parts)
                if parts[-1] == ".wh..wh..opq":
                    emptied.add("/".join(parts[:-1]))
                    continue
                if parts[-1].startswith(".wh."):
                    deleted.add("/".join([*parts[:-1], parts[-1][4:]]))
                    continue
                held.add(inner)
                source = t.extractfile(member) if member.isreg() else None
                if source is None:  # a folder, a device, or a link to a file read where it is
                    continue
                above = {"/".join(parts[:n]) for n in range(1, len(parts) + 1)}
                label = (
                    DELETED if above & gone or above & hidden or "" in hidden else REPLACED if inner in there else ""
                )
                digest = room.write(source, staged)
                if digest in seen.setdefault(inner, set()):
                    continue
                seen[inner].add(digest)
                _place(room, staged, inner, label, out, name)
        gone |= deleted
        hidden |= emptied
        there |= held


def _place(room: Room, staged: Path, inner: str, label: str, out: Taken, name: str) -> None:
    """Move one file where the tools that read it look."""
    system = any(fnmatchcase(inner, p) for p in room.installed)
    root, listed = (room.system, out.system) if system else (room.files, out.files)
    for n in range(1, 1000):
        folder = label or (OTHER if n > 1 else "")
        again = f"{folder[:-1]} {n})" if folder and n > 1 + (not label) else folder
        path = "/".join(p for p in (f"{name}!", again, inner) if p)
        to = root / path
        try:
            to.parent.mkdir(parents=True, exist_ok=True)
            if to.exists():
                continue
            staged.replace(to)
        except (FileExistsError, NotADirectoryError):  # a file here is a folder in another layer
            continue
        except OSError:
            break  # a name this system cannot write
        listed.append(path)
        out.inside.append(inner)
        return
    out.missing[f"{name}!/{clean(inner)}"] = "it could not be written here to be read"


def _alone(room: Room, described: dict[str, Any], parts: list[str], n: int) -> Path:
    """A layout that holds one architecture: its parts are the same files, not copies."""
    layout = room.store / f"image-{n}"
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    for digest in dict.fromkeys(parts):
        here = room.blob(digest)
        if here:
            try:
                os.link(here, blobs / here.name)
            except OSError:
                shutil.copyfile(here, blobs / here.name)
    kept = {k: described[k] for k in ("mediaType", "digest", "size") if k in described}
    (layout / "oci-layout").write_text(LAYOUT, encoding="utf-8")
    (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [kept]}), encoding="utf-8")
    return layout


def take(source: Path, name: str, room: Room) -> Taken:
    """Read the image `source`, a tar file or an OCI layout, published as `name`."""
    out = Taken([], [], [], [], {}, [])
    _load(source, room)
    try:
        index = room.other / "index.json"
        if index.is_file():
            tops = room.read(index)["manifests"]
            out.digests = [str(d["digest"]) for d in tops]
        else:
            tops = [_older(room, e) for e in room.read(room.other / "manifest.json")]
        seen: dict[str, set[str]] = {}
        used: set[str] = set()
        notes: set[str] = set()
        for top in tops:
            for described in _manifests(room, top, out, name):
                _one(room, described, out, name, seen, used, notes)
    except (KeyError, TypeError, AttributeError):
        raise SecurityError("its description is not one this version reads") from None
    _rest(room, out, name, used, notes)
    if not out.images:
        out.missing.setdefault(name, "no image in it could be read")
    return out


def _one(
    room: Room,
    described: dict[str, Any],
    out: Taken,
    name: str,
    seen: dict[str, set[str]],
    used: set[str],
    notes: set[str],
) -> None:
    """One manifest: an image, or something kept beside one, such as a signature or a build's own notes."""
    digest = str(described["digest"])
    path = room.blob(digest)
    if path is None or digest in used:
        return
    manifest = room.read(path)
    layers = manifest.get("layers") or []
    config = room.blob(str((manifest.get("config") or {}).get("digest")))
    try:
        settings = room.read(config) if config else {}
    except SecurityError:  # not an image's settings
        settings = {}
    beside = (described.get("annotations") or {}).get("vnd.docker.reference.type") or not (
        isinstance(settings, dict) and settings.get("rootfs")
    )
    if beside:  # its parts are read as files
        notes |= {str(layer.get("digest")) for layer in layers}
        return
    where = _platform(described.get("platform") or {}) or _platform(settings) or "unknown"
    found = []
    for n, layer in enumerate(layers, 1):
        blob = room.blob(str(layer.get("digest")))
        if blob is None:
            out.missing[f"{name}!/{where}, layer {n}"] = "it is not in this file"
        elif not tarfile.is_tarfile(blob):
            out.missing[f"{name}!/{where}, layer {n}"] = "it is compressed in a way this version cannot open"
            used.add(str(layer["digest"]))
        else:
            found.append(blob)
            used.add(str(layer["digest"]))
    used.add(digest)
    _layers(room, found[::-1], out, name, seen)
    parts = [digest, str(manifest["config"]["digest"]), *(str(x.get("digest")) for x in layers)]
    out.images.append(Image(name, where, digest, _alone(room, described, parts, len(out.images) + 1)))


def _rest(room: Room, out: Taken, name: str, used: set[str], notes: set[str]) -> None:
    """The parts that are not layers, copied as files: an image's settings and history, a build's notes, and whatever
    the file holds that no image in it uses. The notes name the authors of every package, like the packages do."""
    kept = [(p, f"parts/{p.name[:12]}") for p in sorted(room.blobs.glob("*")) if f"sha256:{p.name}" not in used]
    manifests = {i.digest: i for i in out.images}
    for i in out.images:
        path = room.blob(i.digest)
        if path:
            config = str(room.read(path)["config"]["digest"])
            manifests[config] = i
            kept.append((path, f"parts/{path.name[:12]}"))
    for path, plain in kept:
        inner = plain
        image = manifests.get(f"sha256:{path.name}")
        if image:
            what = "manifest" if image.digest == f"sha256:{path.name}" else "settings and history"
            inner = f"({what}, {image.platform.replace('/', '-')}).json"
        beside = f"sha256:{path.name}" in notes
        to = (room.system if beside else room.files) / f"{name}!" / inner
        to.parent.mkdir(parents=True, exist_ok=True)
        if not to.exists():
            shutil.copyfile(path, to)
            (out.system if beside else out.files).append(f"{name}!/{inner}")
    for path in sorted(p for p in room.other.rglob("*") if p.is_file() and p.name != "oci-layout"):
        with path.open("rb") as f:
            if (room.blobs / hashlib.file_digest(f, "sha256").hexdigest()).exists():  # already there as a part
                continue
        inner = f"parts/{path.relative_to(room.other).as_posix()}"
        to = room.files / f"{name}!" / inner
        to.parent.mkdir(parents=True, exist_ok=True)
        if not to.exists():
            shutil.copyfile(path, to)
            out.files.append(f"{name}!/{inner}")
