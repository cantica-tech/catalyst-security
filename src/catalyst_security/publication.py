"""What is about to be published: the exact files, copied to a private folder with every archive opened, and the text
of the documents beside them. What no tool can read is said, never passed over."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import tarfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import IO

from . import SecurityError, images
from .settings import Refusals

MAX_BYTES = 4 << 30
"""What the opened archives may come to: a few kilobytes can unpack into more than any disk holds."""

MAX_FILES = 200_000
"""How many files they may hold."""

MAX_DEPTH = 6
"""How many archives may be inside one another."""

DOCUMENTS = (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp")
"""Documents that are zip files inside: a tool reads each as one document."""

NAMES = "(file names)"
"""Stands for the list of the publication's file names, which may themselves say too much."""

BROKEN = (
    OSError, RuntimeError, ValueError, EOFError, NotImplementedError,
    zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile,
)  # fmt: skip
"""What opening a damaged archive, or one with a password, may raise."""

_UNSAFE = re.compile(r'[\x00-\x1f<>:"\\|?*]')


@dataclass
class Publication:
    """The files to check, and what could not be opened."""

    files: Path  # the copy, an opened archive being a folder named `<archive>!`
    text: Path  # the documents' text, and the file names
    names: list[str] = field(default_factory=list)
    unread: dict[str, str] = field(default_factory=dict)  # name -> why
    notes: list[str] = field(default_factory=list)
    count: int = 0  # files as published, before any archive is opened
    digest: str = ""  # tells whether what is published is what was checked
    left: int = 0  # bytes that may still be unpacked
    system: Path = Path()  # the files an image has from its system and installed packages
    system_names: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)  # which those are
    images: list[images.Image] = field(default_factory=list)
    digests: list[str] = field(default_factory=list)  # what a registry names them by
    inside: list[str] = field(default_factory=list)  # the paths in the images
    contents: list[tuple[str, dict]] = field(default_factory=list)  # platform -> what that image holds (SBOM)
    part_missing: bool = False  # an architecture or a layer is not there to be checked

    def shown(self, path: str) -> str:
        """A path in the copy or in the text as the file it belongs to: a document's parts are the document."""
        head, _bang, _rest = path.rpartition("!")
        while head:
            if (self.files / head).is_file():
                return head
            head, _bang, _rest = head.rpartition("!")
        return path


def _copy(source: IO[bytes], to: Path, pub: Publication) -> None:
    """Write one file out of an archive, within what may be unpacked."""
    to.parent.mkdir(parents=True, exist_ok=True)
    with to.open("xb") as f:
        while block := source.read(1 << 20):
            pub.left -= len(block)
            if pub.left < 0:
                raise SecurityError("it holds more than can be unpacked")
            f.write(block)


def _inside(folder: str, name: str, pub: Publication) -> str:
    """Where a member goes: never outside its archive's folder, never over another member."""
    parts = [_UNSAFE.sub("_", p) for p in PurePosixPath(name.replace("\\", "/")).parts if p not in ("/", ".", "")]
    if not parts or ".." in parts:
        raise SecurityError("it has a file that would be written outside it")
    out = f"{folder}/{'/'.join(parts)}"
    n = 1
    while (pub.files / out).exists():  # two names this system cannot tell apart
        n += 1
        out = f"{folder}/{'/'.join(parts)}~{n}"
    return out


def _members(path: Path, folder: str, pub: Publication) -> list[str] | None:
    """Unpack `path` into `folder` and return its files; None when it is not an archive this can open."""
    out: list[str] = []
    links = 0
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    links += 1
                    continue
                with z.open(info) as source:
                    out.append(_inside(folder, info.filename, pub))
                    _copy(source, pub.files / out[-1], pub)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            for member in t:
                if member.isdir():
                    continue
                source = t.extractfile(member) if member.isreg() else None
                if source is None:
                    links += 1
                    continue
                out.append(_inside(folder, member.name, pub))
                _copy(source, pub.files / out[-1], pub)
    else:
        with path.open("rb") as f:
            start = f.read(6)
        opener = {b"\x1f\x8b": gzip.open, b"BZ": bz2.open, b"\xfd7": lzma.open}.get(start[:2])
        if opener is None or (start[:2] == b"BZ" and start[:3] != b"BZh"):
            return None
        out.append(_inside(folder, path.stem or "content", pub))
        with opener(path, "rb") as source:
            _copy(source, pub.files / out[-1], pub)
    if links:
        pub.notes.append(f"{links} link{'s' * (links > 1)} inside an archive, not followed")
    return out


def _image(name: str, source: Path, pub: Publication, depth: int) -> None:
    """Add the image `source`, published as `name`: its own files are opened like any other."""

    def spend(size: int) -> None:
        """Count what is unpacked."""
        pub.left -= size
        if pub.left < 0:
            raise SecurityError("it holds more than can be unpacked")

    store = pub.files.parent / "images" / str(len(pub.digests) + len(pub.images) + len(pub.unread))
    while store.exists():
        store = store.with_name(f"{store.name}-")
    store.mkdir(parents=True)
    try:
        taken = images.take(source, name, images.Room(store, pub.files, pub.system, pub.installed, spend))
    except (SecurityError, *BROKEN) as exc:
        pub.unread[name] = str(exc) if isinstance(exc, SecurityError) else "it could not be opened (damaged)"
        pub.part_missing = True
        return
    pub.images += taken.images
    pub.digests += taken.digests
    pub.inside += taken.inside
    pub.system_names += taken.system
    pub.unread |= taken.missing
    pub.part_missing |= bool(taken.missing)
    if len(pub.names) + len(pub.system_names) + len(taken.files) > MAX_FILES:
        raise SecurityError(f"it has more than {MAX_FILES} files")
    for inner in taken.files:
        _open(inner, pub, depth + 1)


def _open(name: str, pub: Publication, depth: int) -> None:
    """Add the file `name`, opened when it is an archive."""
    path = pub.files / name
    if len(pub.names) >= MAX_FILES:
        raise SecurityError(f"it has more than {MAX_FILES} files")
    if depth < MAX_DEPTH and images.is_archive(path):
        _image(name, path, pub, depth)
        if name in pub.unread:
            pub.names.append(name)
        else:
            path.unlink()
        return
    if not name.lower().endswith(DOCUMENTS):
        folder = f"{name}!"
        try:
            found = _members(path, folder, pub) if depth < MAX_DEPTH else None
        except (SecurityError, *BROKEN) as exc:
            pub.unread[name] = (
                str(exc) if isinstance(exc, SecurityError) else "it could not be opened (damaged or locked)"
            )
            shutil.rmtree(pub.files / folder, ignore_errors=True)
            pub.names.append(name)
            return
        if found is not None:
            if not is_program(path):  # a program with an archive at its end is read as both
                path.unlink()
                for inner in found:
                    _open(inner, pub, depth + 1)
                return
            for inner in found:
                _open(inner, pub, depth + 1)
    pub.names.append(name)


def take(source: Path, base: Path, installed: list[str] | None = None) -> Publication:
    """Copy the file or folder `source` as it is, whatever git ignores, and open its archives and images. `installed`
    says which of an image's files are its system's and its packages'."""
    if not source.exists():
        raise SecurityError(f"{source.name} does not exist")
    pub = Publication(base / "files", base / "text", left=MAX_BYTES)
    pub.system, pub.installed = base / "system", installed or []
    pub.files.mkdir()
    pub.system.mkdir()
    pub.text.mkdir()
    found: list[tuple[str, Path]] = []
    whole = hashlib.sha256()
    if source.is_file():
        found.append((source.name, source))
    elif images.is_folder(source):
        pub.count = sum(p.is_file() for p in source.rglob("*"))
        _image(source.name, source, pub, 0)
    else:
        for folder, folders, names in os.walk(source):
            here = Path(folder)
            if images.is_folder(here):
                name = here.relative_to(source).as_posix()
                pub.count += sum(p.is_file() for p in here.rglob("*"))
                _image(name, here, pub, 0)
                folders.clear()
                for digest in pub.digests:
                    whole.update(f"{digest}  {name}\n".encode())
                continue
            for d in [d for d in folders if (here / d).is_symlink()]:
                pub.unread[(here / d).relative_to(source).as_posix()] = "it is a link"
            if ".git" in folders or ".git" in names:
                where = (here / ".git").relative_to(source).as_posix()
                pub.unread[where] = "a repository's whole history would be published with it"
                folders[:] = [d for d in folders if d != ".git"]
            folders.sort()
            found += [((here / n).relative_to(source).as_posix(), here / n) for n in sorted(names) if n != ".git"]
    for name, path in found:
        if path.is_symlink() or not path.is_file():
            pub.unread[name] = "it is a link" if path.is_symlink() else "it is not a file"
            continue
        copy = pub.files / name
        try:
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, copy)
            with copy.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
        except OSError:
            pub.unread[name] = "it could not be read"
            continue
        whole.update(f"{digest}  {name}\n".encode("utf-8", "surrogateescape"))
        pub.count += 1
        pub.digest = digest
        _open(name, pub, 0)
    if not source.is_file():
        pub.digest = whole.hexdigest()
    # a name is searched like a text, one a line
    listed = "\n".join([*pub.names, *pub.system_names]).encode("utf-8", "replace")
    (pub.text / NAMES).write_bytes(listed)
    if pub.system_names:
        pub.notes.append(
            f"{len(pub.system_names)} files of the image's system and installed packages: searched for secrets and "
            "listed terms, not for personal data"
        )
    return pub


def compiled_line(path: Path, line: int) -> bool:
    """Whether this line is code a build wrote: a script or style sheet with a thousand characters on it. Its numbers
    look like anybody's, and its words like names. A data file on one line is not code: it may hold people."""
    if path.suffix.lower() not in (".js", ".mjs", ".cjs", ".css"):
        return False
    try:
        with path.open("rb") as f:
            return any(n == line and len(raw) > 1000 for n, raw in enumerate(f, 1))
    except OSError:
        return False


def is_program(path: Path) -> bool:
    """Whether a file is a compiled program or library, by its first bytes."""
    try:
        with path.open("rb") as f:
            return f.read(4)[:2] in (b"MZ", b"\x7fE", b"\xcf\xfa", b"\xca\xfe")
    except OSError:
        return False


def add_text(pub: Publication, printed: bytes, may_skip: list[str]) -> None:
    """Keep the text a tool printed for each document, and say which files it could not read. What it does not name, it
    did not read."""
    said = printed.decode("utf-8", "replace")
    known = {str(base / n): n for n in pub.names for base in (pub.files, pub.files.resolve())}
    parts = re.split(r"^=== FILE: (.*) ===\n", said, flags=re.MULTILINE)
    read: set[str] = set()
    media = 0
    for path, block in zip(parts[1::2], parts[2::2], strict=True):
        name = known.get(path)
        head, _gap, body = block.partition("\n\n")
        if name is None or name in read or "Status: Success" not in head:
            continue
        reader = next((ln for ln in head.splitlines() if ln.startswith("Processor: ")), "")
        if "Text" in reader:
            read.add(name)
        elif re.search(r"(image|audio|video)_metadata", reader):
            read.add(name)
            media += 1
        if "Plain Text" not in reader:
            to = pub.text / name
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_text(body, encoding="utf-8")
    for name in pub.names:
        if name in read or name in pub.unread or (pub.files / name).stat().st_size == 0:
            continue
        if not any(fnmatchcase(PurePosixPath(name).name.lower(), p.lower()) for p in may_skip):
            pub.unread[name] = "no tool here can read it"
    skipped = sum(any(fnmatchcase(PurePosixPath(n).name.lower(), p.lower()) for p in may_skip) for n in pub.names)
    if media:
        pub.notes.append(
            f"{media} image, sound or video file{'s' * (media > 1)}: only the metadata was read, not what they show or say"
        )
    if skipped:
        pub.notes.append(f"{skipped} file{'s' * (skipped > 1)} not read, as `publish.not_read` allows")


def _pattern(term: str) -> str:
    """A listed term as an expression: whole words, any spacing, `*` for the rest of a word, either way of writing an
    accented letter."""
    ways = []
    for form in dict.fromkeys((unicodedata.normalize("NFC", term), unicodedata.normalize("NFD", term))):
        words = []
        for word in form.split():
            safe = "".join(c if c.isalnum() or ord(c) > 127 else r"\S*" if c == "*" else f"\\{c}" for c in word)
            words.append(safe)
        ways.append(r"\s+".join(words))
    return rf"(?im)(?:^|[^\pL\pN\n])({'|'.join(ways)})(?:[^\pL\pN]|$)"


def terms_config(terms: Refusals) -> str:
    """The listed terms as a Betterleaks configuration, each known only by its colour and its number in the list."""
    out = ['title = "listed terms"']
    for colour in ("black", "red"):
        for n, term in enumerate(getattr(terms, colour), 1):
            if len(re.sub(r"[\W_]", "", term)) < 2:
                raise SecurityError(f"security/lists.yaml, `terms`: {colour} term no. {n} is too short to look for")
            rule = f"{colour}-{n}"
            out.append(
                f'\n[[rules]]\nid = "{rule}"\ndescription = "{rule}"\nregex = {json.dumps(_pattern(term), ensure_ascii=False)}'
            )
    return "\n".join(out) + "\n"
