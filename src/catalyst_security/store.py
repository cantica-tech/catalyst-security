"""The tools and public lists on this machine: `$CATALYST_HOME/security/`, shared by every project.

A tool reads everything a project has, so each one is a download whose SHA-256 its definition pins, checked when it
arrives and again before every scan. The lists change daily and have no checksum: they come over https from the host the
definition names, and must open as an archive.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import ssl
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from fnmatch import fnmatchcase
from pathlib import Path

from . import SecurityError
from .definitions import Asset, Data, Tool, system


def root() -> Path:
    """Where the tools and lists are kept."""
    return Path(os.environ.get("CATALYST_HOME") or Path.home() / ".catalyst") / "security"


def tool_folder(tool: Tool) -> Path:
    """One version of one tool: another version sits beside it."""
    return root() / "tools" / tool.name / tool.version


def program(tool: Tool) -> Path:
    """The tool's program on this machine, installed or not."""
    return tool_folder(tool) / (f"{tool.name}.exe" if system().startswith("windows") else tool.name)


def data_folder(data: Data) -> Path:
    """Where a tool's public lists are."""
    return root() / "data" / data.name


def _digest(path: Path) -> str:
    """A file's SHA-256; empty when there is no file."""
    try:
        with path.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
    except OSError:
        return ""


def _extract(archive: Path, member: str) -> bytes:
    """One file of an archive, read into memory: nothing else in it is ever written."""
    try:
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as z:
                return z.read(member)
        with tarfile.open(archive) as t:
            found = next((m for m in t if m.isfile() and m.name.removeprefix("./") == member), None)
            handle = t.extractfile(found) if found else None
            if handle:
                return handle.read()
    except (KeyError, OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise SecurityError(f"{archive.name} cannot be opened: {exc}") from None
    raise SecurityError(f"{archive.name} has no {member}")


def problem(tool: Tool) -> str | None:
    """Why this tool cannot run here as pinned; None when it can."""
    asset = tool.assets.get(system())
    if asset is None:
        return f"it has no version for this system ({system()})"
    here = program(tool)
    if not here.is_file():
        return "it is not installed: `catalyst security setup`"
    changed = "it is not the file its definition pins: `catalyst security setup` installs it again"
    if asset.member is None:
        if _digest(here) != asset.sha256:
            return changed
    else:
        archive = tool_folder(tool) / asset.file
        if _digest(archive) != asset.sha256:
            return changed
        if hashlib.sha256(_extract(archive, asset.member)).hexdigest() != _digest(here):
            return changed
    if any(_digest(tool_folder(tool) / "files" / name) != f.sha256 for name, f in tool.files.items()):
        return "its rules are not the ones its definition pins: `catalyst security setup` installs them again"
    return None


def _fetch(url: str, to: Path, accept: str = "*/*") -> None:
    """Download `url` into `to`, whole or not at all. The request carries a generic client name, the format wanted and
    nothing else."""
    to.parent.mkdir(parents=True, exist_ok=True)
    part = to.with_name(f"{to.name}.{os.getpid()}.part")
    request = urllib.request.Request(url, headers={"User-Agent": "catalyst-security", "Accept": accept})  # noqa: S310 - https, pinned
    try:
        with urllib.request.urlopen(request, timeout=60, context=ssl.create_default_context()) as r:  # noqa: S310
            if not r.geturl().startswith("https://"):
                raise SecurityError(f"{url} led away from https")
            with part.open("wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
            size = r.headers.get("Content-Length")
        if size and part.stat().st_size != int(size):
            raise SecurityError(f"{url} arrived incomplete")
        part.replace(to)
    except (urllib.error.URLError, OSError) as exc:
        raise SecurityError(f"{url} could not be downloaded: {exc}") from None
    finally:
        part.unlink(missing_ok=True)


def _fetch_pinned(asset: Asset, to: Path) -> None:
    """Download a pinned file; one with another checksum is deleted, never kept or run."""
    _fetch(asset.url, to)
    if (found := _digest(to)) != asset.sha256:
        to.unlink(missing_ok=True)
        raise SecurityError(f"{asset.url} is not the file its definition pins (SHA-256 {found}): not installed")


def install(tool: Tool) -> None:
    """Install the pinned version for this system."""
    asset = tool.assets.get(system())
    if asset is None:
        raise SecurityError(f"{tool.name} has no version for this system ({system()})")
    here = program(tool)
    if asset.member is None:
        _fetch_pinned(asset, here)
    else:
        archive = tool_folder(tool) / asset.file
        _fetch_pinned(asset, archive)
        here.write_bytes(_extract(archive, asset.member))
    here.chmod(0o755)
    for name, extra in tool.files.items():
        _fetch_pinned(extra, tool_folder(tool) / "files" / name)


def needed_lists(data: Data, files: list[str]) -> list[str]:
    """The lists these files call for, by their names or paths."""
    names = [(f, f.rsplit("/", 1)[-1]) for f in files]
    return [
        name
        for name, patterns in data.lists.items()
        if any(fnmatchcase(path, p) or fnmatchcase(base, p) for path, base in names for p in patterns)
    ]


def _list_file(data: Data, name: str) -> Path:
    """Where one list is kept."""
    return data_folder(data) / data.path.format(list=name)


def stale_lists(data: Data, needed: list[str]) -> list[str]:
    """The lists missing here, or older than their definition allows. A date in the future counts as old."""
    out = []
    for name in needed:
        try:
            age = time.time() - _list_file(data, name).stat().st_mtime
        except OSError:
            out.append(name)
            continue
        if not -60 <= age <= data.max_age_hours * 3600:
            out.append(name)
    return out


def _refresh_from_registry(data: Data, name: str) -> None:
    """Download a list kept in a container registry: its manifest gives the checksum of the archive, which is opened
    beside the list already here and then takes its place."""
    here = _list_file(data, name).parent
    fresh, old = here.with_name(f"{here.name}.new"), here.with_name(f"{here.name}.old")
    for left in (fresh, old):
        shutil.rmtree(left, ignore_errors=True)
    fresh.mkdir(parents=True)
    manifest, archive = fresh / "manifest", fresh / "archive"
    url = data.url.format(list=name, tag=data.tags[name])
    try:
        _fetch(url, manifest, "application/vnd.oci.image.manifest.v1+json")
        parts = json.loads(manifest.read_bytes())["layers"]
        kind, _colon, wanted = parts[0]["digest"].partition(":")
        if len(parts) != 1 or kind != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", wanted):
            raise SecurityError(f"the {name} list of {data.name} is not described as expected")
        _fetch_pinned(Asset(f"{url.rsplit('/manifests/', 1)[0]}/blobs/sha256:{wanted}", wanted), archive)
        with tarfile.open(archive) as t:
            for member in t:
                source = t.extractfile(member) if member.isreg() else None
                if source and re.fullmatch(r"(\./)?[\w.-]+", member.name):
                    with (fresh / Path(member.name).name).open("wb") as f:
                        shutil.copyfileobj(source, f, 1 << 20)
        manifest.unlink()
        archive.unlink()
        if not (fresh / _list_file(data, name).name).is_file():
            raise SecurityError(f"the {name} list of {data.name} arrived without what it should hold")
        if here.exists():
            here.rename(old)
        fresh.rename(here)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, EOFError, tarfile.TarError):
        raise SecurityError(f"the {name} list of {data.name} arrived damaged") from None
    except OSError as exc:
        raise SecurityError(f"the {name} list of {data.name} could not be kept: {exc.strerror}") from None
    finally:
        for left in (fresh, old):
            shutil.rmtree(left, ignore_errors=True)


def refresh(data: Data, name: str) -> None:
    """Download one list; the one already here stays when the new one does not open."""
    if data.registry:
        _refresh_from_registry(data, name)
        return
    here = _list_file(data, name)
    fresh = here.with_name(f"{here.name}.new")
    try:
        _fetch(data.url.format(list=urllib.parse.quote(name)), fresh)
        with zipfile.ZipFile(io.BytesIO(fresh.read_bytes())) as z:
            if not z.namelist():
                raise SecurityError(f"the {name} list of {data.name} arrived empty")
        fresh.replace(here)
    except zipfile.BadZipFile:
        raise SecurityError(f"the {name} list of {data.name} arrived damaged") from None
    finally:
        fresh.unlink(missing_ok=True)
