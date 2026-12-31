"""Reading the tools' reports: every one becomes SARIF, then findings in the same shape whichever tool wrote it."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from . import SecurityError, clean
from .definitions import SEVERITIES, Tool

TITLES = {
    "secrets": "Possible secret ({})",
    "personal-data": "Possible personal data ({})",
    "metadata": "Hidden metadata ({})",
    "terms": "Listed term ({})",
}
"""How a finding is named where the tool's own words could quote what it found."""


@dataclass
class Finding:
    """One problem, wherever it was reported from."""

    check: str
    rules: dict[str, str]  # the tool's rule, or a dependency's advisories -> its severity
    path: str
    title: str
    tools: set[str]
    line: int = 0
    package: str = ""
    versions: set[str] = field(default_factory=set)  # of the package
    releases: set[str] = field(default_factory=set)  # the released versions that have it
    vague: bool = False  # a weak sign, in a file others or a build wrote: counted, and stops nothing
    fixed: set[str] | None = None  # the advisories a newer version fixes; None: the tool does not say
    also: dict[str, set[str]] = field(default_factory=dict)  # an advisory -> its other names
    commit: str = ""  # a secret found in the history: the commit that has it
    marks: set[str] = field(default_factory=set)  # what a later scan recognizes it by, in the files
    past: set[str] = field(default_factory=set)  # the same, in the history
    model: str = ""  # the AI model it names
    refused: str = ""  # `black` or `red`: decided on in the project's lists, never as a finding
    value: str = ""  # tells copies of one secret apart from two secrets; random per scan, never shown or kept

    @property
    def severity(self) -> str:
        """The most serious of its rules."""
        return min(self.rules.values(), key=SEVERITIES.index)

    @property
    def fixable(self) -> str:
        """The most serious of its rules that a newer version fixes; empty when none is."""
        known = [s for r, s in self.rules.items() if self.fixed is None or r in self.fixed]
        return min(known, key=SEVERITIES.index, default="")

    def name_package(self) -> None:
        """Say in its title which versions have how many vulnerabilities."""
        n = len(self.rules)
        self.title = (
            f"{self.package} {', '.join(sorted(self.versions))}: {n} known vulnerabilit{'ies' if n > 1 else 'y'}"
        )
        if self.fixed is not None:
            some = "" if len(self.fixed) == n == 1 else "all " if len(self.fixed) == n else f"{len(self.fixed)} "
            self.title += f", {some}fixed in a newer version" if self.fixed else ", no fix yet"

    @property
    def place(self) -> str:
        """Where it is, for a person."""
        if self.releases:
            path = self.path.removeprefix("!/")
            what = f"{path} ({self.package})" if self.package else path
            return f"{what} in release {', '.join(sorted(self.releases))}"
        if self.package:
            return f"{self.path} ({self.package})"
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where} in commit {self.commit[:12]}" if self.commit and not self.marks else where


def betterleaks(report: dict[str, Any], _check: str) -> dict[str, Any]:
    """A Betterleaks report as SARIF. It changes the format and judges nothing."""
    if (report.get("scan") or {}).get("state") != "complete":
        raise SecurityError("it says it did not finish")
    results = []
    for f in report["findings"]:
        where = {
            "artifactLocation": {"uri": f["location"]["path"]},
            "region": {"startLine": f["location"]["start_line"]},
        }
        results.append(
            {
                "ruleId": f["rule_id"],
                "message": {"text": f["description"]},
                "locations": [{"physicalLocation": where}],
                "properties": {
                    "confidence": f.get("confidence", ""),
                    "commit": (f.get("attributes") or {}).get("git.sha", ""),
                    "value": f["match"].get("fingerprint", ""),
                },
            }
        )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "betterleaks"}}, "results": results}]}


def ferret(report: dict[str, Any], _check: str) -> dict[str, Any]:
    """A Ferret Scan report as SARIF. Its own SARIF has no place for the kind of check that found something."""
    results = []
    for f in report["results"]:
        where = {"artifactLocation": {"uri": f["filename"]}, "region": {"startLine": f["line_number"]}}
        kind = f"{f['validator'].lower()}:{f['type']}"
        shown = "" if f["text"] == "[HIDDEN]" else f["text"]
        results.append(
            {
                "ruleId": kind,
                "message": {"text": kind},
                "locations": [{"physicalLocation": where}],
                "properties": {"confidence": f["confidence_level"], "value": shown},
            }
        )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "ferret-scan"}}, "results": results}]}


def trivy(report: dict[str, Any], check: str) -> dict[str, Any]:
    """A Trivy report on an image as SARIF. Its own SARIF does not say which source a system package comes from, nor
    that the system itself no longer gets fixes, nor that an image does not say how it was built."""
    if report["SchemaVersion"] != 2 or report["ArtifactType"] not in ("container_image", "cyclonedx"):
        raise SecurityError("it is not a report on an image that this version reads")
    results: list[dict[str, Any]] = []

    def add(rule: str, text: str, path: str, severity: str, **more: Any) -> None:
        """One result."""
        where = {"artifactLocation": {"uri": path}}
        results.append(
            {
                "ruleId": rule,
                "message": {"text": text},
                "locations": [{"physicalLocation": where}],
                "properties": {"severity": severity, **more},
            }
        )

    parts = report.get("Results") or []
    system = (report.get("Metadata") or {}).get("OS") or {}
    if check == "image-build":
        if not any(r["Class"] == "config" for r in parts):
            add("no-build-history", "The image does not say how it was built: that was not checked", BUILD, "LOW")
    else:
        named = f"{system.get('Family', '')} {system.get('Name', '')}".strip()
        if system.get("EOSL"):
            add("end-of-life", f"{named} no longer gets security fixes: build on a newer one", SYSTEM, "HIGH")
        elif not named:
            add("unknown-system", "No system this tool knows: only language packages were checked", SYSTEM, "LOW")
    for part in parts:
        source = {p.get("ID"): p.get("SrcName") for p in part.get("Packages") or []}
        path = SYSTEM if part["Class"] == "os-pkgs" else str(part["Target"]).lstrip("/")
        for v in part.get("Vulnerabilities") or []:
            package = {
                "name": source.get(v.get("PkgID")) or v["PkgName"],
                "version": v["InstalledVersion"],
                "fixed": bool(v.get("FixedVersion")),
            }
            add(v["VulnerabilityID"], "", path, v["Severity"], package=package)
        for m in part.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") == "FAIL":
                add(m["ID"], m["Title"], BUILD, m["Severity"])
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "trivy"}}, "results": results}]}


SYSTEM, BUILD = "system packages", "how it is built"
"""Where a finding is when no one file of the image holds it."""

CONVERTERS = {"betterleaks": betterleaks, "ferret": ferret, "trivy": trivy}
"""How a report that is not SARIF becomes one."""


def _runs(tool: Tool, check: str, report: bytes) -> list[dict[str, Any]]:
    """The report's runs, refused when any of them says it did not complete."""
    try:
        sarif = json.loads(report)
        if convert := CONVERTERS.get(tool.report["format"]):
            sarif = convert(sarif, check)
        runs = sarif["runs"]
        if sarif["version"] != "2.1.0" or not runs:
            raise SecurityError("its report is not the SARIF this version reads")
        for run in runs:
            if not isinstance(run["results"], list):
                raise SecurityError("its report has no results")
            for call in run.get("invocations") or []:
                errors = [
                    n for n in call.get("toolExecutionNotifications") or [] if n.get("level", "warning") == "error"
                ]
                if call.get("executionSuccessful") is False or errors:
                    raise SecurityError("its report says something went wrong")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SecurityError(f"its report cannot be read ({type(exc).__name__})") from None
    return runs


def _severity(tool: Tool, result: dict[str, Any], rule: dict[str, Any], rule_id: str) -> str:
    """One of the four severities, from the tool's own words as its definition translates them."""
    said = tool.severity
    for pattern, severity in said.get("rules", {}).items():
        if fnmatchcase(rule_id, pattern):
            return severity
    source = said["from"]
    if source == "security-severity":
        raw = (result.get("properties") or {}).get(source) or (rule.get("properties") or {}).get(source)
        try:
            score = float(str(raw))
        except (TypeError, ValueError):
            return said["default"]
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    if source == "level":
        word = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
    else:
        word = (result.get("properties") or {}).get(source.removeprefix("property:"))
    return said.get("map", {}).get(str(word).lower(), said["default"])


def _path(uri: str, target: Path) -> str:
    """A reported file as its path from the project's root."""
    raw = urllib.parse.unquote(urllib.parse.urlsplit(uri).path) if uri.startswith("file:") else uri
    if re.match(r"/[A-Za-z]:", raw):  # file:///C:/…
        raw = raw[1:]
    path = Path(raw)
    if not path.is_absolute() and not raw.startswith("/"):  # on Windows a path without a drive is not absolute
        if ".." in path.parts:
            raise SecurityError("its report names a file outside what it was given")
        return path.as_posix().removeprefix("./")
    for base in (target, target.resolve()):
        if path.is_relative_to(base):
            return path.relative_to(base).as_posix()
    raise SecurityError("its report names a file outside what it was given")


def _mark(*parts: object) -> str:
    """A short, stable name for a place and a rule."""
    return hashlib.sha256("\0".join(str(p) for p in parts).encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _text_of(target: Path, path: str, line: int) -> str:
    """The reported line without its indentation, so a finding is recognized after it moves."""
    try:
        with (target / path).open("rb") as f:
            for n, raw in enumerate(f, 1):
                if n == line:
                    return raw.decode("utf-8", "replace").strip()
    except OSError:
        pass
    return ""


def read(tool: Tool, check: str, report: bytes, target: Path) -> list[Finding]:
    """What `tool` found for `check`, dependencies grouped by lock file and package."""
    out: list[Finding] = []
    packages: dict[tuple[str, str], Finding] = {}
    for run in _runs(tool, check, report):
        rules = (run.get("tool") or {}).get("driver", {}).get("rules") or []
        known = {r.get("id"): r for r in rules}
        for result in run["results"]:
            try:
                text = result["message"].get("text", "")
                spot = result["locations"][0]["physicalLocation"]
                path = _path(spot["artifactLocation"]["uri"], target)
                line = int((spot.get("region") or {}).get("startLine") or 0)
                rule_id = result.get("ruleId") or rules[result["ruleIndex"]]["id"]
            except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
                raise SecurityError(f"its report has a result without a place or rule ({type(exc).__name__})") from None
            severity = _severity(tool, result, known.get(rule_id, {}), rule_id)
            given = (result.get("properties") or {}).get("package")
            if tool.package or given:
                named = given or re.match(str(tool.package), text)
                if not named:
                    raise SecurityError("its report names a dependency in a way its definition does not know")
                key = (path, named["name"])
                found = packages.get(key)
                if found is None:
                    found = packages[key] = Finding(check, {}, path, "", {tool.name}, package=named["name"])
                    found.marks = {_mark(check, *key)}
                    out.append(found)
                found.rules[rule_id] = min(severity, found.rules.get(rule_id, severity), key=SEVERITIES.index)
                found.also[rule_id] = set(known.get(rule_id, {}).get("deprecatedIds") or ())
                found.versions.add(named["version"])
                if given:  # one advisory may be fixed for one of its packages only: then there is a fix
                    found.fixed = (found.fixed or set()) | ({rule_id} if given["fixed"] else set())
                continue
            extra = result.get("properties") or {}
            # a secret scanner's own words may quote the secret: the rule's name says enough
            title = TITLES[check].format(rule_id) if check in TITLES else clean(text, 160) or rule_id
            if rule_id.startswith("intellectual_property:"):
                title = "Notice of rights or confidentiality"
            if check == "models":  # the rules' message is the name itself; two of them may know it
                if not any((f.path, f.line, f.model) == (path, line, text) for f in out):
                    out.append(Finding(check, {rule_id: severity}, path, title, {tool.name}, line, model=text))
                continue
            commit = str(extra.get("commit") or "")
            value = str(extra.get("value") or "")
            out.append(Finding(check, {rule_id: severity}, path, title, {tool.name}, line, commit=commit, value=value))
    for found in packages.values():
        found.name_package()
    return out


def mark(findings: list[Finding], target: Path) -> None:
    """Give each finding what a later scan recognizes it by. A secret's line is never part of it, not even hashed: a
    short password can be guessed from its hash. Two alike in one file are told apart by their order."""
    seen: Counter[tuple[str, ...]] = Counter()
    for f in sorted(findings, key=lambda f: (f.path, f.line)):
        if f.package:
            continue
        rule = f.model or next(iter(f.rules))
        if f.commit:
            where = (f.check, f.path, rule, f.commit)
            seen[where] += 1
            f.past.add(_mark(*where, seen[where]))
            continue
        line = _text_of(target, f.path, f.line) if f.check not in TITLES and not f.model else ""
        where = (f.check, f.path, rule, line)
        seen[where] += 1
        f.marks.add(_mark(*where, seen[where]))


def published(findings: list[Finding], single: str, label: str) -> list[Finding]:
    """The findings of a publication, one for one thing in one file, each with its marks. `single` is the name of a
    publication that is one file: its next version has another name and is still the same publication."""
    out: dict[tuple[str, ...], Finding] = {}
    for f in findings:
        rule = f.package or next(iter(f.rules))
        apart = "" if f.check in ("terms", "metadata") else f.value or str(f.line)
        key = (f.check, f.path, rule, apart)
        if key in out:
            out[key].tools |= f.tools
            out[key].vague &= f.vague  # one plain place is enough
            out[key].releases |= f.releases
            if f.package:  # the same package in another architecture
                same = out[key]
                for r, severity in f.rules.items():
                    same.rules[r] = min(severity, same.rules.get(r, severity), key=SEVERITIES.index)
                same.versions |= f.versions
                same.fixed = (same.fixed or set()) | (f.fixed or set())
                same.name_package()
        else:
            out[key] = f
    seen: Counter[tuple[str, ...]] = Counter()
    for f in out.values():
        path = f.path.removeprefix(single) if single else f.path
        where = (label, f.check, path, f.package or next(iter(f.rules)))
        seen[where] += 1
        f.marks = {f"p:{_mark(*where, seen[where])}"}
    return list(out.values())


def merge(findings: list[Finding]) -> list[Finding]:
    """One finding for one problem: a secret in the files and in the history, or a line two tools reported."""
    out: list[Finding] = []
    by_place: dict[tuple[str, ...], Finding] = {}
    by_value: dict[tuple[str, ...], Finding] = {}
    for f in sorted(findings, key=lambda f: bool(f.commit)):  # the files first
        value = (f.path, next(iter(f.rules)), f.value)
        place = (f.check, f.path, str(f.line))
        same = by_value.get(value) if f.value and f.commit else None
        if same is None and f.check == "secrets" and not f.commit:
            other = by_place.get(place)
            same = other if other and not (f.tools & other.tools) else None
        if same is None:
            out.append(f)
            if f.check == "secrets":
                by_value.setdefault(value, f) if f.value else None
                by_place.setdefault(place, f) if not f.commit else None
            continue
        same.tools |= f.tools
        same.marks |= f.marks
        same.past |= f.past
        for rule, severity in f.rules.items():
            same.rules.setdefault(rule, severity)
    return out
