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
    also: dict[str, set[str]] = field(default_factory=dict)  # an advisory -> its other names
    commit: str = ""  # a secret found in the history: the commit that has it
    marks: set[str] = field(default_factory=set)  # what a later scan recognizes it by, in the files
    past: set[str] = field(default_factory=set)  # the same, in the history
    value: str = ""  # tells copies of one secret apart from two secrets; random per scan, never shown or kept

    @property
    def severity(self) -> str:
        """The most serious of its rules."""
        return min(self.rules.values(), key=SEVERITIES.index)

    @property
    def place(self) -> str:
        """Where it is, for a person."""
        if self.package:
            return f"{self.path} ({self.package})"
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where} in commit {self.commit[:12]}" if self.commit and not self.marks else where


def betterleaks(report: dict[str, Any]) -> dict[str, Any]:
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


def ferret(report: dict[str, Any]) -> dict[str, Any]:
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


CONVERTERS = {"betterleaks": betterleaks, "ferret": ferret}
"""How a report that is not SARIF becomes one."""


def _runs(tool: Tool, report: bytes) -> list[dict[str, Any]]:
    """The report's runs, refused when any of them says it did not complete."""
    try:
        sarif = json.loads(report)
        if convert := CONVERTERS.get(tool.report["format"]):
            sarif = convert(sarif)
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
    versions: dict[tuple[str, str], set[str]] = {}
    for run in _runs(tool, report):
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
            if tool.package:
                named = re.match(tool.package, text)
                if not named:
                    raise SecurityError("its report names a dependency in a way its definition does not know")
                key = (path, named["name"])
                found = packages.get(key)
                if found is None:
                    found = packages[key] = Finding(check, {}, path, "", {tool.name}, package=named["name"])
                    found.marks = {_mark(check, *key)}
                    out.append(found)
                found.rules[rule_id] = severity
                found.also[rule_id] = set(known.get(rule_id, {}).get("deprecatedIds") or ())
                versions.setdefault(key, set()).add(named["version"])
                continue
            extra = result.get("properties") or {}
            # a secret scanner's own words may quote the secret: the rule's name says enough
            title = TITLES[check].format(rule_id) if check in TITLES else clean(text, 160) or rule_id
            if rule_id.startswith("intellectual_property:"):
                title = "Notice of rights or confidentiality"
            commit = str(extra.get("commit") or "")
            value = str(extra.get("value") or "")
            out.append(Finding(check, {rule_id: severity}, path, title, {tool.name}, line, commit=commit, value=value))
    for key, found in packages.items():
        n = len(found.rules)
        found.title = f"{key[1]} {', '.join(sorted(versions[key]))}: {n} known vulnerabilit{'ies' if n > 1 else 'y'}"
    return out


def mark(findings: list[Finding], target: Path) -> None:
    """Give each finding what a later scan recognizes it by. A secret's line is never part of it, not even hashed: a
    short password can be guessed from its hash. Two alike in one file are told apart by their order."""
    seen: Counter[tuple[str, ...]] = Counter()
    for f in sorted(findings, key=lambda f: (f.path, f.line)):
        if f.package:
            continue
        rule = next(iter(f.rules))
        if f.commit:
            where = (f.check, f.path, rule, f.commit)
            seen[where] += 1
            f.past.add(_mark(*where, seen[where]))
            continue
        line = _text_of(target, f.path, f.line) if f.check not in TITLES else ""
        where = (f.check, f.path, rule, line)
        seen[where] += 1
        f.marks.add(_mark(*where, seen[where]))


def published(findings: list[Finding], single: str, label: str) -> list[Finding]:
    """The findings of a publication, one for one thing in one file, each with its marks. `single` is the name of a
    publication that is one file: its next version has another name and is still the same publication."""
    out: dict[tuple[str, ...], Finding] = {}
    for f in findings:
        rule = next(iter(f.rules))
        apart = "" if f.check in ("terms", "metadata") else f.value or str(f.line)
        key = (f.check, f.path, rule, apart)
        if key in out:
            out[key].tools |= f.tools
        else:
            out[key] = f
    seen: Counter[tuple[str, ...]] = Counter()
    for f in out.values():
        path = f.path.removeprefix(single) if single else f.path
        where = (label, f.check, path, next(iter(f.rules)))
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
