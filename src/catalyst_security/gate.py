"""What a pull request brings: the files it would merge, as git has them, beside those it starts from."""

from __future__ import annotations

from pathlib import Path

from . import runner, scanning, snapshot
from .records import Match
from .settings import Settings


def look(root: Path, base: Path, start: str, last: str, fresh: bool) -> scanning.Scan:
    """Check the files of the pull request's last commit, and every commit it adds."""
    snap = snapshot.tree(root, last, runner.private(base / "files"))
    listed = base / "commits"
    listed.write_text(snapshot.commits(root, start, last), encoding="utf-8")
    return scanning.files(snap, runner.private(base / "last"), root, str(listed), fresh, last=last)


def compare(root: Path, base: Path, start: str, matches: list[Match], rules: Settings) -> list[str]:
    """Let through what was there before the pull request, and return what could not be compared. The commit it starts
    from is checked only by the tools that found something no record covers."""
    # a secret in a commit it adds is new, whatever the files held before
    asked = [m for m in matches if m.state in ("new", "back", "changed") and not m.finding.past]
    checks = tuple(dict.fromkeys(m.finding.check for m in asked))
    if not checks:
        return []
    snap = snapshot.tree(root, start, runner.private(base / "before-files"))
    old = scanning.files(snap, runner.private(base / "before"), root, None, checks=checks)
    for m in asked:
        f = m.finding
        same = next((o for o in old.found if o.check == f.check and o.marks & f.marks), None)
        if same:
            old.found.remove(same)
            brought = {
                r: s for r, s in (m.fresh or f.rules).items() if not ({r} | f.also.get(r, set())) & set(same.rules)
            }
            m.before = not brought
            if f.refused:
                m.blocks = f.refused == "black"  # never, even where it already was
            elif f.check != "secrets" or rules.secrets != "always":  # one nobody has decided on blocks everyone
                m.blocks = rules.blocks_any(f, brought)
    # what could not be checked there is not known to be old, so it still blocks
    return [f"before the pull request, {line}" for line in (*old.incomplete, *old.unread)]
