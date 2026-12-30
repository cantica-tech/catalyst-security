"""`catalyst security`: has existing tools check a project and keeps what they find as records. It detects nothing."""

from __future__ import annotations


class SecurityError(Exception):
    """Something stopped the command: said in one line, exit code 1, never reported as a clean result."""


def clean(text: object, limit: int = 300) -> str:
    """`text` on one line without control characters: file names and tool messages come from what is being checked."""
    line = " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())
    return line if len(line) <= limit else f"{line[: limit - 1]}…"
