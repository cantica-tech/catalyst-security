"""Build `program/security.pyz`, the one file `catalyst security` runs: `src/` and `third_party/`, zipped.

The same sources always give the same bytes, so a reviewer can rebuild it and compare, and a machine that trusted it is
asked again only when something in it changed. `--check` compares without writing.
"""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "program" / "security.pyz"
MAIN = b"import sys\n\nfrom catalyst_security.cli import main\n\nsys.exit(main())\n"


def build() -> bytes:
    """The program's bytes."""
    parts = {"__main__.py": MAIN}
    for base, package in ((ROOT / "src", "catalyst_security"), (ROOT / "third_party", "yaml")):
        for f in (base / package).rglob("*"):
            if f.is_file() and (f.suffix in (".py", ".yaml") or f.name == "LICENSE"):
                parts[f.relative_to(base).as_posix()] = f.read_bytes().replace(b"\r\n", b"\n")
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:  # stored: zlib's output differs between versions
        for name in sorted(parts):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o644 << 16
            z.writestr(info, parts[name])
    return out.getvalue()


def main() -> int:
    """Write the program, or with `--check` say whether the one there is what the sources give."""
    built = build()
    if "--check" in sys.argv[1:]:
        same = PROGRAM.is_file() and PROGRAM.read_bytes() == built
        print("program/security.pyz matches its sources" if same else "program/security.pyz is out of date: build it")
        return 0 if same else 1
    PROGRAM.parent.mkdir(exist_ok=True)
    PROGRAM.write_bytes(built)
    print(f"{PROGRAM.relative_to(ROOT)}: {len(built)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
