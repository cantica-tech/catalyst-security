"""Install every tool the module knows into `$CATALYST_HOME`, for its own tests: `install_tools.py [<list> …]`, the
lists being the vulnerability lists to download too. A project uses `catalyst security setup`, which asks first."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "third_party")]


def main(lists: list[str]) -> int:
    """Install what is missing here, and say what is."""
    from catalyst_security import definitions, store

    for tool in definitions.load().values():
        if store.problem(tool):
            store.install(tool)
        print(f"{tool.name} {tool.version}: {store.problem(tool) or 'ready'}")
        if tool.data:
            for name in (n for n in lists if n in tool.data.lists):
                store.refresh(tool.data, name)
                print(f"the {name} list: ready")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
