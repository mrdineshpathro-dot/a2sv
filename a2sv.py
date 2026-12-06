#!/usr/bin/env python3
"""A2SV v2.0 backward-compatible launcher & source-tree module bridge.

Supports `python a2sv.py -t example.com` (v1.x flags) and `python a2sv.py scan ...`,
and ensures `import a2sv` from a repository checkout resolves to `src/a2sv`.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir():
    if str(_SRC) not in sys.path:
        sys.path.insert(0, str(_SRC))
    if __name__ == "a2sv":
        __path__ = [str(_SRC / "a2sv")]  # type: ignore[name-defined]  # treat shim as package root
        _init = (_SRC / "a2sv" / "__init__.py").read_text(encoding="utf-8")
        exec(compile(_init, str(_SRC / "a2sv" / "__init__.py"), "exec"), globals())

if __name__ == "__main__":
    from a2sv.cli import main

    main()
