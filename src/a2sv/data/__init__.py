from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any


@lru_cache(maxsize=None)
def load_json(name: str) -> dict[str, Any]:
    ref = resources.files("a2sv.data").joinpath(name)
    return json.loads(ref.read_text(encoding="utf-8"))


__all__ = ["load_json"]
