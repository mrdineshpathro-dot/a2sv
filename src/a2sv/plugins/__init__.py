from __future__ import annotations

import importlib
import importlib.util
import inspect
import sys
from importlib import metadata
from pathlib import Path
from typing import Iterable

from a2sv.config import ScanConfig
from a2sv.plugins.base import CheckPlugin, ScanContext

_REGISTRY: dict[str, type[CheckPlugin]] = {}
_ALIASES: dict[str, str] = {}
_loaded_builtin = False
_loaded_entrypoints = False
_LOADED_FILES: dict[Path, tuple[int, int]] = {}


def register(cls: type[CheckPlugin]) -> type[CheckPlugin]:
    if not cls.id:
        raise ValueError(f"Plugin {cls.__name__} must define a non-empty id")
    key = cls.id.lower()
    if key in _REGISTRY and _REGISTRY[key] is not cls:
        raise ValueError(f"Duplicate plugin id: {key}")
    _REGISTRY[key] = cls
    _ALIASES[key] = key
    for alias in cls.aliases:
        _ALIASES[alias.lower()] = key
    return cls


def _ensure_builtins() -> None:
    global _loaded_builtin
    if _loaded_builtin:
        return
    _loaded_builtin = True
    from a2sv.plugins import certs, legacy, posture, vulns  # noqa: F401


def load_plugin_dir(path: str | Path) -> int:
    directory = Path(path)
    if not directory.exists():
        raise FileNotFoundError(f"Plugin directory not found: {directory}")
    count = 0
    for py_file in sorted(directory.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        resolved = py_file.resolve()
        st = resolved.stat()
        stamp = (st.st_mtime_ns, st.st_size)
        mod_name = f"a2sv_ext_{resolved.stem}"
        if _LOADED_FILES.get(resolved) == stamp and mod_name in sys.modules:
            continue
        spec = importlib.util.spec_from_file_location(mod_name, resolved)
        if spec and spec.loader:
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
            _LOADED_FILES[resolved] = stamp
            for _, obj in inspect.getmembers(mod, inspect.isclass):
                if (
                    issubclass(obj, CheckPlugin)
                    and obj is not CheckPlugin
                    and obj.__module__ == mod.__name__
                    and obj.id
                ):
                    register(obj)
                    count += 1
    return count


def load_entrypoint_plugins() -> int:
    global _loaded_entrypoints
    if _loaded_entrypoints:
        return 0
    _loaded_entrypoints = True
    count = 0
    try:
        eps = metadata.entry_points()
        group = eps.select(group="a2sv.plugins") if hasattr(eps, "select") else eps.get("a2sv.plugins", [])
        for ep in group:
            obj = ep.load()
            if inspect.isclass(obj) and issubclass(obj, CheckPlugin):
                register(obj)
                count += 1
            elif callable(obj):
                obj()
                count += 1
    except Exception:
        pass
    return count


def all_plugins(plugin_dirs: list[str] | None = None) -> dict[str, type[CheckPlugin]]:
    _ensure_builtins()
    load_entrypoint_plugins()
    for d in plugin_dirs or []:
        load_plugin_dir(d)
    return dict(_REGISTRY)


def resolve_names(names: Iterable[str], plugin_dirs: list[str] | None = None) -> list[str]:
    reg = all_plugins(plugin_dirs)
    resolved: list[str] = []
    unknown: list[str] = []
    for raw in names:
        for token in raw.split(","):
            tok = token.strip().lower()
            if not tok:
                continue
            if tok in ("all", "*"):
                resolved.extend(reg.keys())
            elif tok.startswith("tag:"):
                tag = tok[4:]
                resolved.extend(pid for pid, cls in reg.items() if tag in cls.tags or cls.category == tag)
            elif tok in _ALIASES:
                resolved.append(_ALIASES[tok])
            else:
                unknown.append(token.strip())
    if unknown:
        valid = ", ".join(sorted(reg))
        raise ValueError(f"Unknown plugin(s): {', '.join(unknown)}. Available: {valid}")
    return list(dict.fromkeys(resolved))


def select_plugins(config: ScanConfig, plugin_dirs: list[str] | None = None) -> list[CheckPlugin]:
    reg = all_plugins(plugin_dirs)
    include, exclude, aggressive = config.resolved_selection()
    inc_ids = resolve_names(include, plugin_dirs) if include else list(reg.keys())
    exc_ids = set(resolve_names(exclude, plugin_dirs)) if exclude else set()
    selected: list[CheckPlugin] = []
    passive_only = config.profile == "passive"
    for pid in inc_ids:
        if pid in exc_ids:
            continue
        cls = reg[pid]
        if cls.aggressive and not aggressive:
            continue
        if passive_only and not cls.passive:
            continue
        selected.append(cls())
    # Stable execution order: posture/protocol discovery first, then legacy/vulns, then PKI/http.
    order = {"posture": 0, "legacy": 1, "vulnerability": 2, "certificate": 3, "http": 4}
    selected.sort(key=lambda p: (order.get(p.category, 5), p.id))
    return selected


__all__ = [
    "CheckPlugin",
    "ScanContext",
    "all_plugins",
    "load_plugin_dir",
    "register",
    "resolve_names",
    "select_plugins",
]
