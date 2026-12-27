"""Custom detection plugin loader.

A plugin is a ``.py`` file in a plugins directory that either defines
``register()`` returning a rule callable (or list of callables / dicts)
or a module-level ``RULE`` dict. A rule callable takes the parsed
events -- ``rule(events)`` or ``rule(events, config)`` -- and returns
``Detection`` objects. Dict form: ``{"rule_id": ..., "detect": fn}``
(``func`` / ``rule`` also accepted as the callable key).

Error isolation is the point: a plugin that fails to import, register
or run is reported in the returned ``errors`` list and never crashes
the analysis or hides other plugins' detections. Plugins are local
code you chose to run -- only load directories you trust.
"""
from __future__ import annotations

import importlib.util
import inspect
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

from .models import Detection, SignInEvent


@dataclass
class PluginRule:
    name: str
    func: Callable
    source_path: str = ""
    rule_id: str = ""

    def run(self, events: list[SignInEvent], config=None) -> list[Detection]:
        try:
            params = inspect.signature(self.func).parameters
            takes_config = len([p for p in params.values()
                                if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]) >= 2
        except (TypeError, ValueError):
            takes_config = False
        result = self.func(events, config) if takes_config else self.func(events)
        if result is None:
            return []
        detections = list(result)
        for item in detections:
            if not isinstance(item, Detection):
                raise TypeError(
                    f"plugin {self.name} returned {type(item).__name__}, expected Detection")
        return detections


def _normalise(registered, plugin_name: str, source: str) -> list[PluginRule]:
    if registered is None:
        raise ValueError("register() returned None")
    if callable(registered):
        return [PluginRule(name=plugin_name, func=registered, source_path=source)]
    if isinstance(registered, dict):
        func = registered.get("detect") or registered.get("func") or registered.get("rule")
        if not callable(func):
            raise ValueError("RULE dict needs a callable 'detect' (or 'func'/'rule')")
        return [PluginRule(name=str(registered.get("name") or plugin_name), func=func,
                           source_path=source,
                           rule_id=str(registered.get("rule_id") or ""))]
    if isinstance(registered, (list, tuple)):
        rules: list[PluginRule] = []
        for item in registered:
            rules.extend(_normalise(item, plugin_name, source))
        return rules
    raise ValueError(f"unsupported plugin registration: {type(registered).__name__}")


def load_plugins(plugins_dir: Union[str, Path]) -> tuple[list[PluginRule], list[dict]]:
    """Load every ``*.py`` plugin in a directory. Returns (rules, errors)."""
    directory = Path(plugins_dir)
    rules: list[PluginRule] = []
    errors: list[dict] = []
    if not directory.is_dir():
        return [], [{"plugin": str(directory),
                     "error": "plugins directory does not exist"}]
    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_"):
            continue
        module_name = f"defenderforge_plugin_{path.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, path)
            if spec is None or spec.loader is None:
                raise ImportError(f"cannot load plugin file {path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
            if hasattr(module, "register"):
                registered = module.register()
            elif hasattr(module, "RULE"):
                registered = module.RULE
            else:
                raise ValueError("plugin defines neither register() nor RULE")
            rules.extend(_normalise(registered, path.stem, str(path)))
        except Exception as exc:  # error isolation: report, never crash
            errors.append({"plugin": path.name, "error": f"{type(exc).__name__}: {exc}"})
    return rules, errors


def run_plugins(events: Iterable[SignInEvent],
                rules: Iterable[PluginRule],
                config=None) -> tuple[list[Detection], list[dict]]:
    """Run plugin rules over events; a failing rule is reported, not fatal."""
    event_list = list(events)
    detections: list[Detection] = []
    errors: list[dict] = []
    for rule in rules:
        try:
            detections.extend(rule.run(event_list, config))
        except Exception as exc:  # error isolation per rule
            errors.append({"plugin": rule.name,
                           "error": f"{type(exc).__name__}: {exc}"})
    return detections, errors


def load_and_run(events: Iterable[SignInEvent],
                 plugins_dir: Union[str, Path],
                 config=None) -> tuple[list[Detection], list[dict]]:
    rules, errors = load_plugins(plugins_dir)
    detections, run_errors = run_plugins(events, rules, config)
    return detections, errors + run_errors
