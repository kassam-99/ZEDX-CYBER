"""zedx adapter registry — discovers every Adapter subclass under the `modules` package,
checks whether its underlying tool is present on the host, and serves them to the dashboard
grouped by category. DoS/DDoS adapters (disabled=True) are never surfaced.
"""
from __future__ import annotations
import importlib
import inspect
import pkgutil
import shutil

from .base import Adapter


class Registry:
    def __init__(self):
        self.adapters: dict[str, Adapter] = {}

    def load(self):
        import modules
        for mod in pkgutil.iter_modules(modules.__path__):
            m = importlib.import_module(f"modules.{mod.name}")
            for _, obj in inspect.getmembers(m, inspect.isclass):
                if issubclass(obj, Adapter) and obj is not Adapter and obj.key:
                    inst = obj()
                    if inst.disabled:          # e.g. DoS/DDoS — never registered
                        continue
                    self.adapters[inst.key] = inst
        return self

    def get(self, key: str) -> Adapter | None:
        return self.adapters.get(key)

    def tool_available(self, adapter: Adapter) -> bool:
        return (not adapter.tool) or shutil.which(adapter.tool) is not None

    def catalog(self) -> dict:
        by_cat: dict[str, list] = {}
        for a in self.adapters.values():
            d = a.meta()
            d["available"] = self.tool_available(a)
            by_cat.setdefault(a.category, []).append(d)
        for cat in by_cat:
            by_cat[cat].sort(key=lambda d: d["name"])
        return by_cat
