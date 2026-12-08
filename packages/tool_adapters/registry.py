from __future__ import annotations
from typing import Dict, List
from .base import ToolAdapter
from .reconnaissance.subfinder import SubfinderAdapter
from .reconnaissance.amass import AmassAdapter
from .reconnaissance.dnsx import DnsxAdapter
from .reconnaissance.httpx_probe import HttpxAdapter
from .reconnaissance.naabu import NaabuAdapter
from .reconnaissance.gau import GauAdapter
from .reconnaissance.katana import KatanaAdapter
from .scanning.nuclei import NucleiAdapter
from .scanning.ffuf import FfufAdapter
from .validation.sqlmap_limited import SqlmapLimitedAdapter
from .validation.dalfox import DalfoxAdapter


class ToolRegistry:
    def __init__(self) -> None:
        self._adapters: Dict[str, ToolAdapter] = {}
        for adapter in [
            SubfinderAdapter(),
            AmassAdapter(),
            DnsxAdapter(),
            HttpxAdapter(),
            NaabuAdapter(),
            GauAdapter(),
            KatanaAdapter(),
            NucleiAdapter(),
            FfufAdapter(),
            SqlmapLimitedAdapter(),
            DalfoxAdapter(),
        ]:
            self.register(adapter)

    def register(self, adapter: ToolAdapter) -> None:
        self._adapters[adapter.tool_key] = adapter

    def get(self, tool_key: str) -> ToolAdapter:
        if tool_key not in self._adapters:
            raise KeyError(f"Tool '{tool_key}' is not registered in POLEAXE Tool Registry.")
        return self._adapters[tool_key]

    def list_all(self) -> List[Dict]:
        items = []
        for a in self._adapters.values():
            items.append({
                "tool_key": a.tool_key,
                "name": a.name,
                "category": a.category,
                "binary_name": a.binary_name,
                "binary_available": a.check_binary() is not None,
                "adapter_version": a.adapter_version,
                "risk_class": a.risk_class,
                "requires_explicit_approval": a.requires_explicit_approval,
                "description": a.description,
                "official_source": a.official_source,
                "license": a.license,
                "default_preset": a.default_preset,
                "presets": a.get_presets(),
                "schema": a.get_schema(),
            })
        return items


_registry = ToolRegistry()


def get_tool_registry() -> ToolRegistry:
    return _registry
