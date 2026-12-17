from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from .. import config

READ = "read"
CONTAINMENT = "containment"
CLOSURE = "closure"


class Tool:
    def __init__(self, name, description, scopes, mutating, handler):
        self.name = name
        self.description = description
        self.scopes = set(scopes)
        self.mutating = mutating
        self.handler = handler


class Registry:
    def __init__(self, history=None, inventory=None, blocklist=None):
        self.history = history or {}
        self.inventory = inventory or {}
        self.blocklist = blocklist or {}
        self.calls = 0
        self.tools = {
            "lookup_asset": Tool("lookup_asset", "Resolve an internal IP to its asset role and tier",
                                 {READ}, False, self._lookup_asset),
            "check_blocklist": Tool("check_blocklist", "Check an IP or hash against the local blocklist",
                                    {READ}, False, self._check_blocklist),
            "search_history": Tool("search_history", "Count prior alerts from a source IP",
                                   {READ}, False, self._search_history),
            "propose_block": Tool("propose_block", "Propose an edge block for a source IP",
                                  {READ, CONTAINMENT}, True, self._propose_block),
            "close_alert": Tool("close_alert", "Close the alert with a disposition",
                                {READ, CLOSURE}, True, self._close_alert),
        }

    @classmethod
    def from_files(cls):
        history = {}
        try:
            with (config.DATA / "raw" / "alerts.jsonl").open(encoding="utf-8") as handle:
                for line in handle:
                    record = json.loads(line)
                    alert = record["alert"]
                    source = alert.get("src_ip") or (alert.get("data") or {}).get("srcip") or ""
                    if source:
                        history[source] = history.get(source, 0) + 1
        except (OSError, ValueError, KeyError):
            history = {}
        try:
            inventory = json.loads((config.DATA / "asset_inventory.json").read_text())
        except (OSError, ValueError):
            inventory = {}
        try:
            blocklist = json.loads((config.DATA / "ioc_blocklist.json").read_text())
        except (OSError, ValueError):
            blocklist = {}
        return cls(history=history, inventory=inventory, blocklist=blocklist)

    def _lookup_asset(self, ip):
        asset = self.inventory.get(ip)
        if not asset:
            return {"known": False, "role": "unknown", "tier": 2}
        return {"known": True, "role": asset.get("role"), "tier": asset.get("tier", 2)}

    def _check_blocklist(self, indicator):
        for entry in self.blocklist.get("ips", []):
            if "/" in str(entry):
                try:
                    if ipaddress.ip_address(indicator) in ipaddress.ip_network(entry, strict=False):
                        return {"listed": True, "indicator": indicator, "kind": "ip"}
                except ValueError:
                    continue
            elif str(entry) == indicator:
                return {"listed": True, "indicator": indicator, "kind": "ip"}
        if indicator.lower() in {str(h).lower() for h in self.blocklist.get("hashes", [])}:
            return {"listed": True, "indicator": indicator, "kind": "hash"}
        if indicator.lower() in {str(d).lower() for d in self.blocklist.get("domains", [])}:
            return {"listed": True, "indicator": indicator, "kind": "domain"}
        return {"listed": False, "indicator": indicator}

    def _search_history(self, ip):
        return {"ip": ip, "prior_alerts": int(self.history.get(ip, 0))}

    def _propose_block(self, ip):
        return {"proposed": True, "ip": ip, "action": "edge-block", "state": "awaiting-approval"}

    def _close_alert(self, alert_id):
        return {"closed": True, "alert_id": alert_id}

    def call(self, name, args, approval=None):
        tool = self.tools.get(name)
        if tool is None:
            return {"status": "error", "reason": f"unknown tool {name}"}
        granted = set(approval or [])
        if tool.mutating and not (tool.scopes - {READ}) <= granted:
            return {"status": "denied", "mutating": True,
                    "reason": f"human approval required for scope {sorted(tool.scopes - {READ})}"}
        self.calls += 1
        try:
            value = tool.handler(**args)
        except TypeError as exc:
            return {"status": "error", "reason": f"bad arguments: {exc}"}
        return {"status": "ok", "mutating": tool.mutating, "result": value}
