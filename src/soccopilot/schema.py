from __future__ import annotations

import re
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone

from .guard.injection import sanitize, scan

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _first(mapping, *keys, default=""):
    for key in keys:
        if isinstance(mapping, dict) and mapping.get(key) not in (None, ""):
            return mapping[key]
    return default


def _nested(mapping, *path, default=""):
    current = mapping
    for key in path:
        if not isinstance(current, dict) or key not in current:
            return default
        current = current[key]
    return current


@dataclass
class Alert:
    alert_id: str
    sensor: str
    rule: str
    severity_hint: int
    src_ip: str
    dst_ip: str
    user: str
    process: str
    command: str
    file: str
    message: str
    mitre_hint: list[str] = field(default_factory=list)
    timestamp: str = ""
    injection_flags: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

    def evidence_text(self) -> str:
        return " ".join([self.rule, self.message, self.process, self.command, self.file]).strip()

    def prompt_view(self) -> str:
        return "\n".join([
            f"rule: {self.rule}",
            f"severity_hint: {self.severity_hint}",
            f"src_ip: {self.src_ip}",
            f"dst_ip: {self.dst_ip}",
            f"user: {self.user}",
            f"process: {self.process}",
            f"command: {self.command}",
            f"file: {self.file}",
            f"message: {self.message}",
            f"mitre_hint: {', '.join(self.mitre_hint[:4]) or 'none'}",
        ])


def technique_list(value) -> list[str]:
    if not value:
        return []
    items = value if isinstance(value, list) else [value]
    out = []
    for item in items:
        text = str(item).strip().upper()
        if TECHNIQUE_RE.match(text):
            out.append(text)
    return out[:6]


def _from_wazuh(raw, flags):
    rule = raw.get("rule") or {}
    data = raw.get("data") or {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    eventdata = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    syscheck = raw.get("syscheck") or {}
    return Alert(
        alert_id=sanitize(raw.get("id") or "wazuh"),
        sensor="wazuh",
        rule=sanitize(rule.get("description")),
        severity_hint=int(_first(rule, "level", default=5) or 5),
        src_ip=sanitize(_first(data, "srcip", "src_ip")),
        dst_ip=sanitize(_first(data, "dstip", "dst_ip") or _nested(raw, "agent", "ip")),
        user=sanitize(_first(data, "srcuser", "dstuser")),
        process=sanitize(_first(eventdata, "image", "parentImage")),
        command=sanitize(_first(eventdata, "commandLine", "command") or _first(data, "command")),
        file=sanitize(_first(syscheck, "path") or _first(data, "file")),
        message=sanitize(_first(raw, "full_log", "message") or rule.get("description")),
        mitre_hint=technique_list(_nested(rule, "mitre", "id", default=[])),
        timestamp=sanitize(raw.get("timestamp")),
    )


def _from_suricata(raw, flags):
    signature = raw.get("alert") or {}
    signature = signature if isinstance(signature, dict) else {}
    http = raw.get("http") if isinstance(raw.get("http"), dict) else {}
    severity = int(signature.get("severity", 3) or 3)
    return Alert(
        alert_id=sanitize(raw.get("flow_id") or raw.get("timestamp") or "suricata"),
        sensor="suricata",
        rule=sanitize(_first(signature, "signature")),
        severity_hint=max(1, min(15, 16 - severity * 3)),
        src_ip=sanitize(_first(raw, "src_ip")),
        dst_ip=sanitize(_first(raw, "dest_ip", "dst_ip")),
        user="",
        process="",
        command="",
        file=sanitize(_first(http, "hostname", "url")),
        message=sanitize(_first(signature, "category")),
        mitre_hint=[],
        timestamp=sanitize(raw.get("timestamp")),
    )


def _from_generic(raw, flags):
    return Alert(
        alert_id=sanitize(_first(raw, "id", "alert_id", default="generic")),
        sensor=sanitize(_first(raw, "sensor", "source", default="generic")),
        rule=sanitize(_first(raw, "rule", "title")),
        severity_hint=int(_first(raw, "severity", "level", default=5) or 5),
        src_ip=sanitize(_first(raw, "src_ip", "source_ip")),
        dst_ip=sanitize(_first(raw, "dst_ip", "dest_ip")),
        user=sanitize(_first(raw, "user", "username")),
        process=sanitize(_first(raw, "process", "image")),
        command=sanitize(_first(raw, "command", "cmdline")),
        file=sanitize(_first(raw, "file", "path")),
        message=sanitize(_first(raw, "message", "description")),
        mitre_hint=technique_list(_first(raw, "mitre", "techniques", default=[])),
        timestamp=sanitize(_first(raw, "timestamp", "time")),
    )


def normalize(raw) -> Alert:
    flags = scan(" ".join(str(v) for v in raw.values() if isinstance(v, str))) if isinstance(raw, dict) else []
    if not isinstance(raw, dict):
        raw = {"message": str(raw)}
    if isinstance(raw.get("rule"), dict):
        alert = _from_wazuh(raw, flags)
    elif isinstance(raw.get("alert"), dict):
        alert = _from_suricata(raw, flags)
    else:
        alert = _from_generic(raw, flags)
    alert.injection_flags = flags
    return alert


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
