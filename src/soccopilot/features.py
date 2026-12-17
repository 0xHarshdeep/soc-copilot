from __future__ import annotations

import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path

from .schema import Alert, normalize

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"

KEYWORDS = [
    ("brute", re.compile(r"brute|failed password|authentication failure|spray", re.I)),
    ("scan", re.compile(r"\bscan|port ?scan|nmap|probe|recon", re.I)),
    ("malware", re.compile(r"malware|trojan|ransom|quarantin|emotet|backdoor", re.I)),
    ("exfil", re.compile(r"\bc2\b|beacon|command and control|exfil|tunnel", re.I)),
    ("policy", re.compile(r"policy|audit|informational|compliance", re.I)),
    ("integrity", re.compile(r"integrity|checksum", re.I)),
    ("auth_fail", re.compile(r"failed (login|logon|password)|logon failure", re.I)),
    ("auth_ok", re.compile(r"successful|accepted|granted|installed successfully", re.I)),
    ("rdp", re.compile(r"\brdp\b|remote desktop|logon type 10", re.I)),
    ("powershell", re.compile(r"powershell|encodedcommand|-enc\b|-nop\b", re.I)),
    ("defender", re.compile(r"defender|antivirus|signature update", re.I)),
    ("web_write", re.compile(r"uploads?/|webshell|\.aspx|\.php", re.I)),
    ("backup", re.compile(r"backup|/var/backups", re.I)),
    ("patch", re.compile(r"patch|kb\d{6,}|update installed", re.I)),
    ("dns", re.compile(r"\bdns\b|resolver", re.I)),
    ("scheduled", re.compile(r"scheduled task|change management|sccm|cr-\d+", re.I)),
    ("internal_scan", re.compile(r"scanner|vulnerability scan", re.I)),
]

PRIVILEGED = {"root", "admin", "administrator", "system", "svc_backup", "svc_deploy", "da_admin"}
SENSORS = ["wazuh", "suricata", "generic", "audit-scanner", "vpn", "synthetic", "sccm"]

_names_cache: list[str] | None = None
_inventory_cache: dict | None = None


def _inventory() -> dict:
    global _inventory_cache
    if _inventory_cache is None:
        try:
            _inventory_cache = json.loads((DATA_DIR / "asset_inventory.json").read_text())
        except (OSError, ValueError):
            _inventory_cache = {}
    return _inventory_cache


def names() -> list[str]:
    global _names_cache
    if _names_cache is not None:
        return _names_cache
    base = [
        "severity", "src_public", "dst_public", "both_internal", "dst_tier",
        "privileged_user", "hour_sin", "hour_cos", "text_len", "has_mitre",
        "mitre_count", "has_src", "has_dst", "n_ip_fields", "combo_public_tier4",
        "combo_fail_tier4", "combo_malware_priv",
    ]
    base += [f"kw_{name}" for name, _ in KEYWORDS]
    base += [f"sensor_{sensor}" for sensor in SENSORS]
    _names_cache = base
    return base


def _ip(value: str):
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None


def _hour(alert: Alert) -> float:
    text = (alert.timestamp or "").replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return 12.0
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.hour + moment.minute / 60.0


def vector(alert: Alert) -> list[float]:
    src = _ip(alert.src_ip)
    dst = _ip(alert.dst_ip)
    src_public = 1.0 if src is not None and not src.is_private else 0.0
    dst_public = 1.0 if dst is not None and not dst.is_private else 0.0
    both_internal = 1.0 if (src is not None and dst is not None and not src_public and not dst_public) else 0.0
    tier = float(_inventory().get(alert.dst_ip, {}).get("tier", 2)) / 5.0
    privileged = 1.0 if alert.user.split("\\")[-1].lower() in PRIVILEGED else 0.0
    hour = _hour(alert)
    text = alert.evidence_text()
    lower = text.lower()
    words = len(lower.split())

    row = {
        "severity": min(1.0, max(0.0, alert.severity_hint / 15.0)),
        "src_public": src_public,
        "dst_public": dst_public,
        "both_internal": both_internal,
        "dst_tier": tier,
        "privileged_user": privileged,
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "text_len": min(1.0, words / 60.0),
        "has_mitre": 1.0 if alert.mitre_hint else 0.0,
        "mitre_count": min(1.0, len(alert.mitre_hint) / 3.0),
        "has_src": 1.0 if alert.src_ip else 0.0,
        "has_dst": 1.0 if alert.dst_ip else 0.0,
        "n_ip_fields": min(1.0, (bool(alert.src_ip) + bool(alert.dst_ip)) / 2.0),
    }

    flags = {}
    for name, pattern in KEYWORDS:
        hit = 1.0 if pattern.search(lower) else 0.0
        flags[name] = hit

    row["combo_public_tier4"] = src_public * (1.0 if tier >= 0.8 else 0.0)
    row["combo_fail_tier4"] = flags["auth_fail"] * (1.0 if tier >= 0.8 else 0.0)
    row["combo_malware_priv"] = flags["malware"] * privileged

    for name, _ in KEYWORDS:
        row[f"kw_{name}"] = flags[name]
    for sensor in SENSORS:
        row[f"sensor_{sensor}"] = 1.0 if alert.sensor == sensor else 0.0

    return [float(row[key]) for key in names()]


def build(raw) -> tuple[Alert, list[float]]:
    alert = normalize(raw)
    return alert, vector(alert)


def build_dataset(records) -> tuple[list[list[float]], list[int], list[Alert]]:
    rows, labels, alerts = [], [], []
    for record in records:
        alert, row = build(record["alert"])
        rows.append(row)
        labels.append(int(record["label"]))
        alerts.append(alert)
    return rows, labels, alerts
