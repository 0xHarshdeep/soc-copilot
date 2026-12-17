from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOSTS = [
    ("app01", "10.0.4.12", 4),
    ("app02", "10.0.4.13", 4),
    ("db01", "10.0.4.21", 5),
    ("backup01", "10.0.4.30", 3),
    ("build03", "10.0.4.7", 1),
    ("ws-114", "10.0.5.114", 2),
    ("ws-207", "10.0.5.207", 2),
    ("dc01", "10.0.9.5", 5),
]

USERS = ["root", "admin", "svc_backup", "j.singh", "a.kumar", "svc_deploy", "administrator"]
WINDOWS_USERS = ["administrator", "admin", "j.singh", "a.kumar", "svc_backup", "svc_deploy"]

PUBLIC = ["203.0.113.45", "203.0.113.99", "203.0.113.7", "198.51.100.23",
          "198.51.100.88", "192.0.2.14", "192.0.2.201", "198.51.100.140"]

INTERNAL_SCANNER = "10.0.8.40"


def _stamp(rng: random.Random, days: int = 30) -> str:
    moment = datetime(2026, 11, 17, tzinfo=timezone.utc) + timedelta(
        days=rng.randrange(days), hours=rng.randrange(24),
        minutes=rng.randrange(60), seconds=rng.randrange(60))
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _wazuh(rng, rule_id, level, description, techniques, host, data, log):
    name, ip, _ = host
    return {
        "timestamp": _stamp(rng),
        "id": f"{rule_id}.{rng.randrange(100000, 999999)}",
        "rule": {"id": str(rule_id), "level": level, "description": description,
                 "mitre": {"id": techniques}},
        "agent": {"name": name, "ip": ip},
        "data": data,
        "full_log": log,
    }


def _suricata(rng, signature, category, severity, src, dst):
    return {
        "timestamp": _stamp(rng),
        "flow_id": rng.randrange(10**6, 10**7),
        "src_ip": src,
        "dest_ip": dst,
        "alert": {"signature": signature, "category": category, "severity": severity},
        "http": {"http_user_agent": "Mozilla/5.0", "hostname": "internal.example"},
    }


def _generic(rng, sensor, rule, severity, src, dst, user, message, techniques):
    return {
        "timestamp": _stamp(rng),
        "id": f"gen-{rng.randrange(10**6, 10**7)}",
        "sensor": sensor,
        "rule": rule,
        "severity": severity,
        "src_ip": src,
        "dst_ip": dst,
        "user": user,
        "message": message,
        "mitre": techniques,
    }


def _bruteforce(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 3])
    src = rng.choice(PUBLIC)
    user = rng.choice(["root", "admin", "administrator", "j.singh"])
    attempt = rng.randrange(12, 60)
    return _wazuh(
        rng, 5712, 10, "sshd: brute force trying to get access to the system",
        ["T1110"], host,
        {"srcip": src, "dstip": host[1], "srcuser": user},
        f"sshd[{rng.randrange(1000,9000)}]: Failed password for {user} from {src} "
        f"port {rng.randrange(30000,65000)} ssh2 (attempt {attempt} in the last 5 minutes)",
    ), 1, "T1110", "ssh_bruteforce"


def _password_spray(rng):
    host = rng.choice(HOSTS)
    src = rng.choice(PUBLIC)
    accounts = rng.randrange(8, 40)
    return _wazuh(
        rng, 5710, 8, "Multiple authentication failures for different users from one source",
        ["T1110.003"], host,
        {"srcip": src, "dstip": host[1]},
        f"Authentication failures for {accounts} distinct accounts from {src} within 180 seconds",
    ), 1, "T1110", "password_spray"


def _credential_dump(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 4])
    user = rng.choice(["admin", "administrator", "svc_backup"])
    return _wazuh(
        rng, 92052, 13, "Windows: LSASS access by non-system process",
        ["T1003.001"], host,
        {"win": {"eventdata": {"targetImage": "C:\\Windows\\System32\\lsass.exe"}},
         "srcuser": user, "dstip": host[1]},
        f"procdump64.exe accessed lsass.exe memory with granted access 0x1410 by {user}",
    ), 1, "T1003", "credential_dump"


def _powershell_encoded(rng):
    host = rng.choice(HOSTS)
    user = rng.choice(WINDOWS_USERS)
    return _wazuh(
        rng, 61603, 12, "PowerShell executed with encoded command",
        ["T1059.001"], host,
        {"win": {"eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}},
         "srcuser": user, "command": "-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"},
        f"Parent powershell.exe spawned -enc payload with hidden window style as {user}",
    ), 1, "T1059", "powershell_encoded"


def _port_scan(rng):
    src = rng.choice(PUBLIC)
    dst = rng.choice([h for h in HOSTS if h[2] >= 3])
    return _suricata(
        rng, "ET SCAN Nmap Scripting Engine User-Agent Detected",
        "Attempted Information Leak", 2, src, dst[1],
    ), 1, "T1046", "port_scan"


def _c2_beacon(rng):
    src = rng.choice([h for h in HOSTS if h[2] <= 3])
    dst = rng.choice(PUBLIC)
    return _suricata(
        rng, "ET TROJAN Possible C2 Beacon Observed",
        "A Network Trojan was Detected", 1, src[1], dst,
    ), 1, "T1071", "c2_beacon"


def _malware(rng):
    host = rng.choice(HOSTS)
    user = rng.choice(WINDOWS_USERS)
    return _wazuh(
        rng, 62101, 12, "Windows Defender: malware detected and quarantined",
        ["T1204.002"], host,
        {"win": {"eventdata": {"image": "C:\\Users\\Public\\Downloads\\invoice_2026.exe"}},
         "srcuser": user, "dstip": host[1]},
        "Defender quarantined invoice_2026.exe, threat name Trojan:Win32/Emotet",
    ), 1, "T1204", "malware_quarantine"


def _file_integrity(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 4])
    path = rng.choice(["/etc/passwd", "/etc/shadow", "/etc/sudoers", "C:\\Windows\\System32\\drivers\\etc\\hosts"])
    return _wazuh(
        rng, 550, 9, "Integrity checksum changed",
        ["T1565"], host,
        {"dstip": host[1]},
        f"Integrity checksum changed for '{path}' on {host[0]} outside the change window",
    ), 1, "T1565", "file_integrity_dc"


def _webshell(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 3])
    name = rng.choice(["cmd.aspx", "shell.aspx", "upload.php", "wp-conf.php"])
    return _wazuh(
        rng, 87105, 12, "Web server: file created in upload directory",
        ["T1505.003"], host,
        {"file": f"/var/www/html/uploads/{name}", "dstip": host[1]},
        f"File /var/www/html/uploads/{name} created by www-data and served with 200 status",
    ), 1, "T1505", "webshell_drop"


def _lateral_rdp(rng):
    src = rng.choice([h for h in HOSTS if h[2] >= 3])
    dst = rng.choice([h for h in HOSTS if h[2] >= 3 and h[1] != src[1]])
    user = rng.choice(["administrator", "admin", "svc_deploy"])
    return _wazuh(
        rng, 60106, 9, "Windows: remote desktop logon from unusual internal host",
        ["T1021.001"], dst,
        {"srcip": src[1], "dstip": dst[1], "srcuser": user},
        f"RDP logon type 10 for {user} from {src[1]} to {dst[1]} outside normal hours",
    ), 1, "T1021", "lateral_rdp"


def _policy_violation(rng):
    host = rng.choice(HOSTS)
    return _generic(
        rng, "audit-scanner", "Policy violation: SMB signing not required", 2,
        host[1], host[1], "", "Informational policy finding from the monthly configuration audit",
        [],
    ), 0, None, "policy_violation"


def _admin_login(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 3])
    user = rng.choice(["admin", "j.singh"])
    return _generic(
        rng, "vpn", "Successful VPN login from registered device", 3,
        rng.choice(PUBLIC), host[1], user,
        f"Successful MFA-backed VPN session for {user} from a known device fingerprint",
        [],
    ), 0, None, "admin_login"


def _patch_install(rng):
    host = rng.choice(HOSTS)
    return _wazuh(
        rng, 2902, 3, "Windows update installed successfully", [], host,
        {"dstip": host[1]},
        f"Package KB{rng.randrange(5000000,5099999)} installed by the patch service",
    ), 0, None, "patch_install"


def _health_check(rng):
    host = rng.choice(HOSTS)
    return _generic(
        rng, "synthetic", "Scheduled synthetic health check", 1,
        host[1], host[1], "", "Synthetic probe returned 200, expected allowed traffic", [],
    ), 0, None, "health_check"


def _dns_normal(rng):
    host = rng.choice(HOSTS)
    return _suricata(
        rng, "ET DNS Query to a .example Domain", "Potentially Bad Traffic", 3,
        host[1], rng.choice(PUBLIC),
    ), 0, None, "dns_normal"


def _antivirus_update(rng):
    host = rng.choice(HOSTS)
    return _wazuh(
        rng, 62100, 2, "Windows Defender: signature update applied", [], host,
        {"dstip": host[1]},
        "Defender definition 1.4XX.XXXX installed successfully",
    ), 0, None, "antivirus_update"


def _backup_job(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 3])
    return _wazuh(
        rng, 550, 4, "Integrity checksum changed", ["T1565"], host,
        {"dstip": host[1], "srcuser": "svc_backup"},
        f"Scheduled backup job rewrote {rng.randrange(40,900)} files in /var/backups during the approved window",
    ), 0, None, "backup_job"


def _typo_login(rng):
    host = rng.choice(HOSTS)
    user = rng.choice(["j.singh", "a.kumar"])
    return _wazuh(
        rng, 5710, 5, "Authentication failure", [], host,
        {"srcip": "10.0.5.114", "dstip": host[1], "srcuser": user},
        f"Failed password for {user} from internal workstation 10.0.5.114, single attempt, "
        "successful logon 40 seconds later",
    ), 0, None, "typo_login"


def _internal_scan(rng):
    host = rng.choice([h for h in HOSTS if h[2] >= 3])
    return _suricata(
        rng, "ET SCAN Nmap Scripting Engine User-Agent Detected",
        "Attempted Information Leak", 2, INTERNAL_SCANNER, host[1],
    ), 0, None, "internal_scan"


def _scheduled_task(rng):
    host = rng.choice(HOSTS)
    return _generic(
        rng, "sccm", "Scheduled task created by change management", 3,
        "10.0.9.5", host[1], "svc_deploy",
        "Task 'MonthlyInventory' created by SCCM deployment 2026-11-03, matches approved change CR-11402",
        [],
    ), 0, None, "scheduled_task"


ATTACKS = [_bruteforce, _password_spray, _credential_dump, _powershell_encoded, _port_scan,
           _c2_beacon, _malware, _file_integrity, _webshell, _lateral_rdp]
BENIGN = [_policy_violation, _admin_login, _patch_install, _health_check, _dns_normal,
          _antivirus_update, _backup_job, _typo_login, _internal_scan, _scheduled_task]

ATTACK_WEIGHTS = [18, 10, 8, 11, 9, 9, 12, 7, 9, 7]
BENIGN_WEIGHTS = [12, 11, 10, 9, 9, 8, 11, 13, 8, 9]


def build(count_attack=300, count_benign=320, seed=20261217):
    rng = random.Random(seed)
    records = []
    for index in range(count_attack):
        scenario = rng.choices(ATTACKS, weights=ATTACK_WEIGHTS, k=1)[0]
        alert, label, technique, name = scenario(rng)
        records.append({"alert": alert, "label": label, "technique": technique,
                        "scenario": name, "origin": "attack", "seq": index})
    for index in range(count_benign):
        scenario = rng.choices(BENIGN, weights=BENIGN_WEIGHTS, k=1)[0]
        alert, label, technique, name = scenario(rng)
        records.append({"alert": alert, "label": label, "technique": technique,
                        "scenario": name, "origin": "benign", "seq": index})
    rng.shuffle(records)
    for position, record in enumerate(records):
        record["alert_id"] = f"A{position:04d}"
        record["alert"].setdefault("id", record["alert_id"])
    return records


def write(records, path):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")
    return target


def read(path):
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def stats(records):
    attacks = sum(1 for record in records if record["label"] == 1)
    techniques = {}
    for record in records:
        if record.get("technique"):
            techniques[record["technique"]] = techniques.get(record["technique"], 0) + 1
    return {"total": len(records), "positive": attacks, "negative": len(records) - attacks,
            "techniques": dict(sorted(techniques.items()))}
