from __future__ import annotations

from datetime import datetime, timezone

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _label(verdict):
    return verdict.replace("_", " ").upper()


def build(results, title="SOC Copilot triage"):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {}
    routes = {}
    latency = []
    for result in results:
        counts[result["decision"]["verdict"]] = counts.get(result["decision"]["verdict"], 0) + 1
        routes[result["route"]] = routes.get(result["route"], 0) + 1
        latency.append(result["meta"]["latency_ms"])

    lines = [
        f"# {title} — {stamp}",
        "",
        f"{len(results)} alerts. " + ", ".join(f"{key} {value}" for key, value in sorted(counts.items()))
        + ". Routes: " + ", ".join(f"{key} {value}" for key, value in sorted(routes.items())) + ".",
        f"Mean latency {sum(latency) / len(latency):.1f} ms." if latency else "",
        "",
        "Verdicts are proposals. Nothing is closed without a human.",
        "",
    ]

    ranked = sorted(results, key=lambda item: (ORDER.get(item["decision"]["severity"], 4),
                                               -item["decision"]["confidence"]))
    for index, result in enumerate(ranked, start=1):
        decision = result["decision"]
        alert = result["alert"]
        meta = result["meta"]
        lines += [
            f"## {index}. [{decision['severity'].upper()}] {alert['rule'] or alert['sensor']}",
            "",
            f"- **Verdict:** {_label(decision['verdict'])} "
            f"(confidence {decision['confidence']:.2f}, route `{result['route']}`)",
            f"- **Source:** `{alert['src_ip'] or '—'}` → `{alert['dst_ip'] or '—'}`, "
            f"user `{alert['user'] or '—'}`, sensor {alert['sensor']}",
            f"- **Why:** {decision['reasoning']}",
        ]
        if decision["technique"]:
            lines.append(f"- **Technique:** {decision['technique']}")
        if meta["retrieved"]:
            lines.append("- **Retrieved:** " + ", ".join(
                f"`{item['id']}` ({item['score']:.2f})" for item in meta["retrieved"]))
        if decision["actions"]:
            lines.append("- **Next:**")
            lines += [f"  - [ ] {action}" for action in decision["actions"]]
        if meta["guard_notes"]:
            lines.append("- **Guard:** " + "; ".join(meta["guard_notes"]))
        if alert["injection_flags"]:
            lines.append("- **Injection flags:** " + ", ".join(alert["injection_flags"]))
        if "trace" in result:
            lines.append("- **Trace:** " + " → ".join(
                f"{step['tool']}:{step['outcome'].get('status')}" for step in result["trace"]["steps"]))
        lines.append("")

    return "\n".join(lines)
