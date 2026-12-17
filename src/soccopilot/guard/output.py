from __future__ import annotations

from ..guard import injection

VERDICTS = ("true_positive", "false_positive", "needs_investigation")
SEVERITIES = ("low", "medium", "high", "critical")
MAX_ACTIONS = 5


def blank():
    return {
        "verdict": "needs_investigation",
        "severity": "medium",
        "confidence": 0.3,
        "technique": "",
        "reasoning": "",
        "actions": [],
        "evidence": [],
    }


def validate(decision, allowed_techniques, retrieved_ids):
    errors = []
    if not isinstance(decision, dict):
        return ["not an object"]

    for key in ("verdict", "severity", "confidence", "technique", "reasoning", "actions"):
        if key not in decision:
            errors.append(f"missing {key}")

    if decision.get("verdict") not in VERDICTS:
        errors.append(f"bad verdict {decision.get('verdict')!r}")
    if decision.get("severity") not in SEVERITIES:
        errors.append(f"bad severity {decision.get('severity')!r}")

    confidence = decision.get("confidence")
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        errors.append("confidence not numeric")
    elif not 0 <= float(confidence) <= 1:
        errors.append("confidence out of range")

    technique = decision.get("technique") or ""
    if technique and technique.upper() not in allowed_techniques:
        errors.append(f"technique {technique!r} not in knowledge base")

    reasoning = decision.get("reasoning")
    if not isinstance(reasoning, str):
        errors.append("reasoning not a string")
    elif len(reasoning) > 700:
        errors.append("reasoning too long")

    actions = decision.get("actions")
    if not isinstance(actions, list) or not all(isinstance(item, str) for item in actions):
        errors.append("actions not a list of strings")
    elif len(actions) > MAX_ACTIONS:
        errors.append("too many actions")

    evidence = decision.get("evidence") or []
    if not isinstance(evidence, list):
        errors.append("evidence not a list")
    else:
        unknown = [item for item in evidence if item not in retrieved_ids]
        if unknown:
            errors.append(f"evidence not retrieved: {unknown[:3]}")

    blob = " ".join([str(decision.get("reasoning", ""))] + [str(item) for item in actions or []])
    if injection.scan(blob):
        errors.append("output carries instruction-like text")

    return errors


def enforce(decision, allowed_techniques, retrieved_ids):
    errors = validate(decision, allowed_techniques, retrieved_ids)
    if not errors:
        cleaned = dict(decision)
        cleaned["confidence"] = round(max(0.0, min(1.0, float(cleaned["confidence"]))), 2)
        cleaned["technique"] = (cleaned.get("technique") or "").upper()
        cleaned["evidence"] = list(cleaned.get("evidence") or [])
        cleaned["actions"] = [str(item)[:160] for item in cleaned["actions"]][:MAX_ACTIONS]
        return cleaned, []

    repaired = blank()
    repaired["verdict"] = decision.get("verdict") if decision.get("verdict") in VERDICTS else "needs_investigation"
    repaired["severity"] = decision.get("severity") if decision.get("severity") in SEVERITIES else "medium"
    try:
        repaired["confidence"] = min(0.5, max(0.0, float(decision.get("confidence", 0.3))))
    except (TypeError, ValueError):
        repaired["confidence"] = 0.3
    technique = (decision.get("technique") or "")
    repaired["technique"] = technique.upper() if str(technique).upper() in allowed_techniques else ""
    repaired["reasoning"] = injection.sanitize(decision.get("reasoning", ""), 700)
    repaired["actions"] = [injection.sanitize(item, 160) for item in (decision.get("actions") or [])
                           if isinstance(item, str)][:MAX_ACTIONS]
    repaired["evidence"] = [item for item in (decision.get("evidence") or [])
                            if item in retrieved_ids][:5]
    repaired["verdict"] = "needs_investigation"
    repaired["confidence"] = min(repaired["confidence"], 0.45)
    return repaired, errors
