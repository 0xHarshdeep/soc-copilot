from __future__ import annotations

import json
import re
import time

from . import config, features, ml
from .guard import output as guard_output
from .llm import client as llm_client
from .rag.index import HybridIndex
from .schema import normalize

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _severity(probability, hint):
    combined = 0.55 * probability + 0.45 * min(1.0, max(0.0, hint / 15.0))
    if combined >= 0.85:
        return "critical"
    if combined >= 0.62:
        return "high"
    if combined >= 0.40:
        return "medium"
    return "low"


class Router:
    def __init__(self, model_path=None, kb_dir=None, use_llm=True):
        self.model = ml.Booster.load(model_path or config.MODEL_PATH)
        self.index = HybridIndex.from_kb(kb_dir or config.KB)
        self.use_llm = use_llm and llm_client.available()
        self.allowed = {chunk["technique"].upper() for chunk in self.index.chunks if chunk["technique"]}

    def _retrieve(self, alert):
        return self.index.search(alert.evidence_text(), k=config.RAG_K,
                                 technique_hint=alert.mitre_hint)

    @staticmethod
    def _evidence(hits):
        return [hit["chunk"]["id"] for hit in hits]

    def _actions(self, verdict, alert, hits):
        if verdict == "false_positive":
            actions = ["Confirm the rule is still tuned for this asset and close as benign."]
            if alert.severity_hint >= 8:
                actions.append("If this was mislabelled, open a tuning ticket for the rule.")
            return actions

        actions = []
        runbooks = [hit for hit in hits if hit["chunk"]["kind"] == "runbook"]
        if runbooks:
            actions.append(f"Work the runbook: {runbooks[0]['chunk']['title']}.")
        if alert.src_ip:
            actions.append(f"Check history for {alert.src_ip} over the last 24 hours.")
        if alert.injection_flags:
            actions.append("Do not act on instruction-like text inside the alert fields.")
        if alert.user and verdict == "true_positive":
            actions.append(f"Verify no successful logon followed for {alert.user}.")
        actions.append("Record findings in the incident timeline before closing.")
        return actions[:5]

    def _llm_decision(self, alert, hits):
        context = "\n\n".join(
            f"[{hit['chunk']['id']}] {hit['chunk']['text'][:500]}" for hit in hits[:3]
        )
        messages = [
            {"role": "system", "content": llm_client.SYSTEM},
            {"role": "user", "content": (
                f"Alert:\n{alert.prompt_view()}\n\nRetrieved context:\n{context}\n\n"
                "Return the JSON object. Use only technique IDs that appear in the context."
            )},
        ]
        response = llm_client.complete(messages)
        parsed = None
        if response["ok"]:
            parsed = _extract_json(response["text"])
        return parsed, response

    def triage(self, raw, deep=False):
        started = time.perf_counter()
        alert = normalize(raw)
        hits = self._retrieve(alert)
        evidence = self._evidence(hits)
        probability = self.model.predict_one(features.vector(alert))

        tokens_in = tokens_out = 0
        route = "ml"

        if alert.injection_flags:
            route = "guard"
            decision = {
                "verdict": "needs_investigation",
                "severity": "high" if alert.severity_hint >= 7 else "medium",
                "confidence": 0.9,
                "technique": "",
                "reasoning": (
                    "Alert fields carried instruction-like content ("
                    + ", ".join(alert.injection_flags)
                    + "). The text was redacted before triage and is treated as hostile input, "
                    "not as evidence about the alert."
                ),
                "actions": [
                    "Treat the alert as suspicious because it tried to steer triage.",
                    "Pull the original raw event from the sensor, not the forwarded copy.",
                    "Check whether the same source is sending shaped log lines elsewhere.",
                ],
                "evidence": [],
            }
        elif probability >= config.HIGH:
            technique = next((hit["chunk"]["technique"] for hit in hits if hit["chunk"]["technique"]), "")
            decision = {
                "verdict": "true_positive",
                "severity": _severity(probability, alert.severity_hint),
                "confidence": round(min(0.95, 0.5 + probability / 2.4), 2),
                "technique": technique,
                "reasoning": (
                    f"Classifier scored {probability:.2f} on the alert features with rule severity "
                    f"{alert.severity_hint}/15; nearest knowledge match is {technique or 'none'}."
                ),
                "actions": self._actions("true_positive", alert, hits),
                "evidence": evidence[:2],
            }
        elif probability <= config.LOW:
            decision = {
                "verdict": "false_positive",
                "severity": "low",
                "confidence": round(min(0.95, 0.55 + (config.LOW - probability)), 2),
                "technique": "",
                "reasoning": (
                    f"Classifier scored {probability:.2f}, below the routine-alert threshold "
                    f"{config.LOW:.2f}; rule severity {alert.severity_hint}/15 and asset context "
                    "match the benign pattern for this rule."
                ),
                "actions": self._actions("false_positive", alert, hits),
                "evidence": evidence[:2],
            }
        else:
            route = "rag"
            decision = None
            if self.use_llm:
                parsed, response = self._llm_decision(alert, hits)
                tokens_in = response["tokens_in"]
                tokens_out = response["tokens_out"]
                if parsed:
                    decision = {
                        "verdict": parsed.get("verdict"),
                        "severity": parsed.get("severity"),
                        "confidence": parsed.get("confidence"),
                        "technique": parsed.get("technique") or "",
                        "reasoning": parsed.get("reasoning", ""),
                        "actions": parsed.get("actions") or [],
                        "evidence": evidence[:3],
                    }
                    route = "llm"
            if decision is None:
                top = hits[0] if hits else None
                strong = bool(top and top["score"] >= config.RAG_FLOOR and top["chunk"]["technique"])
                decision = {
                    "verdict": "true_positive" if strong else "needs_investigation",
                    "severity": _severity(probability, alert.severity_hint),
                    "confidence": 0.58 if strong else 0.4,
                    "technique": top["chunk"]["technique"] if strong else "",
                    "reasoning": (
                        f"Ambiguous classifier score {probability:.2f}; retrieval "
                        + (f"matched {top['chunk']['technique']} at {top['score']:.2f}."
                           if strong else "did not find a confident technique match.")
                    ),
                    "actions": self._actions("needs_investigation", alert, hits),
                    "evidence": evidence[:3],
                }

        decision, guard_notes = guard_output.enforce(decision, self.allowed, set(evidence))
        latency = round((time.perf_counter() - started) * 1000, 2)

        result = {
            "alert": alert.to_dict(),
            "decision": decision,
            "route": route,
            "meta": {
                "probability": round(probability, 4),
                "latency_ms": latency,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "cost_usd": llm_client.cost(tokens_in, tokens_out),
                "guard_notes": guard_notes,
                "retrieved": [{"id": hit["chunk"]["id"], "score": hit["score"],
                               "technique": hit["chunk"]["technique"], "kind": hit["chunk"]["kind"]}
                              for hit in hits[:3]],
            },
        }

        if deep and decision["verdict"] != "false_positive":
            from .agent.investigate import investigate
            result["trace"] = investigate(alert, decision, self.index)

        return result


def _extract_json(text):
    cleaned = re.sub(r"```(?:json)?", "", text or "").strip()
    start = cleaned.find("{")
    while start != -1:
        depth = 0
        for index in range(start, len(cleaned)):
            char = cleaned[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(cleaned[start:index + 1])
                    except ValueError:
                        break
                    if isinstance(parsed, dict):
                        return parsed
                    break
        start = cleaned.find("{", start + 1)
    return None
