from __future__ import annotations

from .tools import CONTAINMENT, Registry
from .trace import Trace


def investigate(alert, decision, index, approval=None, registry=None):
    registry = registry or Registry.from_files()
    trace = Trace(alert.alert_id, alert.rule)
    approval = approval or set()

    if alert.dst_ip:
        trace.add("lookup_asset", {"ip": alert.dst_ip},
                  registry.call("lookup_asset", {"ip": alert.dst_ip}))
    if alert.src_ip:
        trace.add("search_history", {"ip": alert.src_ip},
                  registry.call("search_history", {"ip": alert.src_ip}))
        trace.add("check_blocklist", {"indicator": alert.src_ip},
                  registry.call("check_blocklist", {"indicator": alert.src_ip}))

    runbook = index.search(alert.evidence_text(), k=1, kind="runbook")
    trace.add("retrieve_runbook", {"query": alert.rule[:80]},
              {"status": "ok", "result": runbook[0]["chunk"]["title"] if runbook else "none"})

    if decision["verdict"] == "true_positive" and alert.src_ip:
        trace.add("propose_block", {"ip": alert.src_ip},
                  registry.call("propose_block", {"ip": alert.src_ip}, approval))

    if decision["verdict"] == "true_positive" and approval:
        trace.add("close_alert", {"alert_id": alert.alert_id},
                  registry.call("close_alert", {"alert_id": alert.alert_id}, approval))

    return trace.to_dict()
