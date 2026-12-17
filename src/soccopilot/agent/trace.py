from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class Trace:
    def __init__(self, alert_id, rule=""):
        self.alert_id = alert_id
        self.rule = rule
        self.steps = []
        self.started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def add(self, tool, args, outcome):
        self.steps.append({"tool": tool, "args": args, "outcome": outcome})

    def to_dict(self):
        return {"alert_id": self.alert_id, "rule": self.rule, "started": self.started,
                "steps": self.steps, "step_count": len(self.steps)}

    def save(self, path):
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2))
        return target
