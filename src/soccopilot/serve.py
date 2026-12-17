from __future__ import annotations

import json
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config
from .router import Router

LOCK = threading.Lock()
HISTORY = deque(maxlen=200)
ROUTER = None


def _router():
    global ROUTER
    if ROUTER is None:
        ROUTER = Router()
    return ROUTER


PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>SOC Copilot</title>
<style>
body{{font:14px/1.5 ui-monospace,monospace;background:#0f1115;color:#d7dae0;margin:0;padding:24px}}
h1{{font-size:18px;margin:0 0 4px}} .sub{{color:#8b929e;margin-bottom:18px}}
table{{border-collapse:collapse;width:100%}} th,td{{text-align:left;padding:6px 10px;border-bottom:1px solid #232833}}
th{{color:#8b929e;font-weight:500}} .high,.critical{{color:#ff8f6b}} .low{{color:#7dc27d}}
.needs{{color:#e8c46a}} .fp{{color:#8b929e}} .pos{{color:#7dc27d}}
.cards{{display:flex;gap:12px;margin:16px 0}} .card{{background:#171b23;border:1px solid #232833;
border-radius:6px;padding:12px 16px;min-width:140px}} .card b{{display:block;font-size:20px}}
</style></head><body>
<h1>SOC Copilot</h1><div class="sub">pipeline output, not a chat window</div>
{cards}
<table><thead><tr><th>time</th><th>rule</th><th>verdict</th><th>severity</th>
<th>conf</th><th>route</th><th>technique</th><th>ms</th></tr></thead><tbody>
{rows}
</tbody></table></body></html>"""


def _cards():
    total = len(HISTORY)
    if not total:
        return '<div class="cards"><div class="card">alerts<b>0</b></div></div>'
    latency = sum(item["meta"]["latency_ms"] for item in HISTORY) / total
    cost = sum(item["meta"]["cost_usd"] for item in HISTORY)
    positives = sum(1 for item in HISTORY if item["decision"]["verdict"] == "true_positive")
    return (
        '<div class="cards">'
        f'<div class="card">alerts<b>{total}</b></div>'
        f'<div class="card">true positive<b>{positives}</b></div>'
        f'<div class="card">mean latency<b>{latency:.1f} ms</b></div>'
        f'<div class="card">spend<b>${cost:.6f}</b></div>'
        "</div>"
    )


def _rows():
    rows = []
    for item in reversed(HISTORY):
        decision = item["decision"]
        severity = decision["severity"]
        verdict = decision["verdict"].replace("_", " ")
        rows.append(
            f"<tr><td>{item['at']}</td><td>{item['alert']['rule'][:60]}</td>"
            f"<td class='{verdict.replace(' ', '')}'>{verdict}</td>"
            f"<td class='{severity}'>{severity}</td>"
            f"<td>{decision['confidence']:.2f}</td>"
            f"<td>{item['route']}</td><td>{decision['technique'] or '—'}</td>"
            f"<td>{item['meta']['latency_ms']:.1f}</td></tr>"
        )
    return "\n".join(rows)


class Handler(BaseHTTPRequestHandler):
    server_version = "soccopilot/1.0"

    def _send(self, code, body, content_type="application/json"):
        payload = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        if self.path in ("/", "/dashboard"):
            html = PAGE.format(cards=_cards(), rows=_rows())
            self._send(200, html, "text/html; charset=utf-8")
            return
        if self.path == "/health":
            self._send(200, json.dumps({"status": "ok", "alerts": len(HISTORY)}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path != "/triage":
            self._send(404, json.dumps({"error": "not found"}))
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 1_000_000:
            self._send(413, json.dumps({"error": "payload too large"}))
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._send(400, json.dumps({"error": "invalid json"}))
            return

        raw = body.get("alert", body)
        if not isinstance(raw, dict):
            self._send(400, json.dumps({"error": "alert must be an object"}))
            return

        result = _router().triage(raw, deep=bool(body.get("deep")))
        item = {"at": result["alert"]["timestamp"] or "—", **result}
        with LOCK:
            HISTORY.append(item)
            with (config.OUT / "serve-log.jsonl").open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(result) + "\n")
        self._send(200, json.dumps(result))


def run(port=8080):
    config.ensure_dirs()
    _router()
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"soccopilot listening on http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    run()
