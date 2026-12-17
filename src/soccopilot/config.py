from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw" / "alerts.jsonl"
ARTIFACTS = ROOT / "artifacts"
MODEL_PATH = ARTIFACTS / "model.json"
KB = ROOT / "kb"
OUT = ROOT / "out"

LOW = float(os.environ.get("SOCCP_LOW", "0.35"))
HIGH = float(os.environ.get("SOCCP_HIGH", "0.70"))
RAG_K = int(os.environ.get("SOCCP_RAG_K", "5"))
RAG_FLOOR = float(os.environ.get("SOCCP_RAG_FLOOR", "0.80"))

PRICE_INPUT = float(os.environ.get("SOCCP_PRICE_INPUT", "0.0"))
PRICE_OUTPUT = float(os.environ.get("SOCCP_PRICE_OUTPUT", "0.0"))

LLM_PROVIDER = os.environ.get("SOCCP_PROVIDER", "none")
LLM_MODEL = os.environ.get("SOCCP_MODEL", "")
LLM_BASE = os.environ.get("SOCCP_BASE", "https://api.openai.com/v1")
LLM_KEY = os.environ.get("SOCCP_KEY", "")


def ensure_dirs():
    for path in (ARTIFACTS, OUT):
        path.mkdir(parents=True, exist_ok=True)
