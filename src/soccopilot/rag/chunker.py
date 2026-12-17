from __future__ import annotations

import json
import re
from pathlib import Path

SECTION_RE = re.compile(r"^(#{2,3})\s+(.*)$", re.M)


def _jsonl(path):
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _sections(markdown: str):
    marks = list(SECTION_RE.finditer(markdown))
    for index, mark in enumerate(marks):
        depth = len(mark.group(1))
        title = mark.group(2).strip()
        start = mark.end()
        end = marks[index + 1].start() if index + 1 < len(marks) else len(markdown)
        body = markdown[start:end].strip()
        if body:
            yield depth, title, body


def load_chunks(kb_dir) -> list[dict]:
    root = Path(kb_dir)
    chunks: list[dict] = []

    for entry in _jsonl(root / "attack.jsonl"):
        chunks.append({
            "id": f"attack:{entry['id']}",
            "kind": "attack",
            "title": f"{entry['id']} {entry['name']}",
            "technique": entry["id"],
            "source": "attack.jsonl",
            "text": (
                f"{entry['id']} {entry['name']}. Tactic: {entry['tactic']}. "
                f"{entry['description']} Detection: {entry['detection']} "
                f"Mitigation: {entry['mitigation']}"
            ),
        })

    for entry in _jsonl(root / "sigma.jsonl"):
        chunks.append({
            "id": f"sigma:{entry['id']}",
            "kind": "sigma",
            "title": entry["title"],
            "technique": entry["technique"],
            "source": "sigma.jsonl",
            "text": (
                f"Sigma rule {entry['id']} {entry['title']}. "
                f"Logsource {entry['logsource']}. Level {entry['level']}. "
                f"{entry['description']}"
            ),
        })

    for filename, prefix in (("nist800-61.md", "nist"), ("runbooks.md", "runbook")):
        path = root / filename
        if not path.exists():
            continue
        parent = ""
        for depth, title, body in _sections(path.read_text(encoding="utf-8")):
            if depth == 2:
                parent = title
                label = title
            else:
                label = f"{parent} > {title}" if parent else title
            slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
            flat = re.sub(r"\s+", " ", body)
            lead = f"{parent}. {title}." if parent and depth == 3 else f"{title}."
            chunks.append({
                "id": f"{prefix}:{slug}",
                "kind": prefix,
                "title": label,
                "technique": "",
                "source": filename,
                "text": f"{lead} {flat}"[:1400],
            })

    return chunks
