from __future__ import annotations

import json
import random
from pathlib import Path


def read_records(path):
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def write_jsonl(records, path):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")
    return target


def stratified_split(records, train=0.7, val=0.15, seed=20261217):
    rng = random.Random(seed)
    buckets = {0: [], 1: []}
    for record in records:
        buckets[int(record["label"])].append(record)

    out = {"train": [], "val": [], "test": []}
    for label, items in buckets.items():
        rng.shuffle(items)
        count = len(items)
        first = int(count * train)
        second = int(count * (train + val))
        out["train"] += items[:first]
        out["val"] += items[first:second]
        out["test"] += items[second:]

    for key in out:
        rng.shuffle(out[key])
    return out


def class_balance(records):
    positive = sum(1 for record in records if record["label"] == 1)
    return {"total": len(records), "positive": positive, "negative": len(records) - positive,
            "positive_rate": round(positive / len(records), 4) if records else 0.0}
