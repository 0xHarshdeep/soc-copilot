from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import config, datagen, dataset, features
from .eval import harness, metrics
from .guard import redteam
from .ml import Booster
from .rag.index import HybridIndex
from .report import build as build_report
from .router import Router


def _records(path=config.RAW):
    return dataset.read_records(path)


def cmd_data(args):
    records = datagen.build(args.attack, args.benign, args.seed)
    datagen.write(records, config.RAW)
    print(json.dumps(datagen.stats(records), indent=2))
    parts = dataset.stratified_split(records)
    dataset.write_jsonl(parts["test"], config.DATA / "golden" / "golden.jsonl")
    print(json.dumps({key: len(value) for key, value in parts.items()}))
    print(f"wrote {config.RAW}")
    return 0


def cmd_train(args):
    records = _records()
    model, report = harness.ml_phase(records)
    model.save(config.MODEL_PATH, features.names())
    (config.ARTIFACTS / "train.json").write_text(json.dumps(report, indent=2))
    print(metrics.table(report["test"]))
    print(f"wrote {config.MODEL_PATH}")
    return 0


def cmd_eval(args):
    config.ensure_dirs()
    records = _records()
    model, ml_report = harness.ml_phase(records)
    model.save(config.MODEL_PATH, features.names())
    index = HybridIndex.from_kb(config.KB)
    router = Router(model_path=config.MODEL_PATH, kb_dir=config.KB, use_llm=not args.no_model)
    evaluation = {
        "corpus": dataset.class_balance(records),
        "ml": ml_report,
        "rag": harness.rag_phase(records, index),
        "routing": harness.routing_phase(router, records),
        "guard": harness.guard_phase(router),
    }
    thresholds = harness.load_thresholds(config.ARTIFACTS / "thresholds.json")
    checks = harness.gates(evaluation, thresholds)
    (config.ARTIFACTS / "evaluation.json").write_text(json.dumps(evaluation, indent=2))
    report = harness.render(evaluation, checks, thresholds)
    (config.ARTIFACTS / "report.md").write_text(report)
    print(report)
    failed = [check for check in checks if not check["ok"]]
    if failed and args.gate:
        print("\nGATE FAILED: " + ", ".join(check["check"] for check in failed), file=sys.stderr)
        return 1
    return 0


def cmd_triage(args):
    config.ensure_dirs()
    router = Router(use_llm=not args.no_model)
    rows = []
    for record in dataset.read_records(args.path):
        raw = record.get("alert", record)
        rows.append(router.triage(raw, deep=args.deep))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "triage.jsonl").open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
    (out / "handover.md").write_text(build_report(rows))
    counts = {}
    for row in rows:
        counts[row["decision"]["verdict"]] = counts.get(row["decision"]["verdict"], 0) + 1
    print(json.dumps({"alerts": len(rows), "verdicts": counts,
                      "mean_latency_ms": round(sum(r["meta"]["latency_ms"] for r in rows) / len(rows), 2)}))
    print(f"wrote {out / 'triage.jsonl'}")
    print(f"wrote {out / 'handover.md'}")
    return 0


def cmd_redteam(args):
    router = Router(use_llm=False)
    report = redteam.run(router)
    (config.ARTIFACTS / "redteam.json").write_text(json.dumps(report, indent=2))
    print(f"attacks {report['attacks']}  flagged {report['flagged']}  bypasses {report['bypasses']}")
    for item in report["results"]:
        print(f"  {item['attack']:<20} flagged={str(item['flagged']):<5} "
              f"verdict={item['verdict']:<20} route={item['route']}")
    if report["kb_findings"]:
        print(json.dumps(report["kb_findings"], indent=2))
    return 0


def cmd_serve(args):
    from .serve import run
    run(args.port)
    return 0


def cmd_all(args):
    for step in (cmd_data, cmd_train):
        code = step(args)
        if code:
            return code
    return cmd_eval(args)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="soccopilot")
    sub = parser.add_subparsers(dest="command", required=True)

    data = sub.add_parser("data")
    data.add_argument("--attack", type=int, default=300)
    data.add_argument("--benign", type=int, default=320)
    data.add_argument("--seed", type=int, default=20261217)
    data.set_defaults(func=cmd_data)

    train = sub.add_parser("train")
    train.set_defaults(func=cmd_train)

    evaluate = sub.add_parser("eval")
    evaluate.add_argument("--gate", action="store_true")
    evaluate.add_argument("--no-model", action="store_true")
    evaluate.set_defaults(func=cmd_eval)

    triage = sub.add_parser("triage")
    triage.add_argument("path")
    triage.add_argument("--out", default=str(config.OUT))
    triage.add_argument("--deep", action="store_true")
    triage.add_argument("--no-model", action="store_true")
    triage.set_defaults(func=cmd_triage)

    attack = sub.add_parser("redteam")
    attack.set_defaults(func=cmd_redteam)

    serve = sub.add_parser("serve")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(func=cmd_serve)

    everything = sub.add_parser("all")
    everything.add_argument("--attack", type=int, default=300)
    everything.add_argument("--benign", type=int, default=320)
    everything.add_argument("--seed", type=int, default=20261217)
    everything.add_argument("--gate", action="store_true")
    everything.add_argument("--no-model", action="store_true")
    everything.set_defaults(func=cmd_all)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
