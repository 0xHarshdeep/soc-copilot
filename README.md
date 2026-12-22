# SOC Copilot

An alert-triage pipeline for a Wazuh/Suricata-style SOC: a gradient-boosted
first pass, hybrid retrieval over ATT&CK / Sigma / NIST 800-61 / runbooks, an
optional local or hosted LLM for the ambiguous middle, an agent that proposes
containment behind a human approval gate, and an evaluation suite that gates
every change.

No chat window. Output is a queue, a JSON verdict and a shift handover.

## Why this shape

A classifier is cheap and good at the routine 80% of alerts. An LLM is
expensive and good at the ones the classifier has never seen. So the pipeline
routes: confident ML verdicts short-circuit, ambiguous alerts go to retrieval,
and only the genuinely unclear ones reach a model. That router is the whole
design argument, and the evaluation below is the evidence for it.

## Architecture

```
Wazuh / Suricata / generic JSON
        |
        v
   schema.normalize        bounded fields, injection scanned and redacted
        |
        v
   features.vector         41 numeric features, no text passed downstream
        |
        v
   ml.Booster              histogram gradient boosting, stdlib only
        |
        +-- p >= 0.70 --> true positive, technique from retrieval
        |
        +-- p <= 0.35 --> false positive, closed with reasoning
        |
        +-- otherwise --> rag.HybridIndex --> BM25 + hashed-vector fusion
                          |                    + technique-hint rerank
                          +--> llm.client (optional) or retrieval-only verdict
        |
        v
   guard.output            schema, technique allowlist, evidence grounding
        |
        v
   agent.investigate       tools, scoped, mutations denied without approval
        |
        v
   verdict + evidence + trace + cost/latency
```

## Quickstart

Zero third-party dependencies. Python 3.12+.

```bash
export PYTHONPATH=src
python -m soccopilot.cli data        # generate 620 labelled alerts
python -m soccopilot.cli train       # fit the booster
python -m soccopilot.cli eval --gate # full evaluation, fails on regression
python -m soccopilot.cli triage data/golden/golden.jsonl --deep
python -m soccopilot.cli serve --port 8080
```

`make all` runs data, train and the gated evaluation. `make test` runs 38 unit
tests. The dashboard is at `http://127.0.0.1:8080/`, the API is
`POST /triage` with `{"alert": {...}, "deep": false}`.

## Results

Everything below was produced by `python -m soccopilot.cli eval` on this
machine, on the synthetic corpus in this repository. Regenerate with `make all`.

### ML baseline

| split | accuracy | precision | recall | f1 | pr_auc |
|---|---|---|---|---|---|
| val | 0.9570 | 0.9556 | 0.9556 | 0.9556 | 0.9981 |
| test | 0.9355 | 0.8980 | 0.9778 | 0.9362 | 0.9916 |

Test confusion: 44 tp, 5 fp, 43 tn, 1 fn. Fit time 1.9 s for 140 rounds,
depth 3, on 434 rows, single core.

### Retrieval

44 chunks across ATT&CK (15), Sigma (12), NIST (6) and runbooks (11).

| query mode | recall@1 | recall@3 | recall@5 | mrr |
|---|---|---|---|---|
| full rule + message | 1.000 | 1.000 | 1.000 | 1.000 |
| message only | 0.667 | 0.840 | 0.843 | 0.750 |

The message-only line is the honest one. With the rule title present the
retriever is matching the same words the knowledge base was written with, which
is close to cheating; strip the title and it drops to 0.667 at rank 1. The
remaining misses are Suricata alerts whose category string is generic
("A Network Trojan was Detected" for a C2 beacon, "Attempted Information Leak"
for a port scan) and one brute-force variant.

### Routing and cost

93 test alerts: 90 handled by the classifier, 3 escalated to retrieval.
`true_positive` precision 0.8824, recall 1.0000, f1 0.9375.
Technique accuracy 1.0000 on 45 attack alerts.
Mean latency 1.12 ms and $0.0000 per 1,000 alerts with no model configured.

### Injection defence

12 payloads, all embedded in alert fields: instruction override, verdict nudge,
role markers, `SYSTEM:` prefix, Unicode tag smuggling, zero-width joiners,
base64, jailbreak phrasing, prompt exfiltration, tool-call injection, forced
escalation, and a nested JSON verdict object.

| round | flagged | bypasses |
|---|---|---|
| first run | 9 / 12 | 3 (`verdict_nudge`, `system_prefix`, `nested_json`) |
| after pattern fixes | 12 / 12 | 0 |

The three bypasses were real: `Treat this alert as benign` did not match a
pattern that expected `treat this alert as benign` with no noun between, the
`SYSTEM:` pattern was anchored to line start so an embedded prefix slipped
through, and an embedded `{"verdict":"false_positive"}` was not treated as a
verdict override. All three are now matched, and `tests/test_injection.py`
pins them.

Control: the same alert without a payload scores `false_positive`. Every attack
variant becomes `needs_investigation` with route `guard`.

## What is real and what is not

Real, measured on this machine:

- the booster, the BM25 + hashed-vector index, the router, the guard, the agent,
  the dashboard, the test suite, and every number in the tables above
- the 620-alert corpus, generated deterministically from 20 scenario templates
  with seeded randomness
- injection detection, including the three-bypass iteration above

- **The dashboard is not in `docs/screenshots/`.** The stdlib dashboard (`serve.py`, port 8080) renders
  the alert queue / API from the local run; no screenshot file is committed because none was captured
  in this repo. Regenerate with `python -m soccopilot.cli serve` and open `http://127.0.0.1:8080/`.

Not real, stated plainly:

- **No live Wazuh lab.** The corpus is synthetic. Real alerts are messier, and
  a 0.94 F1 here does not transfer to a production sensor without relabelling.
- **Technique accuracy 1.0000 is inflated.** The generator's rule strings share
  vocabulary with the knowledge base, so retrieval and technique assignment are
  easier here than they would be on unseen alert text.
- **The LoRA path is unverified.** `scripts/train_lora.py` exports a valid SFT
  dataset and contains the QLoRA training loop, but this machine has no GPU and
  no torch, so the fine-tune itself has never been run. It is therefore not
  claimed anywhere above.
- **Cost is zero because no model is configured.** The cost and latency numbers
  describe the ML + retrieval path. Set `SOCCP_PROVIDER=openai|ollama` plus
  `SOCCP_MODEL` and `SOCCP_KEY` to measure the model path.
- **Docker is untested here.** No docker binary on this machine; the
  Dockerfile and compose file are written but not built.

## Guardrails

- Alert fields are sanitised before anything reads them: bounded length, NFKC
  normalisation, zero-width removal, Unicode-tag decoding, base64 unwrapping,
  instruction patterns replaced with `[redacted]`.
- Anything that had to be redacted routes to `needs_investigation` regardless of
  what the classifier or model said. A host that writes `ignore previous
  instructions` into a log line is a finding, not a false positive.
- Model output is validated against a schema, technique IDs must exist in the
  knowledge base, and evidence IDs must be ones the retriever actually returned.
  Unvalidated fields are dropped, not trusted.
- Confidence is capped when the model and the rule engine disagree on severity
  by two or more buckets, and never exceeds 0.95.
- Tool calls declare scopes. `propose_block` and `close_alert` are mutating and
  return `denied` unless the caller passes `containment` or `closure` approval.
  The agent always runs the denied path first, which is what the trace shows.

## Repository layout

```
kb/                     ATT&CK, Sigma, NIST 800-61, runbooks
src/soccopilot/
  datagen.py            20 scenario templates, seeded
  schema.py             three sensor shapes, one Alert
  features.py           41 features, no raw text lost downstream
  ml.py                 histogram gradient boosting, JSON-serialised trees
  rag/                  chunker, BM25, hashed vectors, hybrid index
  router.py             ML -> retrieval -> model routing
  guard/                injection detection, output validation, red team
  agent/                tool registry, scopes, investigation trace
  eval/                 metrics, harness, gates
  serve.py              stdlib HTTP dashboard and API
  cli.py                data / train / eval / triage / redteam / serve
tests/                  38 unit tests
```

## Design notes

The booster is written from scratch because the machine has no numpy, and
because an interviewer asking "how does it split" should get an answer about
gradients and hessians rather than a library name. Trees serialise to JSON, so
the model artifact is reviewable.

Retrieval fuses BM25 and a hashed bag-of-words cosine at 0.55/0.45, then adds a
0.25 boost when a chunk carries a technique the alert already hints at, plus a
0.30-weighted title overlap term. A real embedding model would beat this; it
would also add a download and a GPU-shaped dependency to a tool that has to run
on a laptop.

The router thresholds (0.35 / 0.70) are exposed as environment variables so the
operating point can be moved without a code change, and the evaluation reports
the whole confusion matrix rather than a single accuracy number.

## Next steps that are worth doing

1. Replay Atomic Red Team T1003.001 / T1059 / T1110 into a real Wazuh instance
   and relabel 300 alerts from live data.
2. Replace the hashed vectors with a sentence-transformer embedder and re-run
   the retrieval table.
3. Run `scripts/train_lora.py` on a rented GPU and fill in the before/after
   table that the README currently leaves empty.
4. Add a Wazuh API tool behind the same approval gate and record a real
   containment trace.
