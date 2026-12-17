from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from soccopilot.schema import normalize

SYSTEM = (
    "You are a SOC triage assistant. Given one normalised alert, return a single JSON "
    "object with verdict (true_positive, false_positive, needs_investigation), severity "
    "(low, medium, high, critical), confidence (0..1), technique (MITRE ATT&CK ID or "
    "empty string), and reasoning (one sentence)."
)


def export(source, target):
    rows = []
    with Path(source).open(encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            alert = normalize(record["alert"])
            verdict = "true_positive" if record["label"] == 1 else "false_positive"
            severity = "critical" if alert.severity_hint >= 12 else (
                "high" if alert.severity_hint >= 9 else (
                    "medium" if alert.severity_hint >= 6 else "low"))
            answer = {
                "verdict": verdict,
                "severity": severity,
                "confidence": 0.9 if record["label"] == 1 else 0.85,
                "technique": record["technique"] or "",
                "reasoning": f"rule {alert.rule!r} at severity {alert.severity_hint}/15 "
                             f"with source {alert.src_ip or 'unknown'}.",
            }
            rows.append({
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": alert.prompt_view()},
                ],
                "response": json.dumps(answer),
            })
    out = Path(target)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
    return len(rows), out


def train(config_path):
    try:
        import torch
        from datasets import Dataset
        from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
        from transformers import (AutoModelForCausalLM, AutoTokenizer,
                                  BitsAndBytesConfig, TrainingArguments)
        from trl import SFTTrainer
    except ImportError as exc:
        print(f"training dependencies missing: {exc}", file=sys.stderr)
        print("pip install torch transformers peft datasets trl bitsandbytes accelerate", file=sys.stderr)
        return 2

    import yaml
    settings = yaml.safe_load(Path(config_path).read_text())
    data_path = settings.get("train_file", "artifacts/sft.jsonl")
    rows = [json.loads(line) for line in Path(data_path).read_text().splitlines() if line.strip()]
    dataset = Dataset.from_list(rows)

    tokenizer = AutoTokenizer.from_pretrained(settings["model"], trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    quantization = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
        bnb_4bit_use_double_quant=True,
    ) if settings.get("quantization") == "4bit" else None

    model = AutoModelForCausalLM.from_pretrained(
        settings["model"], quantization_config=quantization, device_map="auto",
        trust_remote_code=True,
    )
    if quantization is not None:
        model = prepare_model_for_kbit_training(model)

    lora = LoraConfig(
        r=settings["lora_r"], lora_alpha=settings["lora_alpha"],
        lora_dropout=settings["lora_dropout"],
        target_modules=settings["target_modules"],
        task_type="CAUSAL_LM",
    )
    model = get_peft_model(model, lora)

    def format_row(row):
        return tokenizer.apply_chat_template(
            row["messages"] + [{"role": "assistant", "content": row["response"]}],
            tokenize=False,
        )

    arguments = TrainingArguments(
        output_dir=settings["output_dir"],
        num_train_epochs=settings["epochs"],
        per_device_train_batch_size=settings["batch_size"],
        gradient_accumulation_steps=settings["gradient_accumulation"],
        learning_rate=settings["learning_rate"],
        logging_steps=10,
        save_strategy="epoch",
        bf16=True,
        report_to=[],
    )
    trainer = SFTTrainer(
        model=model, args=arguments, train_dataset=dataset,
        formatting_func=format_row, max_seq_length=settings["max_length"],
    )
    trainer.train()
    trainer.save_model(settings["output_dir"])
    tokenizer.save_pretrained(settings["output_dir"])
    print(f"saved adapter to {settings['output_dir']}")
    return 0


def main():
    parser = argparse.ArgumentParser(prog="train_lora")
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--source", default=str(ROOT / "data" / "raw" / "alerts.jsonl"))
    parser.add_argument("--target", default=str(ROOT / "artifacts" / "sft.jsonl"))
    parser.add_argument("--config", default=str(ROOT / "config" / "lora.yaml"))
    args = parser.parse_args()

    if args.export:
        count, path = export(args.source, args.target)
        print(f"wrote {count} examples to {path}")
        return 0
    return train(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
