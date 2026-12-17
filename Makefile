PY ?= python3
export PYTHONPATH := src

data:
	$(PY) -m soccopilot.cli data

train:
	$(PY) -m soccopilot.cli train

eval:
	$(PY) -m soccopilot.cli eval --gate

redteam:
	$(PY) -m soccopilot.cli redteam

triage:
	$(PY) -m soccopilot.cli triage data/golden/golden.jsonl --deep

serve:
	$(PY) -m soccopilot.cli serve --port 8080

test:
	$(PY) -m unittest discover -s tests -t .

all: data train eval
