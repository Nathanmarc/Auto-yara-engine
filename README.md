# Auto YARA Engine

Auto YARA Engine is a command-line pipeline for generating YARA rules from PE samples. It preprocesses malware and benign corpora, extracts static features, builds a rule using either biclustering or Random Forest feature selection, and can optionally validate the rule against held-out samples.

## Features

- Recursively scans malware and benign input directories for PE files.
- Extracts section bytes, entropy, byte n-grams, strings, imports, and opcode sequences.
- Generates a YARA rule with either `biclustering` or `random_forest`.
- Optionally validates the generated rule on a split validation set.
- Writes JSON, CSV, and manifest reports for each run.

## Project Layout

- `main.py` - CLI entry point for the full pipeline.
- `config.py` - Shared constants and logging setup.
- `modules/preprocessor.py` - PE parsing, normalization, and entropy heuristics.
- `modules/feature_extractor.py` - Static feature extraction.
- `modules/rule_engine.py` - Rule generation logic.
- `modules/validator.py` - YARA validation against held-out samples.
- `modules/reporter.py` - Console metrics and report file output.
- `data/` - Input corpora, split into `malware/` and `benign/`.
- `rules/` - Generated YARA rules.
- `results/` - Run summaries, metrics, manifests, and logs.

## Requirements

- Python 3.10+ recommended
- Dependencies listed in `requirements.txt`
- PE samples for both malware and benign inputs

## Installation

```bash
pip install -r requirements.txt
```

## Usage

Run the engine from the project root:

```bash
python main.py --malware_dir data/malware --benign_dir data/benign --family TestFamily --engine biclustering --validate
```

### CLI Arguments

- `--malware_dir` - Path to the malware sample directory.
- `--benign_dir` - Path to the benign sample directory.
- `--family` - Malware family label used in the generated rule and reports.
- `--engine` - Rule generation engine, either `biclustering` or `random_forest`.
- `--validate` - Enable held-out validation after rule generation.
- `--output_dir` - Directory where `rules/` and `results/` are written. Defaults to the project directory.

## Output

Each run creates:

- A YARA rule under `rules/`
- A summary JSON report under `results/`
- A metrics CSV under `results/` when validation is enabled
- A rule manifest JSON under `results/`
- A log file at `results/auto_yara_engine.log`

## Notes

- The preprocessing step only keeps selected PE sections such as `.text`, `.data`, and `.rsrc`.
- Very small datasets may not support a clean train/validation split; the pipeline tries to keep both classes in training when possible.
- The generated rule includes a simple MZ header check and selected feature matches.
