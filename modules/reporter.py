"""Reporting utilities for metrics and generated YARA artifacts."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from rich.console import Console
from rich.table import Table

from modules.rule_engine import RuleGenerationResult
from modules.validator import ValidationMetrics


def _timestamp() -> str:
    """Return UTC timestamp string for report naming."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def print_metrics_table(family: str, engine: str, metrics: Optional[ValidationMetrics]) -> None:
    """Print validation metrics to console using rich table."""
    console = Console()
    table = Table(title="Auto YARA Engine Metrics")
    table.add_column("Family", justify="left")
    table.add_column("Engine", justify="left")
    table.add_column("TP")
    table.add_column("FP")
    table.add_column("TN")
    table.add_column("FN")
    table.add_column("Precision")
    table.add_column("Recall")
    table.add_column("F1")
    table.add_column("FPR")
    table.add_column("Time-to-Rule (s)")

    if metrics is None:
        table.add_row(family, engine, "-", "-", "-", "-", "-", "-", "-", "-", "-")
    else:
        table.add_row(
            family,
            engine,
            str(metrics.true_positives),
            str(metrics.false_positives),
            str(metrics.true_negatives),
            str(metrics.false_negatives),
            f"{metrics.precision:.4f}",
            f"{metrics.recall:.4f}",
            f"{metrics.f1_score:.4f}",
            f"{metrics.false_positive_rate:.4f}",
            f"{metrics.time_to_rule:.4f}",
        )

    console.print(table)


def save_reports(
    results_dir: Path,
    family: str,
    engine: str,
    rule_result: RuleGenerationResult,
    metrics: Optional[ValidationMetrics],
    sample_summary: Dict[str, Any],
) -> Dict[str, Path]:
    """Save JSON and CSV reports and a rule metadata manifest."""
    results_dir.mkdir(parents=True, exist_ok=True)
    stamp = _timestamp()

    payload: Dict[str, Any] = {
        "family": family,
        "engine": engine,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rule": {
            "path": str(rule_result.rule_path),
            "name": rule_result.rule_name,
            "engine": rule_result.engine,
            "selected_features": rule_result.selected_features,
            "generation_seconds": rule_result.generation_seconds,
        },
        "sample_summary": sample_summary,
        "metrics": asdict(metrics) if metrics else None,
    }

    json_path = results_dir / f"summary_{family}_{engine}_{stamp}.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    csv_path = results_dir / f"metrics_{family}_{engine}_{stamp}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "family",
                "engine",
                "tp",
                "fp",
                "tn",
                "fn",
                "precision",
                "recall",
                "f1_score",
                "false_positive_rate",
                "time_to_rule",
            ]
        )
        if metrics:
            writer.writerow(
                [
                    family,
                    engine,
                    metrics.true_positives,
                    metrics.false_positives,
                    metrics.true_negatives,
                    metrics.false_negatives,
                    metrics.precision,
                    metrics.recall,
                    metrics.f1_score,
                    metrics.false_positive_rate,
                    metrics.time_to_rule,
                ]
            )

    manifest_path = results_dir / f"rules_manifest_{stamp}.json"
    manifest_payload = {
        "generated_at": payload["generated_at"],
        "family": family,
        "engine": engine,
        "rules": [
            {
                "path": str(rule_result.rule_path),
                "name": rule_result.rule_name,
                "selected_feature_count": len(rule_result.selected_features),
            }
        ],
    }
    manifest_path.write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "manifest": manifest_path}
