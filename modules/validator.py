"""Validation utilities for generated YARA rules."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import yara

from modules.feature_extractor import SampleFeatures


@dataclass
class ValidationMetrics:
    """Holds confusion matrix counts and derived metrics."""

    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    time_to_rule: float


def _safe_divide(numerator: float, denominator: float) -> float:
    """Safely divide values, returning 0.0 when denominator is 0."""
    return numerator / denominator if denominator else 0.0


def validate_rule(rule_path: Path, validation_samples: Sequence[SampleFeatures], time_to_rule: float) -> ValidationMetrics:
    """Compile and validate a generated YARA rule against held-out samples."""
    compiled = yara.compile(filepath=str(rule_path))

    tp = fp = tn = fn = 0

    for sample in validation_samples:
        matches = compiled.match(str(sample.file_path))
        predicted = 1 if matches else 0
        actual = sample.label

        if predicted == 1 and actual == 1:
            tp += 1
        elif predicted == 1 and actual == 0:
            fp += 1
        elif predicted == 0 and actual == 0:
            tn += 1
        else:
            fn += 1

    precision = _safe_divide(tp, tp + fp)
    recall = _safe_divide(tp, tp + fn)
    f1_score = _safe_divide(2 * precision * recall, precision + recall)
    fpr = _safe_divide(fp, fp + tn)

    return ValidationMetrics(
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        false_positive_rate=fpr,
        time_to_rule=time_to_rule,
    )
