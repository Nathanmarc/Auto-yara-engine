"""CLI entry point for the Auto YARA Engine."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import List, Tuple

from sklearn.model_selection import train_test_split

from config import RANDOM_STATE, TRAIN_TEST_SPLIT, setup_logging
from modules.feature_extractor import SampleFeatures, extract_features_batch
from modules.preprocessor import NormalizedSample, preprocess_directory
from modules.reporter import print_metrics_table, save_reports
from modules.rule_engine import RuleGenerationResult, generate_rule
from modules.validator import ValidationMetrics, validate_rule


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments for engine execution."""
    parser = argparse.ArgumentParser(description="Automated YARA Rule Engine for static malware identification")
    parser.add_argument("--malware_dir", required=True, type=Path, help="Path to malware PE samples")
    parser.add_argument("--benign_dir", required=True, type=Path, help="Path to benign PE files")
    parser.add_argument(
        "--engine",
        default="biclustering",
        choices=["biclustering", "random_forest"],
        help="Rule generation engine",
    )
    parser.add_argument("--family", required=True, type=str, help="Malware family label")
    parser.add_argument("--validate", action="store_true", help="Run held-out validation after rule generation")
    parser.add_argument(
        "--output_dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Destination directory for rules and reports",
    )
    return parser.parse_args()


def _log_preprocess_summary(logger: logging.Logger, samples: List[NormalizedSample], label_name: str) -> None:
    """Emit parse and packed statistics for a corpus."""
    total = len(samples)
    parsed = sum(1 for sample in samples if sample.parse_ok)
    packed = sum(1 for sample in samples if sample.is_packed)
    failed = total - parsed

    logger.info("%s samples total=%d parsed=%d failed=%d packed(flagged)=%d", label_name, total, parsed, failed, packed)

    for sample in samples:
        if sample.error:
            logger.warning("Preprocess issue [%s]: %s", sample.file_path, sample.error)
        elif sample.is_packed:
            logger.warning("Packed/encrypted heuristic flag [%s]: entropy=%.3f", sample.file_path, sample.entropy)


def _split_train_validation(features: List[SampleFeatures]) -> Tuple[List[SampleFeatures], List[SampleFeatures]]:
    """Split features into train and validation sets with stratification where possible."""
    if len(features) < 2:
        return features, []

    labels = [feature.label for feature in features]
    label_variety = len(set(labels))

    if label_variety > 1 and len(features) >= 5:
        train, validation = train_test_split(
            features,
            train_size=TRAIN_TEST_SPLIT,
            random_state=RANDOM_STATE,
            stratify=labels,
        )
        return list(train), list(validation)

    split_index = max(1, int(len(features) * TRAIN_TEST_SPLIT))
    return features[:split_index], features[split_index:]


def _separate_classes(features: List[SampleFeatures]) -> Tuple[List[SampleFeatures], List[SampleFeatures]]:
    """Separate features into malware and benign collections."""
    malware = [feature for feature in features if feature.label == 1]
    benign = [feature for feature in features if feature.label == 0]
    return malware, benign


def _ensure_train_has_both_classes(
    train_features: List[SampleFeatures],
    validation_features: List[SampleFeatures],
) -> Tuple[List[SampleFeatures], List[SampleFeatures]]:
    """Guarantee training includes both labels when possible.

    For very small datasets (for example 1 malware and 1 benign), a naive split can
    move one class entirely into validation. This helper moves one sample back from
    validation to training so rule generation can proceed.
    """
    train_labels = {sample.label for sample in train_features}

    if 1 not in train_labels:
        for idx, sample in enumerate(validation_features):
            if sample.label == 1:
                train_features.append(validation_features.pop(idx))
                break

    train_labels = {sample.label for sample in train_features}
    if 0 not in train_labels:
        for idx, sample in enumerate(validation_features):
            if sample.label == 0:
                train_features.append(validation_features.pop(idx))
                break

    return train_features, validation_features


def main() -> int:
    """Run end-to-end static YARA generation pipeline."""
    args = parse_args()

    project_root = Path(__file__).resolve().parent
    output_root = args.output_dir.resolve()
    rules_dir = output_root / "rules"
    results_dir = output_root / "results"

    logger = setup_logging(log_dir=results_dir)
    logger.info("Starting Auto YARA Engine | family=%s engine=%s", args.family, args.engine)

    try:
        malware_samples = preprocess_directory(args.malware_dir, label=1, family=args.family)
        benign_samples = preprocess_directory(args.benign_dir, label=0, family="benign")
    except FileNotFoundError as exc:
        logger.error("Input path error: %s", exc)
        return 1

    _log_preprocess_summary(logger, malware_samples, "Malware")
    _log_preprocess_summary(logger, benign_samples, "Benign")

    features = extract_features_batch(malware_samples + benign_samples)
    if not features:
        logger.error("No valid parseable PE samples found. Exiting.")
        return 1

    train_features, validation_features = _split_train_validation(features)
    train_features, validation_features = _ensure_train_has_both_classes(train_features, validation_features)
    malware_train, benign_train = _separate_classes(train_features)

    if not malware_train or not benign_train:
        logger.error("Training split must include both malware and benign samples.")
        return 1

    rule_result: RuleGenerationResult = generate_rule(
        malware_train=malware_train,
        benign_train=benign_train,
        engine=args.engine,
        family=args.family,
        rules_dir=rules_dir,
    )
    logger.info("Rule generated: %s", rule_result.rule_path)

    metrics: ValidationMetrics | None = None
    if args.validate:
        if not validation_features:
            logger.warning("Validation requested but no held-out samples available; skipping validation")
        else:
            metrics = validate_rule(
                rule_path=rule_result.rule_path,
                validation_samples=validation_features,
                time_to_rule=rule_result.generation_seconds,
            )
            logger.info(
                "Validation complete | precision=%.4f recall=%.4f f1=%.4f fpr=%.4f",
                metrics.precision,
                metrics.recall,
                metrics.f1_score,
                metrics.false_positive_rate,
            )

    sample_summary = {
        "total_samples": len(features),
        "train_samples": len(train_features),
        "validation_samples": len(validation_features),
        "malware_train": len(malware_train),
        "benign_train": len(benign_train),
        "packed_flagged": sum(1 for sample in malware_samples + benign_samples if sample.is_packed),
        "parse_failures": sum(1 for sample in malware_samples + benign_samples if not sample.parse_ok),
        "project_root": str(project_root),
    }

    report_paths = save_reports(
        results_dir=results_dir,
        family=args.family,
        engine=args.engine,
        rule_result=rule_result,
        metrics=metrics,
        sample_summary=sample_summary,
    )

    print_metrics_table(family=args.family, engine=args.engine, metrics=metrics)
    logger.info("Reports saved | json=%s csv=%s manifest=%s", report_paths["json"], report_paths["csv"], report_paths["manifest"])
    logger.info("Completed successfully")
    return 0


if __name__ == "__main__":
    sys.exit(main())
