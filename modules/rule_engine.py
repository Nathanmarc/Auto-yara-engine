"""YARA rule generation via biclustering or Random Forest."""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Set, Tuple

import numpy as np
from sklearn.cluster import SpectralBiclustering
from sklearn.ensemble import RandomForestClassifier

from config import (
    MAX_BENIGN_COVERAGE,
    MAX_FEATURE_VOCAB,
    MIN_SAMPLE_COVERAGE,
    RANDOM_STATE,
    TOP_FEATURES_ML,
)
from modules.feature_extractor import SampleFeatures


@dataclass
class RuleGenerationResult:
    """Outcome metadata from YARA rule generation."""

    rule_path: Path
    rule_name: str
    engine: str
    selected_features: List[str]
    generation_seconds: float


def _top_vocab_by_presence(samples: Sequence[SampleFeatures], limit: int) -> List[str]:
    """Return top feature keys by per-sample presence count."""
    presence = Counter()
    for sample in samples:
        presence.update(set(sample.ngrams.keys()))
    return [feature for feature, _ in presence.most_common(limit)]


def _presence_matrix(samples: Sequence[SampleFeatures], features: Sequence[str]) -> np.ndarray:
    """Build a binary sample-feature presence matrix."""
    matrix = np.zeros((len(samples), len(features)), dtype=np.int8)
    for i, sample in enumerate(samples):
        keys = set(sample.ngrams.keys())
        for j, feature in enumerate(features):
            matrix[i, j] = 1 if feature in keys else 0
    return matrix


def _coverage(feature: str, samples: Sequence[SampleFeatures]) -> float:
    """Compute feature presence coverage over a sample set."""
    if not samples:
        return 0.0
    hits = sum(1 for sample in samples if feature in sample.ngrams)
    return hits / len(samples)


def _select_bicluster_features(
    malware_samples: Sequence[SampleFeatures], benign_samples: Sequence[SampleFeatures]
) -> List[str]:
    """Select n-grams using biclustering and configured coverage thresholds."""
    if len(malware_samples) < 2:
        return []

    vocab = _top_vocab_by_presence(malware_samples, MAX_FEATURE_VOCAB)
    if len(vocab) < 2:
        return []

    matrix = _presence_matrix(malware_samples, vocab)

    selected: Set[str] = set()
    try:
        n_clusters = min(3, max(2, len(malware_samples) // 2))
        model = SpectralBiclustering(n_clusters=n_clusters, random_state=RANDOM_STATE)
        model.fit(matrix)

        for cluster_idx in range(model.rows_.shape[0]):
            row_mask = model.rows_[cluster_idx]
            col_mask = model.columns_[cluster_idx]
            if not np.any(row_mask) or not np.any(col_mask):
                continue

            cluster_samples = [sample for i, sample in enumerate(malware_samples) if row_mask[i]]
            cluster_features = [feature for j, feature in enumerate(vocab) if col_mask[j]]

            for feature in cluster_features:
                m_cov = _coverage(feature, cluster_samples)
                b_cov = _coverage(feature, benign_samples)
                if m_cov >= MIN_SAMPLE_COVERAGE and b_cov < MAX_BENIGN_COVERAGE:
                    selected.add(feature)
    except Exception:
        selected.clear()

    if selected:
        return sorted(selected)

    fallback: List[str] = []
    for feature in vocab:
        m_cov = _coverage(feature, malware_samples)
        b_cov = _coverage(feature, benign_samples)
        if m_cov >= MIN_SAMPLE_COVERAGE and b_cov < MAX_BENIGN_COVERAGE:
            fallback.append(feature)
    return fallback[:TOP_FEATURES_ML]


def _sample_to_ml_features(sample: SampleFeatures) -> Dict[str, float]:
    """Flatten sample features into ML-ready scalar feature map."""
    vector: Dict[str, float] = {}
    for ngram_key, count in sample.ngrams.items():
        vector[f"ngram:{ngram_key}"] = float(count)

    for string_value in sample.strings[:100]:
        vector[f"str:{string_value}"] = 1.0

    for import_value in sample.imports[:100]:
        vector[f"api:{import_value}"] = 1.0

    return vector


def _vectorize_dicts(feature_dicts: Sequence[Dict[str, float]]) -> Tuple[np.ndarray, List[str]]:
    """Vectorize list of sparse dict features into dense matrix and feature names."""
    vocab: Dict[str, int] = {}
    for feature_map in feature_dicts:
        for key in feature_map:
            if key not in vocab:
                vocab[key] = len(vocab)

    matrix = np.zeros((len(feature_dicts), len(vocab)), dtype=np.float32)
    for row_idx, feature_map in enumerate(feature_dicts):
        for key, value in feature_map.items():
            col_idx = vocab[key]
            matrix[row_idx, col_idx] = value

    feature_names = [None] * len(vocab)
    for name, idx in vocab.items():
        feature_names[idx] = name

    return matrix, feature_names  # type: ignore[return-value]


def _select_ml_features(
    malware_samples: Sequence[SampleFeatures], benign_samples: Sequence[SampleFeatures]
) -> List[str]:
    """Select top important features from a RandomForest model."""
    all_samples = list(malware_samples) + list(benign_samples)
    if len(all_samples) < 4:
        return []

    feature_dicts = [_sample_to_ml_features(sample) for sample in all_samples]
    labels = np.array([sample.label for sample in all_samples])

    matrix, feature_names = _vectorize_dicts(feature_dicts)
    model = RandomForestClassifier(
        n_estimators=200,
        random_state=RANDOM_STATE,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(matrix, labels)

    ranked_indices = np.argsort(model.feature_importances_)[::-1]
    top_indices = ranked_indices[:TOP_FEATURES_ML]
    return [feature_names[idx] for idx in top_indices if model.feature_importances_[idx] > 0]


def _feature_to_yara_string(feature: str, index: int) -> str:
    """Convert selected feature into a YARA strings entry."""
    if feature.startswith("ngram:"):
        _, payload = feature.split("ngram:", maxsplit=1)
        _, hex_blob = payload.split(":", maxsplit=1)
        hex_parts = " ".join(hex_blob[i : i + 2] for i in range(0, len(hex_blob), 2))
        return f"        $hex_{index} = {{ {hex_parts} }}"

    if feature.startswith("str:"):
        value = feature.split("str:", maxsplit=1)[1].replace('"', "")
        return f"        $str_{index} = \"{value}\""

    if feature.startswith("api:"):
        value = feature.split("api:", maxsplit=1)[1].replace('"', "")
        return f"        $api_{index} = \"{value}\""

    value = feature.replace('"', "")
    return f"        $str_{index} = \"{value}\""


def _build_rule_text(rule_name: str, family: str, engine: str, features: Iterable[str]) -> str:
    """Render final YARA rule text from selected features."""
    selected = list(features)
    if not selected:
        selected = ["ngram:4:4d5a9000"]

    yara_strings = [_feature_to_yara_string(feature, idx + 1) for idx, feature in enumerate(selected)]
    threshold = 3 if len(yara_strings) >= 3 else 1

    generated_date = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "\n".join(
        [
            f"rule {rule_name} {{",
            "    meta:",
            '        description = "Auto-generated by AutoYaraEngine"',
            f'        family = "{family}"',
            f'        generated_date = "{generated_date}"',
            f'        engine = "{engine}"',
            "    strings:",
            *yara_strings,
            "    condition:",
            f"        uint16(0) == 0x5A4D and {threshold} of them",
            "}",
            "",
        ]
    )


def generate_rule(
    malware_train: Sequence[SampleFeatures],
    benign_train: Sequence[SampleFeatures],
    engine: str,
    family: str,
    rules_dir: Path,
) -> RuleGenerationResult:
    """Generate a YARA rule using selected engine and save to disk."""
    start = time.perf_counter()
    rules_dir.mkdir(parents=True, exist_ok=True)

    engine = engine.lower()
    if engine == "biclustering":
        selected_features = _select_bicluster_features(malware_train, benign_train)
    elif engine == "random_forest":
        selected_features = _select_ml_features(malware_train, benign_train)
    else:
        raise ValueError(f"Unsupported engine: {engine}")

    rule_name = f"{family}_AutoGenerated".replace(" ", "_")
    rule_text = _build_rule_text(rule_name=rule_name, family=family, engine=engine, features=selected_features)

    output_path = rules_dir / f"{rule_name}_{engine}.yar"
    output_path.write_text(rule_text, encoding="utf-8")

    elapsed = time.perf_counter() - start
    return RuleGenerationResult(
        rule_path=output_path,
        rule_name=rule_name,
        engine=engine,
        selected_features=selected_features,
        generation_seconds=elapsed,
    )
