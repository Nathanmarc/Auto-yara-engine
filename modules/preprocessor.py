"""Static PE preprocessing and normalization utilities."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import pefile

from config import ENTROPY_THRESHOLD


@dataclass
class NormalizedSample:
    """Represents a normalized PE sample ready for feature extraction."""

    file_path: Path
    label: int
    family: str
    sections: Dict[str, bytes]
    entropy: float
    is_packed: bool
    parse_ok: bool
    error: Optional[str] = None


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy for byte content.

    Args:
        data: Raw bytes to analyze.

    Returns:
        Entropy value in bits per byte.
    """
    if not data:
        return 0.0

    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def _section_name(section: pefile.SectionStructure) -> str:
    """Normalize a PE section name."""
    return section.Name.rstrip(b"\x00").decode(errors="ignore").strip().lower()


def _extract_target_sections(pe: pefile.PE) -> Dict[str, bytes]:
    """Extract stable section bytes from target PE sections."""
    target_names = {".text", ".data", ".rsrc"}
    extracted: Dict[str, bytes] = {}

    for section in pe.sections:
        name = _section_name(section)
        if name in target_names:
            extracted[name] = section.get_data() or b""

    return extracted


def preprocess_file(file_path: Path, label: int, family: str) -> NormalizedSample:
    """Parse and normalize a single PE file.

    Args:
        file_path: Path to PE file.
        label: Numeric label (1 for malware, 0 for benign).
        family: Family name associated with sample.

    Returns:
        NormalizedSample containing section data and entropy metadata.
    """
    try:
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories()

        sections = _extract_target_sections(pe)
        joined = b"".join(sections.values())
        entropy = shannon_entropy(joined)
        is_packed = entropy > ENTROPY_THRESHOLD

        pe.close()
        return NormalizedSample(
            file_path=file_path,
            label=label,
            family=family,
            sections=sections,
            entropy=entropy,
            is_packed=is_packed,
            parse_ok=True,
        )
    except FileNotFoundError as exc:
        return NormalizedSample(
            file_path=file_path,
            label=label,
            family=family,
            sections={},
            entropy=0.0,
            is_packed=False,
            parse_ok=False,
            error=str(exc),
        )
    except pefile.PEFormatError as exc:
        return NormalizedSample(
            file_path=file_path,
            label=label,
            family=family,
            sections={},
            entropy=0.0,
            is_packed=False,
            parse_ok=False,
            error=f"Malformed PE: {exc}",
        )
    except Exception as exc:  # pylint: disable=broad-except
        return NormalizedSample(
            file_path=file_path,
            label=label,
            family=family,
            sections={},
            entropy=0.0,
            is_packed=False,
            parse_ok=False,
            error=f"Unexpected preprocessing error: {exc}",
        )


def iter_pe_files(directory: Path) -> Iterable[Path]:
    """Yield probable PE files from a directory recursively."""
    for path in directory.rglob("*"):
        if path.is_file():
            yield path


def preprocess_directory(directory: Path, label: int, family: str) -> List[NormalizedSample]:
    """Preprocess all files in a directory for batch static analysis.

    Args:
        directory: Input directory containing PE samples.
        label: Numeric class label.
        family: Family name.

    Returns:
        List of normalized samples, including failed parses with error metadata.
    """
    if not directory.exists():
        raise FileNotFoundError(f"Directory not found: {directory}")

    samples: List[NormalizedSample] = []
    for file_path in iter_pe_files(directory):
        samples.append(preprocess_file(file_path=file_path, label=label, family=family))
    return samples
