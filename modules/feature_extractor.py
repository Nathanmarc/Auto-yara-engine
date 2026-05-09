"""Static feature extraction for normalized PE samples."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from config import MIN_STRING_LENGTH, NGRAM_SIZES, OPCODE_NGRAM_SIZE
from modules.preprocessor import NormalizedSample

ASCII_RE_TEMPLATE = rb"[ -~]{%d,}"
UNICODE_RE_TEMPLATE = rb"(?:[ -~]\x00){%d,}"


@dataclass
class SampleFeatures:
    """Container for all extracted static features from one sample."""

    file_path: Path
    label: int
    family: str
    is_packed: bool
    ngrams: Dict[str, int]
    strings: List[str]
    imports: List[str]
    opcodes: List[str]


def _byte_ngrams(data: bytes, n: int) -> Counter:
    """Build byte n-gram frequency counts using a sliding window."""
    counts: Counter = Counter()
    if len(data) < n:
        return counts

    for i in range(0, len(data) - n + 1):
        chunk = data[i : i + n]
        counts[f"{n}:{chunk.hex()}"] += 1
    return counts


def extract_ngrams(sample: NormalizedSample) -> Dict[str, int]:
    """Extract 4-gram and 8-gram frequencies from .text and .data sections."""
    merged = Counter()
    for section_name in (".text", ".data"):
        data = sample.sections.get(section_name, b"")
        for n in NGRAM_SIZES:
            merged.update(_byte_ngrams(data, n))
    return dict(merged)


def extract_strings(file_bytes: bytes) -> List[str]:
    """Extract ASCII and UTF-16LE-like Unicode strings from bytes."""
    ascii_re = re.compile(ASCII_RE_TEMPLATE % MIN_STRING_LENGTH)
    unicode_re = re.compile(UNICODE_RE_TEMPLATE % MIN_STRING_LENGTH)

    ascii_strings = [m.decode(errors="ignore") for m in ascii_re.findall(file_bytes)]
    unicode_raw = [m.decode("utf-16le", errors="ignore") for m in unicode_re.findall(file_bytes)]

    deduped = sorted({s.strip() for s in ascii_strings + unicode_raw if s.strip()})
    return deduped


def extract_imports(file_path: Path) -> List[str]:
    """Extract DLL and API imports from PE import table."""
    imports = set()
    try:
        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = (entry.dll or b"").decode(errors="ignore").lower()
                if dll:
                    imports.add(dll)
                for imp in entry.imports:
                    if imp.name:
                        imports.add(imp.name.decode(errors="ignore"))
        pe.close()
    except Exception:  # pylint: disable=broad-except
        return []

    return sorted(imports)


def _opcode_ngrams(mnemonics: List[str], n: int) -> List[str]:
    """Convert opcode mnemonic list into n-gram sequences."""
    if len(mnemonics) < n:
        return []
    return [" ".join(mnemonics[i : i + n]) for i in range(0, len(mnemonics) - n + 1)]


def extract_opcode_sequences(sample: NormalizedSample) -> List[str]:
    """Disassemble .text section and extract opcode 3-grams."""
    text_data = sample.sections.get(".text", b"")
    if not text_data:
        return []

    try:
        pe = pefile.PE(str(sample.file_path), fast_load=True)
        machine = pe.FILE_HEADER.Machine
        arch_mode = CS_MODE_64 if machine == 0x8664 else CS_MODE_32

        disassembler = Cs(CS_ARCH_X86, arch_mode)
        mnemonics = [inst.mnemonic for inst in disassembler.disasm(text_data, 0x0)]
        pe.close()
    except Exception:  # pylint: disable=broad-except
        return []

    return _opcode_ngrams(mnemonics, OPCODE_NGRAM_SIZE)


def extract_features(sample: NormalizedSample) -> SampleFeatures:
    """Extract all static features from one normalized sample."""
    raw_bytes = b""
    try:
        raw_bytes = sample.file_path.read_bytes()
    except Exception:  # pylint: disable=broad-except
        raw_bytes = b""

    return SampleFeatures(
        file_path=sample.file_path,
        label=sample.label,
        family=sample.family,
        is_packed=sample.is_packed,
        ngrams=extract_ngrams(sample),
        strings=extract_strings(raw_bytes),
        imports=extract_imports(sample.file_path),
        opcodes=extract_opcode_sequences(sample),
    )


def extract_features_batch(samples: List[NormalizedSample]) -> List[SampleFeatures]:
    """Extract static features for all parseable samples."""
    return [extract_features(sample) for sample in samples if sample.parse_ok]
