"""Configuration and logging setup for the Auto YARA Engine."""

from __future__ import annotations

import logging
from pathlib import Path

NGRAM_SIZE = 4
MIN_SAMPLE_COVERAGE = 0.80
MAX_BENIGN_COVERAGE = 0.05
ENTROPY_THRESHOLD = 7.2
TRAIN_TEST_SPLIT = 0.80
MIN_STRING_LENGTH = 6
TOP_FEATURES_ML = 20

# Additional extraction defaults that keep requested constants intact.
NGRAM_SIZES = (4, 8)
OPCODE_NGRAM_SIZE = 3
RANDOM_STATE = 42
MAX_FEATURE_VOCAB = 5000
LOG_FILE_NAME = "auto_yara_engine.log"


def setup_logging(log_dir: Path) -> logging.Logger:
    """Configure logging with INFO to console and DEBUG to file.

    Args:
        log_dir: Directory where debug log file should be stored.

    Returns:
        Configured root logger instance.
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / LOG_FILE_NAME

    logger = logging.getLogger("auto_yara_engine")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s | %(name)s | %(levelname)s | %(filename)s:%(lineno)d | %(message)s")
    )

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    logger.propagate = False
    return logger
