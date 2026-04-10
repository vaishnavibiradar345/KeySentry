import logging
import os
from logging.handlers import RotatingFileHandler

from config import LOG_DIR, LOG_FILE_BACKUP_COUNT, LOG_FILE_MAX_BYTES, PROJECT_SLUG

_LOGGER_CACHE = {}


def _build_logger(name, filename):
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    os.makedirs(LOG_DIR, exist_ok=True)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    handler = RotatingFileHandler(
        os.path.join(LOG_DIR, filename),
        maxBytes=LOG_FILE_MAX_BYTES,
        backupCount=LOG_FILE_BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("[%(asctime)s] %(message)s"))
    logger.addHandler(handler)
    _LOGGER_CACHE[name] = logger
    return logger


def setup_logger():
    _build_logger(f"{PROJECT_SLUG}.events", "detections.log")
    _build_logger(f"{PROJECT_SLUG}.alerts", "alerts.log")


def log_event(message):
    _build_logger(f"{PROJECT_SLUG}.events", "detections.log").info(message)


def log_alert(message):
    _build_logger(f"{PROJECT_SLUG}.alerts", "alerts.log").info(message)
