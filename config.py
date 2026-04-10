import os

PROJECT_NAME = "KeySentry"
PROJECT_SLUG = "keysentry"


def _env_int(name, default, minimum=None):
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    if minimum is not None and value < minimum:
        return default
    return value


def _env_float(name, default, minimum=None):
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if minimum is not None and value < minimum:
        return default
    return value


def _env_bool(name, default):
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_choice(name, default, choices):
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    value = raw.strip().lower()
    return value if value in choices else default


def _cwd_path(folder_name):
    return os.path.abspath(os.path.join(os.getcwd(), folder_name))


# Detection policy
RISK_THRESHOLD = _env_int("KEYSENTRY_RISK_THRESHOLD", 8, minimum=1)
SCAN_INTERVAL_SECONDS = _env_int("KEYSENTRY_SCAN_INTERVAL_SECONDS", 5, minimum=1)
EVENT_CACHE_TTL_SECONDS = _env_int("KEYSENTRY_EVENT_CACHE_TTL_SECONDS", 3600, minimum=60)
EVENT_CACHE_MAX_SIZE = _env_int("KEYSENTRY_EVENT_CACHE_MAX_SIZE", 4096, minimum=128)
UNUSUAL_PORT_HIT_THRESHOLD = _env_int("KEYSENTRY_UNUSUAL_PORT_HIT_THRESHOLD", 5, minimum=2)

# Response policy: "alert", "block", "quarantine"
RESPONSE_MODE = _env_choice("KEYSENTRY_RESPONSE_MODE", "alert", {"alert", "block", "quarantine"})

# If True, ask before kill/quarantine when threshold is hit.
MANUAL_APPROVAL = _env_bool("KEYSENTRY_MANUAL_APPROVAL", True)

# Storage
LOG_DIR = os.path.abspath(os.getenv("KEYSENTRY_LOG_DIR", _cwd_path("logs")))
QUARANTINE_DIR = os.path.abspath(os.getenv("KEYSENTRY_QUARANTINE_DIR", _cwd_path("quarantine")))

# Logging policy
LOG_FILE_MAX_BYTES = _env_int("KEYSENTRY_LOG_FILE_MAX_BYTES", 1_048_576, minimum=16_384)
LOG_FILE_BACKUP_COUNT = _env_int("KEYSENTRY_LOG_FILE_BACKUP_COUNT", 3, minimum=1)

# Response timing
PROCESS_TERMINATION_TIMEOUT_SECONDS = _env_float(
    "KEYSENTRY_PROCESS_TERMINATION_TIMEOUT_SECONDS",
    3.0,
    minimum=0.5,
)
QUARANTINE_RETRY_COUNT = _env_int("KEYSENTRY_QUARANTINE_RETRY_COUNT", 3, minimum=1)
QUARANTINE_RETRY_DELAY_SECONDS = _env_float(
    "KEYSENTRY_QUARANTINE_RETRY_DELAY_SECONDS",
    0.25,
    minimum=0.05,
)

# Connection tracking policy
CONNECTION_STATE_TTL_SECONDS = _env_int("KEYSENTRY_CONNECTION_STATE_TTL_SECONDS", 600, minimum=60)
CONNECTION_STATE_MAX_SIZE = _env_int("KEYSENTRY_CONNECTION_STATE_MAX_SIZE", 4096, minimum=128)
COMMON_PORTS = {21, 22, 25, 53, 80, 110, 143, 389, 443, 445, 587, 993, 995}

# Heuristic tuning
SCRIPT_HOST_NAMES = {
    "powershell.exe",
    "pwsh.exe",
    "python.exe",
    "pythonw.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
}
OFFICE_PARENT_NAMES = {
    "winword.exe",
    "excel.exe",
    "outlook.exe",
    "powerpnt.exe",
    "onenote.exe",
}
USER_WRITABLE_PATH_SEGMENTS = (
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\public\\",
    "\\temp\\",
)
