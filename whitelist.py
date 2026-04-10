import hashlib
import os
import subprocess
from functools import lru_cache

SAFE_NAMES = {
    "chrome.exe",
    "msedge.exe",
    "code.exe",
    "explorer.exe",
    "conhost.exe",
    "svchost.exe",
    "wudfhost.exe",
    "ipfsvc.exe",
}

# Optional pinning by hash/signature (extend over time).
SAFE_SHA256 = set()
SAFE_SIGNERS = {
    "Microsoft Windows",
    "Microsoft Corporation",
    "Google LLC",
}

BEHAVIORAL_OVERRIDE_REASONS = {
    "Encoded PowerShell command",
    "Hidden PowerShell execution",
    "PowerShell execution policy bypass",
    "PowerShell network retrieval or in-memory execution",
    "Office application spawned PowerShell",
    "Keylogging-related API or library reference",
    "Keyboard capture script pattern",
    "Office application spawned script host",
    "Script host spawned LOLBin child process",
}


def _normalize_path(path):
    if not path:
        return None
    try:
        return os.path.normcase(os.path.realpath(path))
    except OSError:
        return os.path.normcase(os.path.abspath(path))


SAFE_PATH_PREFIXES = tuple(
    _normalize_path(path)
    for path in (
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
    )
)


@lru_cache(maxsize=512)
def _sha256_file(path):
    normalized = _normalize_path(path)
    if not normalized or not os.path.exists(normalized) or not os.path.isfile(normalized):
        return None
    sha = hashlib.sha256()
    with open(normalized, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


@lru_cache(maxsize=512)
def _get_signer_subject(path):
    normalized = _normalize_path(path)
    if not normalized or not os.path.exists(normalized):
        return None
    command = [
        "powershell",
        "-NoProfile",
        "-Command",
        "(Get-AuthenticodeSignature -FilePath '{}' ).SignerCertificate.Subject".format(normalized.replace("'", "''")),
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=2, check=False)
        output = (result.stdout or "").strip()
        return output or None
    except (OSError, subprocess.SubprocessError):
        return None


def _path_is_safe(path):
    normalized = _normalize_path(path)
    if not normalized:
        return False
    for prefix in SAFE_PATH_PREFIXES:
        try:
            if os.path.commonpath([normalized, prefix]) == prefix:
                return True
        except ValueError:
            continue
    return False


def _signer_is_safe(signer_subject):
    if not signer_subject:
        return False
    lowered = signer_subject.lower()
    return any(signer.lower() in lowered for signer in SAFE_SIGNERS)


def get_process_identity(pid, fallback_name=None):
    name = (fallback_name or "").lower() if fallback_name else None
    exe_path = None
    sha256 = None
    signer = None

    try:
        import psutil
        proc = psutil.Process(pid)
        proc_name = proc.name()
        if proc_name:
            name = proc_name.lower()
        exe_path = proc.exe()
    except Exception:
        pass

    if exe_path:
        exe_path = _normalize_path(exe_path)
        sha256 = _sha256_file(exe_path)
        signer = _get_signer_subject(exe_path)

    return {
        "name": name,
        "path": exe_path,
        "sha256": sha256,
        "signer": signer,
    }


def is_whitelisted(identity, reasons=None):
    """
    identity format: {"name": str, "path": str, "sha256": str, "signer": str}
    """
    if not identity:
        return False

    name = (identity.get("name") or "").lower()
    path = identity.get("path")
    sha256 = identity.get("sha256")
    signer = identity.get("signer")
    reasons = set(reasons or ())

    if reasons & BEHAVIORAL_OVERRIDE_REASONS:
        return False

    if sha256 and sha256 in SAFE_SHA256:
        return True
    if path and _path_is_safe(path) and name in SAFE_NAMES:
        return True
    if path and _path_is_safe(path) and signer and _signer_is_safe(signer):
        return True
    return False
