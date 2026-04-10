import os

from config import SCRIPT_HOST_NAMES
from detector_utils import (
    SYSTEM_PROCESSES,
    get_parent_name,
    is_office_spawned_script_host,
    path_is_user_writable,
)


SUSPICIOUS_NAME_TERMS = {
    "keylog",
    "keystroke",
    "keyboardspy",
    "pynput",
    "pyhook",
}


def _add_finding(findings, seen, pid, name, reason):
    key = (pid, reason)
    if key in seen:
        return
    seen.add(key)
    findings.append({"pid": pid, "name": name, "reason": reason})


def detect_suspicious_processes(processes, process_lookup):
    suspicious = []
    seen = set()

    for proc in processes:
        pid = proc.get("pid")
        name = proc.get("name")
        exe_path = proc.get("exe")

        if not pid or not name:
            continue

        lowered_name = name.lower()
        if lowered_name in SYSTEM_PROCESSES:
            continue

        parent_name = get_parent_name(proc, process_lookup)
        command_artifacts = " ".join(
            os.path.basename(token).lower()
            for token in (proc.get("cmdline") or [])
            if token
        )
        artifact_names = " ".join(part for part in (lowered_name, command_artifacts) if part)

        if any(term in artifact_names for term in SUSPICIOUS_NAME_TERMS):
            _add_finding(suspicious, seen, pid, name, "Suspicious keylogger-related naming")

        if lowered_name in SCRIPT_HOST_NAMES and path_is_user_writable(exe_path):
            _add_finding(suspicious, seen, pid, name, "Script host running from user-writable path")

        if exe_path and path_is_user_writable(exe_path) and lowered_name not in SCRIPT_HOST_NAMES:
            _add_finding(suspicious, seen, pid, name, "Executable running from user-writable path")

        if is_office_spawned_script_host(proc, process_lookup):
            _add_finding(suspicious, seen, pid, name, "Office application spawned script host")

        if parent_name in SCRIPT_HOST_NAMES and lowered_name in {"cmd.exe", "regsvr32.exe", "rundll32.exe"}:
            _add_finding(suspicious, seen, pid, name, "Script host spawned LOLBin child process")

    return suspicious
