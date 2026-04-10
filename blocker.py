import psutil
import os
import shutil
import time
from whitelist import is_whitelisted, get_process_identity
from logger import log_event
from config import (
    PROCESS_TERMINATION_TIMEOUT_SECONDS,
    QUARANTINE_RETRY_COUNT,
    QUARANTINE_RETRY_DELAY_SECONDS,
)

CURRENT_PID = os.getpid()

def _quarantine_binary(exe_path, quarantine_dir):
    if not exe_path or not os.path.exists(exe_path):
        return None, "file unavailable"
    os.makedirs(quarantine_dir, exist_ok=True)
    base_name = os.path.basename(exe_path)
    target = os.path.join(quarantine_dir, base_name)
    if os.path.exists(target):
        target = os.path.join(quarantine_dir, f"{os.path.splitext(base_name)[0]}_{int(time.time())}{os.path.splitext(base_name)[1]}")
    last_error = None
    for _ in range(QUARANTINE_RETRY_COUNT):
        try:
            shutil.move(exe_path, target)
            return target, None
        except (OSError, shutil.Error) as exc:
            last_error = str(exc)
            time.sleep(QUARANTINE_RETRY_DELAY_SECONDS)
    return None, last_error or "move failed"


def _terminate_process(proc):
    proc.terminate()
    try:
        proc.wait(timeout=PROCESS_TERMINATION_TIMEOUT_SECONDS)
    except psutil.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=PROCESS_TERMINATION_TIMEOUT_SECONDS)


def block_process(pid, name, reasons, response_mode="block", quarantine_dir="quarantine", identity=None):
    try:
        if not pid:
            return "skipped_invalid_pid"

        if pid == CURRENT_PID:
            return "skipped_self"

        identity = identity or get_process_identity(pid, fallback_name=name)
        if is_whitelisted(identity, reasons=reasons):
            return "skipped_whitelisted"

        proc = psutil.Process(pid)
        reason_text = ", ".join(sorted(reasons)) if isinstance(reasons, (set, list, tuple)) else str(reasons)

        if response_mode == "alert":
            message = f"[ALERT] {name} (PID: {pid}) | Reasons: {reason_text}"
            print(message)
            log_event(message)
            return "alerted"

        _terminate_process(proc)
        action_label = "BLOCKED"

        if response_mode == "quarantine":
            exe_path = identity.get("path")
            moved_to, quarantine_error = _quarantine_binary(exe_path, quarantine_dir)
            if moved_to:
                action_label = "QUARANTINED"
                reason_text = f"{reason_text} | Quarantine: {moved_to}"
            else:
                reason_text = f"{reason_text} | Quarantine skipped ({quarantine_error})"

        message = f"[{action_label}] {name} (PID: {pid}) | Reasons: {reason_text}"
        print(message)
        log_event(message)
        return action_label.lower()

    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "process_unavailable"
