import os

from config import OFFICE_PARENT_NAMES, SCRIPT_HOST_NAMES, USER_WRITABLE_PATH_SEGMENTS


SYSTEM_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "svchost.exe",
    "conhost.exe",
    "explorer.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
}


def normalize_text(value):
    return (value or "").strip().lower()


def normalize_path(path):
    if not path:
        return ""
    try:
        return os.path.normcase(os.path.realpath(path))
    except OSError:
        return os.path.normcase(os.path.abspath(path))


def join_cmdline(cmdline):
    if not cmdline:
        return ""
    return " ".join(part for part in cmdline if part).lower()


def process_search_space(process_info):
    name = normalize_text(process_info.get("name"))
    exe_path = normalize_path(process_info.get("exe"))
    cmd_text = join_cmdline(process_info.get("cmdline"))
    return " ".join(part for part in (name, exe_path, cmd_text) if part)


def path_is_user_writable(path):
    normalized = normalize_path(path)
    if not normalized:
        return False
    if normalized.startswith(os.path.normcase(r"C:\Windows")):
        return False
    if normalized.startswith(os.path.normcase(r"C:\Program Files")):
        return False
    if normalized.startswith(os.path.normcase(r"C:\Program Files (x86)")):
        return False
    return any(segment in normalized for segment in USER_WRITABLE_PATH_SEGMENTS)


def get_parent_name(process_info, process_lookup):
    if not process_lookup:
        return ""
    parent = process_lookup.get(process_info.get("ppid"))
    if not parent:
        return ""
    return normalize_text(parent.get("name"))


def is_script_host(process_info):
    name = normalize_text(process_info.get("name"))
    if name in SCRIPT_HOST_NAMES:
        return True
    return any(
        normalize_text(token).endswith((".py", ".ps1", ".vbs", ".js", ".hta"))
        for token in (process_info.get("cmdline") or [])
    )


def is_office_spawned_script_host(process_info, process_lookup):
    return is_script_host(process_info) and get_parent_name(process_info, process_lookup) in OFFICE_PARENT_NAMES
