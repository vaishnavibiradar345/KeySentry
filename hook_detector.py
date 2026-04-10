from detector_utils import SYSTEM_PROCESSES, is_script_host, process_search_space


HIGH_CONFIDENCE_TERMS = {
    "setwindowshookex",
    "getasynckeystate",
    "getkeystate",
    "lowlevelkeyboardproc",
    "pynput",
    "pyhook",
    "keyboard.listener",
    "keyboard hook",
}

LOW_CONFIDENCE_TERMS = {
    "keyboard",
    "keystroke",
    "listener",
}


def detect_keyboard_hook_like_behavior(processes):
    suspicious = []

    for proc in processes:
        pid = proc.get("pid")
        name = proc.get("name")

        if not pid or not name:
            continue

        if name.lower() in SYSTEM_PROCESSES:
            continue

        search_space = process_search_space(proc)
        has_high_confidence_signal = any(term in search_space for term in HIGH_CONFIDENCE_TERMS)
        has_low_confidence_signal = any(term in search_space for term in LOW_CONFIDENCE_TERMS)

        if has_high_confidence_signal:
            suspicious.append(
                {"pid": pid, "name": name, "reason": "Keylogging-related API or library reference"}
            )
            continue

        if has_low_confidence_signal and is_script_host(proc):
            suspicious.append(
                {"pid": pid, "name": name, "reason": "Keyboard capture script pattern"}
            )

    return suspicious
