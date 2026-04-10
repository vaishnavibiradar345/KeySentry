from detector_utils import get_parent_name, join_cmdline


POWERSHELL_NAMES = {"powershell.exe", "pwsh.exe"}
ENCODED_PATTERNS = {"-encodedcommand", "-enc "}
HIDDEN_PATTERNS = {"-windowstyle hidden", "-w hidden"}
POLICY_BYPASS_PATTERNS = {"-executionpolicy bypass", "-ep bypass"}
NETWORK_EXECUTION_PATTERNS = {
    "downloadstring(",
    "invoke-webrequest",
    "iwr ",
    "invoke-expression",
    "iex ",
    "frombase64string",
    "start-bitstransfer",
}


def detect_powershell_abuse(processes, process_lookup):
    suspicious = []

    for proc in processes:
        name = proc.get("name")
        pid = proc.get("pid")

        if not pid or not name or name.lower() not in POWERSHELL_NAMES:
            continue

        cmd_str = join_cmdline(proc.get("cmdline"))
        parent_name = get_parent_name(proc, process_lookup)

        if any(pattern in cmd_str for pattern in ENCODED_PATTERNS):
            suspicious.append({"pid": pid, "name": name, "reason": "Encoded PowerShell command"})

        if any(pattern in cmd_str for pattern in HIDDEN_PATTERNS):
            suspicious.append({"pid": pid, "name": name, "reason": "Hidden PowerShell execution"})

        if any(pattern in cmd_str for pattern in POLICY_BYPASS_PATTERNS):
            suspicious.append({"pid": pid, "name": name, "reason": "PowerShell execution policy bypass"})

        if any(pattern in cmd_str for pattern in NETWORK_EXECUTION_PATTERNS):
            suspicious.append(
                {
                    "pid": pid,
                    "name": name,
                    "reason": "PowerShell network retrieval or in-memory execution",
                }
            )

        if parent_name in {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"}:
            suspicious.append({"pid": pid, "name": name, "reason": "Office application spawned PowerShell"})

    return suspicious
