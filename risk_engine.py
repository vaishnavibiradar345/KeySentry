from collections import defaultdict

# Weighted indicators. Tune as you collect real telemetry.
REASON_WEIGHTS = {
    "Suspicious keylogger-related naming": 4,
    "Script host running from user-writable path": 4,
    "Executable running from user-writable path": 2,
    "Office application spawned script host": 4,
    "Script host spawned LOLBin child process": 3,
    "Keylogging-related API or library reference": 5,
    "Keyboard capture script pattern": 3,
    "Repeated unusual outbound connection": 3,
    "User-writable executable opened external connection": 4,
    "Encoded PowerShell command": 5,
    "Hidden PowerShell execution": 3,
    "PowerShell execution policy bypass": 3,
    "PowerShell network retrieval or in-memory execution": 4,
    "Office application spawned PowerShell": 4,
}


def score_findings(findings_by_pid):
    scored = {}
    for pid, data in findings_by_pid.items():
        reasons = data.get("reasons", set())
        score = sum(REASON_WEIGHTS.get(reason, 1) for reason in reasons)
        scored[pid] = {
            "pid": pid,
            "name": data.get("name"),
            "reasons": sorted(reasons),
            "score": score,
        }
    return scored


def _merge_findings(target, items):
    for item in items:
        pid = item.get("pid")
        reason = item.get("reason")
        name = item.get("name")
        if not pid or not reason:
            continue
        if name:
            target[pid]["name"] = name
        target[pid]["reasons"].add(reason)


def build_findings_map(*finding_groups):
    findings = defaultdict(lambda: {"name": None, "reasons": set()})
    for group in finding_groups:
        _merge_findings(findings, group)
    return findings
