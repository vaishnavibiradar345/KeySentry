from datetime import datetime


def _timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def severity_label(score):
    if score >= 12:
        return "CRITICAL"
    if score >= 8:
        return "HIGH"
    if score >= 5:
        return "MEDIUM"
    return "LOW"


def print_startup_banner(project_name, response_mode, threshold, interval, manual_approval):
    border = "=" * 78
    approval_mode = "manual" if manual_approval else "automatic"
    print(border)
    print(f"{project_name} | response={response_mode} | threshold={threshold} | interval={interval}s")
    print(f"approval={approval_mode}")
    print(border)


def print_scan_header(scan_number):
    print(f"[SCAN {scan_number:03d}] {_timestamp()} | collecting telemetry")


def print_risk_event(name, pid, score, reasons):
    severity = severity_label(score)
    reason_text = "; ".join(reasons)
    print(f"[{severity}] {name} (PID: {pid}) | score={score}")
    print(f"  reasons: {reason_text}")


def print_info(message):
    print(f"[INFO] {message}")


def print_summary(scan_number, process_count, finding_count, alert_count, response_mode, duration_seconds):
    print(
        f"[SUMMARY] scan={scan_number:03d} duration={duration_seconds:.2f}s "
        f"processes={process_count} findings={finding_count} alerts={alert_count} response={response_mode}"
    )
