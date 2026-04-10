import argparse
import os
import sys
import time
from collections import OrderedDict

from blocker import block_process
from config import (
    EVENT_CACHE_MAX_SIZE,
    EVENT_CACHE_TTL_SECONDS,
    MANUAL_APPROVAL,
    PROJECT_NAME,
    QUARANTINE_DIR,
    RESPONSE_MODE,
    RISK_THRESHOLD,
    SCAN_INTERVAL_SECONDS,
)
from hook_detector import detect_keyboard_hook_like_behavior
from logger import log_alert, log_event, setup_logger
from network_monitor import detect_suspicious_connections
from powershell_detector import detect_powershell_abuse
from presentation import print_info, print_risk_event, print_scan_header, print_startup_banner, print_summary
from process_monitor import detect_suspicious_processes
from risk_engine import build_findings_map, score_findings
from telemetry import build_process_lookup, collect_process_snapshot
from whitelist import get_process_identity, is_whitelisted


def _build_argument_parser():
    parser = argparse.ArgumentParser(description=f"{PROJECT_NAME} real-time keylogger risk monitor")
    parser.add_argument("--once", action="store_true", help="Run a single scan and exit")
    parser.add_argument(
        "--response-mode",
        choices=("alert", "block", "quarantine"),
        default=RESPONSE_MODE,
        help="Action to take when a process exceeds the threshold",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=RISK_THRESHOLD,
        help="Risk score required before action is considered",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=SCAN_INTERVAL_SECONDS,
        help="Seconds between scans in loop mode",
    )
    parser.add_argument(
        "--manual-approval",
        action=argparse.BooleanOptionalAction,
        default=MANUAL_APPROVAL,
        help="Require confirmation before block/quarantine",
    )
    return parser


def _prune_seen_events(seen_events, now):
    while seen_events:
        oldest_timestamp = next(iter(seen_events.values()))
        if now - oldest_timestamp <= EVENT_CACHE_TTL_SECONDS:
            break
        seen_events.popitem(last=False)

    while len(seen_events) > EVENT_CACHE_MAX_SIZE:
        seen_events.popitem(last=False)


def _resolve_manual_approval(manual_approval, response_mode):
    if response_mode == "alert":
        return False
    if manual_approval and not sys.stdin.isatty():
        print_info("Manual approval disabled because stdin is not interactive.")
        return False
    return manual_approval


def _should_take_action(pid, name, score, reasons, response_mode, manual_approval):
    identity = get_process_identity(pid, fallback_name=name)
    if is_whitelisted(identity, reasons=reasons):
        return False, "whitelisted", identity

    if response_mode == "alert":
        return True, "approved_alert_mode", identity

    if not manual_approval:
        return True, "approved_auto", identity

    prompt = (
        f"[PROMPT] {name} (PID: {pid}) score={score}, reasons={', '.join(reasons)}. "
        f"Apply action '{response_mode}'? [y/N]: "
    )
    answer = input(prompt).strip().lower()
    return (
        answer == "y",
        "approved_manual" if answer == "y" else "rejected_manual",
        identity,
    )


def _scan_once(seen_events, threshold, response_mode, manual_approval, scan_number):
    start_time = time.perf_counter()
    now = time.time()
    self_pid = os.getpid()
    _prune_seen_events(seen_events, now)

    processes = collect_process_snapshot()
    process_lookup = build_process_lookup(processes)

    suspicious_proc = detect_suspicious_processes(processes, process_lookup)
    hook_suspects = detect_keyboard_hook_like_behavior(processes)
    net_suspects = detect_suspicious_connections(process_lookup)
    ps_suspects = detect_powershell_abuse(processes, process_lookup)

    findings_map = build_findings_map(
        suspicious_proc,
        hook_suspects,
        net_suspects,
        ps_suspects,
    )
    scored = score_findings(findings_map)

    acted_pids = set()
    alerts_this_scan = 0

    for pid, data in sorted(
        scored.items(),
        key=lambda item: (-item[1].get("score", 0), item[1].get("name") or ""),
    ):
        if pid == self_pid:
            continue

        name = data.get("name") or "<unknown>"
        reasons = data.get("reasons", [])
        score = data.get("score", 0)

        key = (pid, name, tuple(reasons), score)
        if key not in seen_events:
            message = f"[RISK] {name} (PID: {pid}) | Score: {score} | Reasons: {', '.join(reasons)}"
            if score >= threshold:
                print_risk_event(name, pid, score, reasons)
                log_alert(message)
                alerts_this_scan += 1
            else:
                log_event(message)

        seen_events[key] = now
        seen_events.move_to_end(key)

        if score < threshold:
            continue

        should_act, decision, identity = _should_take_action(
            pid=pid,
            name=name,
            score=score,
            reasons=reasons,
            response_mode=response_mode,
            manual_approval=manual_approval,
        )
        if not should_act:
            if decision == "whitelisted":
                print_info(f"Skipped whitelisted process {name} (PID: {pid})")
            elif decision == "rejected_manual":
                print_info(f"Manual approval denied for {name} (PID: {pid})")
            continue

        if pid in acted_pids:
            continue

        block_process(
            pid=pid,
            name=name,
            reasons=reasons,
            response_mode=response_mode,
            quarantine_dir=QUARANTINE_DIR,
            identity=identity,
        )
        acted_pids.add(pid)

    duration_seconds = time.perf_counter() - start_time
    summary_message = (
        f"[SCAN] scan={scan_number:03d} processes={len(processes)} findings={len(scored)} "
        f"alerts={alerts_this_scan} response_mode={response_mode} duration={duration_seconds:.2f}s"
    )
    print_summary(
        scan_number=scan_number,
        process_count=len(processes),
        finding_count=len(scored),
        alert_count=alerts_this_scan,
        response_mode=response_mode,
        duration_seconds=duration_seconds,
    )
    log_event(summary_message)


def main(argv=None):
    args = _build_argument_parser().parse_args(argv)
    manual_approval = _resolve_manual_approval(args.manual_approval, args.response_mode)

    setup_logger()
    print_startup_banner(
        project_name=PROJECT_NAME,
        response_mode=args.response_mode,
        threshold=args.threshold,
        interval=args.interval,
        manual_approval=manual_approval,
    )

    seen_events = OrderedDict()
    scan_number = 0

    try:
        while True:
            scan_number += 1
            print_scan_header(scan_number)
            _scan_once(
                seen_events=seen_events,
                threshold=args.threshold,
                response_mode=args.response_mode,
                manual_approval=manual_approval,
                scan_number=scan_number,
            )
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print()
        print_info("Monitor stopped by user.")
        log_event("[INFO] Monitor stopped by user")


if __name__ == "__main__":
    main()
