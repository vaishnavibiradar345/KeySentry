import time
from collections import defaultdict

import psutil

from config import (
    COMMON_PORTS,
    CONNECTION_STATE_MAX_SIZE,
    CONNECTION_STATE_TTL_SECONDS,
    UNUSUAL_PORT_HIT_THRESHOLD,
)
from detector_utils import path_is_user_writable

connection_counter = defaultdict(int)
last_seen = {}


def _prune_connection_state(now):
    stale_keys = [key for key, timestamp in last_seen.items() if now - timestamp > CONNECTION_STATE_TTL_SECONDS]
    for key in stale_keys:
        last_seen.pop(key, None)
        connection_counter.pop(key, None)

    if len(last_seen) <= CONNECTION_STATE_MAX_SIZE:
        return

    overflow = len(last_seen) - CONNECTION_STATE_MAX_SIZE
    oldest_keys = sorted(last_seen, key=last_seen.get)[:overflow]
    for key in oldest_keys:
        last_seen.pop(key, None)
        connection_counter.pop(key, None)


def _is_loopback_address(ip_address):
    return ip_address.startswith("127.") or ip_address == "::1"


def detect_suspicious_connections(process_lookup):
    suspicious = []
    seen = set()
    now = time.time()

    _prune_connection_state(now)
    connections = psutil.net_connections(kind="inet")

    for conn in connections:
        if not conn.raddr or conn.status != "ESTABLISHED" or not conn.pid:
            continue

        ip_address = conn.raddr.ip
        port = conn.raddr.port
        pid = conn.pid

        if _is_loopback_address(ip_address):
            continue

        key = (ip_address, port, pid)
        if key in last_seen and now - last_seen[key] > CONNECTION_STATE_TTL_SECONDS:
            connection_counter[key] = 0

        connection_counter[key] += 1
        last_seen[key] = now

        process_info = process_lookup.get(pid, {})
        name = process_info.get("name")

        if port not in COMMON_PORTS and connection_counter[key] >= UNUSUAL_PORT_HIT_THRESHOLD:
            reason = "Repeated unusual outbound connection"
            if (pid, reason) not in seen:
                seen.add((pid, reason))
                suspicious.append({"pid": pid, "name": name, "reason": reason})

        if process_info.get("exe") and path_is_user_writable(process_info.get("exe")) and port not in COMMON_PORTS:
            reason = "User-writable executable opened external connection"
            if (pid, reason) not in seen:
                seen.add((pid, reason))
                suspicious.append({"pid": pid, "name": name, "reason": reason})

    return suspicious
