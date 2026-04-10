# KeySentry

KeySentry is a Windows-focused Python security project that monitors running processes, PowerShell usage, and outbound connections to detect behavior commonly associated with user-mode keyloggers and lightweight data-stealing tooling.

It is designed as a defensive internship-ready prototype: portable, easy to run, configurable, and careful about false positives by using a weighted risk model instead of blocking on a single weak signal.

## What It Detects

- Keylogger-related naming and command-line patterns
- Keyboard hook and capture library references such as `SetWindowsHookEx`, `GetAsyncKeyState`, `pynput`, and similar indicators
- Suspicious PowerShell usage including encoded commands, hidden windows, execution-policy bypass, and in-memory download/execution patterns
- Script hosts or binaries launched from user-writable paths
- Office applications spawning script hosts or PowerShell
- Repeated outbound connections on uncommon ports
- User-writable executables making external network connections

## Safety Model

KeySentry uses weighted scoring so that one noisy signal does not automatically cause a block. By default it runs in `alert` mode. It can also run in `block` or `quarantine` mode when you are ready to test stronger responses.

Whitelisting is intentionally conservative:

- Name-only trust is not allowed
- Trusted paths are validated safely
- High-risk behavioral signals override normal whitelist decisions

## Project Structure

- `main.py`: CLI entry point and scan loop
- `telemetry.py`: shared process snapshot collection
- `process_monitor.py`: process and parent-child behavior heuristics
- `hook_detector.py`: keylogging API and keyboard-capture pattern heuristics
- `powershell_detector.py`: suspicious PowerShell pattern detection
- `network_monitor.py`: connection correlation and suspicious port tracking
- `risk_engine.py`: weighted risk scoring
- `blocker.py`: alert, terminate, and quarantine responses
- `whitelist.py`: identity resolution and trust decisions
- `tests/`: targeted unit tests for high-risk behavior

## Requirements

- Windows
- Python 3.10+
- `psutil`

## Installation

### Option 1: Install from the repo

```powershell
py -m pip install .
```

### Option 2: Install dependencies only

```powershell
py -m pip install -r requirements.txt
```

## Usage

Run one scan in alert mode:

```powershell
py main.py --once
```

Run continuous monitoring:

```powershell
py main.py
```

Run with a stronger response:

```powershell
py main.py --response-mode block --manual-approval
```

Run without prompting:

```powershell
py main.py --response-mode quarantine --no-manual-approval
```

If installed as a package, you can also run:

```powershell
keysentry --once
```

## Configuration

The monitor can be configured through environment variables:

- `KEYSENTRY_RISK_THRESHOLD`
- `KEYSENTRY_SCAN_INTERVAL_SECONDS`
- `KEYSENTRY_RESPONSE_MODE`
- `KEYSENTRY_MANUAL_APPROVAL`
- `KEYSENTRY_LOG_DIR`
- `KEYSENTRY_QUARANTINE_DIR`
- `KEYSENTRY_CONNECTION_STATE_TTL_SECONDS`
- `KEYSENTRY_CONNECTION_STATE_MAX_SIZE`
- `KEYSENTRY_UNUSUAL_PORT_HIT_THRESHOLD`

Example:

```powershell
$env:KEYSENTRY_RISK_THRESHOLD="9"
$env:KEYSENTRY_RESPONSE_MODE="alert"
py main.py
```

## Testing

```powershell
py -m unittest discover -s tests -v
```

## Design Notes

- The tool uses a single process snapshot per scan for better efficiency.
- File hashing and code-signing checks are cached.
- Event history and connection state are bounded to avoid long-run memory growth.
- Quarantine waits for process exit and tolerates file-locking failures safely.

## Limitations

KeySentry is a user-mode heuristic detector, not a kernel driver or enterprise EDR. It does not perform memory scanning, kernel callback inspection, or low-level hook enumeration. It is best presented as a strong defensive prototype focused on practical Windows telemetry correlation.

## Suggested GitHub Repo Name

`keysentry`

## Resume-Friendly Summary

Built a Windows-focused Python security monitor that correlates process, command-line, parent-child, and network telemetry to detect suspicious keylogging and script-abuse behavior, then score and optionally block or quarantine high-risk processes.
