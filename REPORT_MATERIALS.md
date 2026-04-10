# KeySentry Report Materials

## Project Title

**KeySentry: A Windows-Based Heuristic Monitor for Detecting Suspicious Keylogging and Script Abuse Activity**

## Proposed Methodology

The proposed methodology for KeySentry is based on layered heuristic analysis instead of relying on a single signature or a single suspicious event. The system continuously monitors the host, collects process and network telemetry, evaluates multiple behavioral indicators, combines the evidence into a weighted risk score, and then applies a controlled response only when the total risk becomes significant.

### Methodology Steps

1. **Telemetry Collection**
   The system first captures a snapshot of active processes and relevant runtime metadata such as process name, parent process, executable path, command-line arguments, and selected network connections.

2. **Behavioral Heuristic Analysis**
   The collected data is passed through specialized detection modules. Each module focuses on a different risk area, such as suspicious process naming, keyboard-capture indicators, PowerShell misuse, or unusual outbound connections.

3. **Context Correlation**
   Findings from all detection modules are merged by process identifier. This step is important because a single signal may be weak on its own, but several related signals together can strongly indicate malicious behavior.

4. **Risk Scoring**
   Each reason is assigned a weight based on severity. The total score of a process is computed by summing the weights of all triggered findings. This reduces false positives by preventing low-confidence signals from causing immediate blocking.

5. **Trust and Whitelist Validation**
   Before a response is taken, the process identity is checked using path safety, signer information, and optional file hash trust rules. Behavioral override rules ensure that a trusted binary is not automatically ignored if it is being used in a clearly suspicious way.

6. **Controlled Response**
   If the process score exceeds the configured threshold, the system applies the selected response mode. Depending on configuration, it can only alert, terminate the process, or attempt quarantine after termination.

7. **Logging and State Management**
   All important findings and response actions are recorded. Internal caches and event history are bounded so that the system remains efficient during long-running operation.

8. **Testing and Validation**
   Unit tests are used to validate critical decision points such as whitelist safety, PowerShell abuse detection, process heuristics, event cache pruning, and safe quarantine behavior.

## Tools and Technologies Used

| Tool / Technology | Purpose in the Project |
| --- | --- |
| Python 3.10+ | Core implementation language used for all monitoring, scoring, and response logic |
| `psutil` | Collects process information, network connection data, and process control operations |
| Windows PowerShell | Used to query Authenticode signature information for executable trust evaluation |
| `argparse` | Provides command-line options such as one-shot mode, threshold tuning, and response selection |
| `logging` + `RotatingFileHandler` | Writes persistent logs while preventing uncontrolled log growth |
| `functools.lru_cache` | Caches expensive file hash and signer lookups to improve performance |
| `unittest` | Verifies correctness of critical logic through repeatable tests |
| `setuptools` / `pyproject.toml` | Makes the project portable and installable as a Python package |
| Windows OS process model | Provides the runtime environment for process, PowerShell, and connection monitoring |
| File system operations (`os`, `shutil`) | Supports path safety checks, log directories, and quarantine actions |

## Architecture Diagram

```mermaid
flowchart LR
    A["User / CLI"] -->|"launch"| B["main.py<br/>Controller and scan loop"]
    B -->|"load settings"| C["config.py"]
    B -->|"start logging"| D["logger.py"]
    B -->|"collect telemetry"| E["telemetry.py"]
    E -->|"process snapshot"| F["Process list + lookup map"]

    B -->|"process heuristics"| G["process_monitor.py"]
    B -->|"keyboard-capture heuristics"| H["hook_detector.py"]
    B -->|"PowerShell heuristics"| I["powershell_detector.py"]
    B -->|"network heuristics"| J["network_monitor.py"]

    F --> G
    F --> H
    F --> I
    F --> J

    G -->|"findings"| K["risk_engine.py"]
    H -->|"findings"| K
    I -->|"findings"| K
    J -->|"findings"| K

    K -->|"scored processes"| B
    B -->|"identity lookup"| L["whitelist.py"]
    L -->|"trust decision"| B
    B -->|"response action"| M["blocker.py"]
    M -->|"terminate / quarantine"| N["Target process / file"]
    B -->|"events and alerts"| D
    O["tests/"] -->|"validation"| B
```

## Flowchart

```mermaid
flowchart TD
    A["Start"] -->|"launch"| B["Parse CLI arguments and load configuration"]
    B -->|"initialize"| C["Setup logger and runtime state"]
    C -->|"begin scan"| D["Collect process snapshot"]
    D -->|"build context"| E["Create process lookup map"]
    E -->|"analyze"| F["Run process, hook, PowerShell, and network detectors"]
    F -->|"merge findings"| G["Build findings map"]
    G -->|"score"| H["Compute risk score for each PID"]
    H -->|"iterate"| I["Select next scored process"]
    I -->|"self process"| J["Skip current monitor process"]
    I -->|"candidate"| K["Check whether event is new"]
    J -->|"next_pid"| I
    K -->|"new_event"| L["Log new finding"]
    K -->|"known_event"| M["Refresh event cache"]
    L -->|"evaluate"| N["Is score above threshold?"]
    M -->|"evaluate"| N
    N -->|"no"| O["Keep as logged telemetry only"]
    N -->|"yes"| P["Resolve process identity"]
    O -->|"next_pid"| I
    P -->|"trusted"| Q["Skip as whitelisted"]
    P -->|"not_trusted"| R["Check response mode"]
    Q -->|"next_pid"| I
    R -->|"alert_mode"| S["Emit alert"]
    R -->|"active_response"| T["Check manual approval policy"]
    S -->|"next_pid"| I
    T -->|"auto_approved"| U["Apply block or quarantine"]
    T -->|"approval_required"| V["Prompt operator"]
    V -->|"approved"| U
    V -->|"rejected"| W["Skip action"]
    W -->|"next_pid"| I
    U -->|"action_logged"| X["Record response result"]
    X -->|"next_pid"| I
    I -->|"scan_complete"| Y["Write scan summary"]
    Y -->|"once_mode"| Z["Exit"]
    Y -->|"loop_mode"| AA["Sleep for configured interval"]
    AA -->|"next_cycle"| D
```

## Exact Flowchart Sequence With Edge Names

1. **Start**  
   Edge to next step: `launch`

2. **Parse CLI arguments and load configuration**  
   Edge to next step: `initialize`

3. **Setup logger and runtime state**  
   Edge to next step: `begin scan`

4. **Collect process snapshot**  
   Edge to next step: `build context`

5. **Create process lookup map**  
   Edge to next step: `analyze`

6. **Run process, hook, PowerShell, and network detectors**  
   Edge to next step: `merge findings`

7. **Build findings map**  
   Edge to next step: `score`

8. **Compute risk score for each PID**  
   Edge to next step: `iterate`

9. **Select next scored process**  
   Edge to next step if current process is the monitor itself: `self process`  
   Edge to next step if it is a normal candidate: `candidate`

10. **Skip current monitor process**  
    Edge to return to step 9: `next_pid`

11. **Check whether event is new**  
    Edge if the event has not been seen before: `new_event`  
    Edge if the event already exists in cache: `known_event`

12. **Log new finding**  
    Edge to threshold decision: `evaluate`

13. **Refresh event cache**  
    Edge to threshold decision: `evaluate`

14. **Is score above threshold?**  
    Edge if no: `no`  
    Edge if yes: `yes`

15. **Keep as logged telemetry only**  
    Edge back to process loop: `next_pid`

16. **Resolve process identity**  
    Edge if trusted: `trusted`  
    Edge if not trusted: `not_trusted`

17. **Skip as whitelisted**  
    Edge back to process loop: `next_pid`

18. **Check response mode**  
    Edge if response mode is only alerting: `alert_mode`  
    Edge if response mode can block or quarantine: `active_response`

19. **Emit alert**  
    Edge back to process loop: `next_pid`

20. **Check manual approval policy**  
    Edge if approval is not required: `auto_approved`  
    Edge if approval is required: `approval_required`

21. **Prompt operator**  
    Edge if operator accepts: `approved`  
    Edge if operator rejects: `rejected`

22. **Skip action**  
    Edge back to process loop: `next_pid`

23. **Apply block or quarantine**  
    Edge to result logging: `action_logged`

24. **Record response result**  
    Edge back to process loop: `next_pid`

25. **Write scan summary**  
    Edge if one-shot mode is enabled: `once_mode`  
    Edge if continuous monitoring is enabled: `loop_mode`

26. **Exit**  
    This is the terminal node for one-shot mode.

27. **Sleep for configured interval**  
    Edge back to telemetry collection: `next_cycle`

## GitHub Description

### Short Description

**KeySentry is a Windows-focused Python security monitor that detects suspicious keylogging, PowerShell abuse, and outbound connection patterns using weighted heuristic analysis.**

### Extended Description

KeySentry is a defensive security prototype built in Python for Windows environments. It collects live process and network telemetry, correlates suspicious behavioral indicators, assigns weighted risk scores, and can alert, block, or quarantine high-risk processes. The project focuses on practical heuristic detection of user-mode keyloggers, script-host abuse, suspicious PowerShell execution, and abnormal network behavior while keeping the design portable, testable, and efficient.

## Suggested Report Conclusion

KeySentry demonstrates a practical approach to endpoint monitoring by combining telemetry collection, heuristic analysis, risk scoring, whitelist validation, and controlled response into a single defensive workflow. The project is not intended to replace enterprise EDR solutions, but it provides a strong prototype that shows how suspicious keylogging and script abuse behaviors can be detected in a structured, efficient, and extensible manner.
