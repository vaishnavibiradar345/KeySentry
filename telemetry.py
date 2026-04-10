import psutil


PROCESS_ATTRS = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]


def collect_process_snapshot():
    processes = []
    for proc in psutil.process_iter(PROCESS_ATTRS, ad_value=None):
        try:
            info = dict(proc.info)
            info["cmdline"] = info.get("cmdline") or []
            info["exe"] = info.get("exe") or ""
            info["name"] = info.get("name") or ""
            processes.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return processes


def build_process_lookup(processes):
    return {
        process["pid"]: process
        for process in processes
        if process.get("pid")
    }
