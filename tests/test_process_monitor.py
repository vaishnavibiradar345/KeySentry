import unittest

from process_monitor import detect_suspicious_processes


class ProcessMonitorTests(unittest.TestCase):
    def test_office_spawned_powershell_is_flagged(self):
        processes = [
            {
                "pid": 200,
                "ppid": 100,
                "name": "WINWORD.EXE",
                "exe": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                "cmdline": ["WINWORD.EXE"],
            },
            {
                "pid": 201,
                "ppid": 200,
                "name": "powershell.exe",
                "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "cmdline": ["powershell.exe", "-NoProfile"],
            },
        ]
        process_lookup = {process["pid"]: process for process in processes}

        findings = detect_suspicious_processes(processes, process_lookup)

        self.assertIn(
            {
                "pid": 201,
                "name": "powershell.exe",
                "reason": "Office application spawned script host",
            },
            findings,
        )

    def test_user_writable_binary_is_flagged(self):
        processes = [
            {
                "pid": 300,
                "ppid": 1,
                "name": "capture.exe",
                "exe": r"C:\Users\demo\AppData\Roaming\capture.exe",
                "cmdline": ["capture.exe"],
            }
        ]

        findings = detect_suspicious_processes(processes, {300: processes[0]})

        self.assertIn(
            {
                "pid": 300,
                "name": "capture.exe",
                "reason": "Executable running from user-writable path",
            },
            findings,
        )


if __name__ == "__main__":
    unittest.main()
