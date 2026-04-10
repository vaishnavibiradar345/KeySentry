import unittest

from powershell_detector import detect_powershell_abuse


class PowerShellDetectorTests(unittest.TestCase):
    def test_encoded_hidden_and_bypass_are_detected(self):
        processes = [
            {
                "pid": 400,
                "ppid": 10,
                "name": "powershell.exe",
                "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "cmdline": [
                    "powershell.exe",
                    "-EncodedCommand",
                    "QQA=",
                    "-WindowStyle",
                    "Hidden",
                    "-ExecutionPolicy",
                    "Bypass",
                ],
            }
        ]

        findings = detect_powershell_abuse(processes, {400: processes[0]})
        reasons = {finding["reason"] for finding in findings}

        self.assertIn("Encoded PowerShell command", reasons)
        self.assertIn("Hidden PowerShell execution", reasons)
        self.assertIn("PowerShell execution policy bypass", reasons)

    def test_office_spawned_powershell_is_detected(self):
        processes = [
            {
                "pid": 401,
                "ppid": 11,
                "name": "EXCEL.EXE",
                "exe": r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
                "cmdline": ["EXCEL.EXE"],
            },
            {
                "pid": 402,
                "ppid": 401,
                "name": "powershell.exe",
                "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "cmdline": ["powershell.exe", "-NoProfile"],
            },
        ]
        process_lookup = {process["pid"]: process for process in processes}

        findings = detect_powershell_abuse(processes, process_lookup)

        self.assertIn(
            {
                "pid": 402,
                "name": "powershell.exe",
                "reason": "Office application spawned PowerShell",
            },
            findings,
        )


if __name__ == "__main__":
    unittest.main()
