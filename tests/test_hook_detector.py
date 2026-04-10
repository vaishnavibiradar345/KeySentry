import unittest

from hook_detector import detect_keyboard_hook_like_behavior


class HookDetectorTests(unittest.TestCase):
    def test_benign_process_without_signal_is_not_flagged(self):
        processes = [
            {
                "pid": 100,
                "name": "notepad.exe",
                "exe": r"C:\Windows\System32\notepad.exe",
                "cmdline": [],
            }
        ]

        self.assertEqual([], detect_keyboard_hook_like_behavior(processes))

    def test_explicit_keylogging_indicator_is_flagged(self):
        processes = [
            {
                "pid": 101,
                "name": "python.exe",
                "exe": r"C:\Python312\python.exe",
                "cmdline": ["python.exe", "keylogger.py", "--backend", "pynput"],
            }
        ]

        self.assertEqual(
            [
                {
                    "pid": 101,
                    "name": "python.exe",
                    "reason": "Keylogging-related API or library reference",
                }
            ],
            detect_keyboard_hook_like_behavior(processes),
        )


if __name__ == "__main__":
    unittest.main()
