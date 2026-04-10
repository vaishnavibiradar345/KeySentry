import unittest
from unittest.mock import MagicMock, patch

import blocker


class BlockerTests(unittest.TestCase):
    @patch("builtins.print")
    @patch("blocker._quarantine_binary", return_value=(None, "permission denied"))
    @patch("blocker._terminate_process")
    @patch("blocker.psutil.Process")
    def test_quarantine_failure_does_not_crash_blocking(
        self,
        mock_print,
        mock_process,
        mock_terminate,
        mock_quarantine,
    ):
        mock_process.return_value = MagicMock()
        result = blocker.block_process(
            pid=1234,
            name="suspicious.exe",
            reasons=["Repeated unusual outbound connection"],
            response_mode="quarantine",
            quarantine_dir="quarantine",
            identity={
                "name": "suspicious.exe",
                "path": r"C:\Temp\suspicious.exe",
                "sha256": None,
                "signer": None,
            },
        )

        self.assertEqual("blocked", result)
        mock_terminate.assert_called_once()
        mock_quarantine.assert_called_once()


if __name__ == "__main__":
    unittest.main()
