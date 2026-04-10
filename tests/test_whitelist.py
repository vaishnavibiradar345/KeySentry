import unittest

from whitelist import _path_is_safe, is_whitelisted


class WhitelistTests(unittest.TestCase):
    def test_safe_path_requires_real_trusted_directory(self):
        self.assertTrue(_path_is_safe(r"C:\Windows\System32\cmd.exe"))
        self.assertFalse(_path_is_safe(r"C:\WindowsMalware\evil.exe"))
        self.assertFalse(_path_is_safe(r"C:\Program Files Trojan\bad.exe"))

    def test_name_only_identity_is_not_whitelisted(self):
        identity = {
            "name": "powershell.exe",
            "path": None,
            "sha256": None,
            "signer": None,
        }
        self.assertFalse(is_whitelisted(identity))

    def test_behavioral_reason_overrides_trusted_binary(self):
        identity = {
            "name": "powershell.exe",
            "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "sha256": None,
            "signer": "CN=Microsoft Corporation",
        }
        self.assertFalse(is_whitelisted(identity, reasons=["Encoded PowerShell command"]))

    def test_trusted_binary_without_behavioral_reason_is_whitelisted(self):
        identity = {
            "name": "explorer.exe",
            "path": r"C:\Windows\explorer.exe",
            "sha256": None,
            "signer": "CN=Microsoft Corporation",
        }
        self.assertTrue(is_whitelisted(identity))


if __name__ == "__main__":
    unittest.main()
