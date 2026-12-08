import json
import unittest
from pathlib import Path


class CustomClientTest(unittest.TestCase):
    def test_new_sessions_fit_the_window_by_default(self):
        config_path = Path(__file__).with_name("custom-client.json")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["default-settings"].get("view-style"), "adaptive")
        self.assertNotIn("view-style", config["override-settings"])

    def test_remote_user_can_use_the_whole_window(self):
        # PO 2026-12-07 (like TeamViewer): connected to a PC, use its KuBIT Remote freely (connect onward, settings).
        config_path = Path(__file__).with_name("custom-client.json")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["default-settings"].get("allow-remote-config-modification"), "Y")

    def test_monitors_are_one_click(self):
        # PO 2026-12-08: switch monitor with one click - the monitor buttons sit on the toolbar, not in a submenu.
        config_path = Path(__file__).with_name("custom-client.json")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["default-settings"].get("show-monitors-toolbar"), "Y")


if __name__ == "__main__":
    unittest.main()
