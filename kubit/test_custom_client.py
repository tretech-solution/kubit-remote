import json
import unittest
from pathlib import Path


class CustomClientTest(unittest.TestCase):
    def test_new_sessions_fit_the_window_by_default(self):
        config_path = Path(__file__).with_name("custom-client.json")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["default-settings"].get("view-style"), "adaptive")
        self.assertNotIn("view-style", config["override-settings"])


if __name__ == "__main__":
    unittest.main()
