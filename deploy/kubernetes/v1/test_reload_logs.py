import datetime
import json
import runpy
import unittest
from pathlib import Path

observed = runpy.run_path(str(Path(__file__).with_name("check-reload-logs.py")))["observed"]


class PodHistory(unittest.TestCase):
    def test_current_process_only(self):
        def event(origin, revision, timestamp=10):
            return json.dumps({"time": f"2026-01-01T00:00:{timestamp:02d}Z", "component": "policy",
                               "log_type": "event", "event": "policy_loaded" if origin else "reload_rejected",
                               "origin": origin, "revision": revision})

        old = event("startup", "v2", 5)
        boot = event("startup", "v1")
        change = event("reload", "v2", 11)
        reject = event("", "v2", 12)
        start = datetime.datetime.fromisoformat("2026-01-01T00:00:10+00:00")
        for history in ([old], [old, change], [], [change], [boot], [boot, change, reject], ["invalid"]):
            self.assertEqual(observed(history, start, "policy", "v2")[0], "unconfirmed")
        for history in ([boot, change], [event("startup", "v2")]):
            self.assertEqual(observed(history, start, "policy", "v2")[0], "observed")


if __name__ == "__main__":
    unittest.main()
