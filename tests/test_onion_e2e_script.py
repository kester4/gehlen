"""Gate for the real Tor end-to-end script.

Skipped unless SCHAT_ONION_E2E=1 is set (needs a tor binary — see
scripts/fetch_tor.py — and real Tor network connectivity).  When enabled,
it runs scripts/onion_e2e.py as a subprocess: two tor daemons, two hidden
services, ceremony between CLI instances, then text+file+reply exchanged
solely over .onion addresses.
"""

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipUnless(
    os.environ.get("SCHAT_ONION_E2E") == "1",
    "set SCHAT_ONION_E2E=1 (with a real tor binary available) to run",
)
class TestOnionE2EScript(unittest.TestCase):
    def test_onion_end_to_end(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "onion_e2e.py"),
             "--tor-timeout", "300"],
            capture_output=True, text=True, timeout=1200, cwd=ROOT,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-4000:] + proc.stderr[-1000:])
        self.assertIn("ONION E2E: PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
