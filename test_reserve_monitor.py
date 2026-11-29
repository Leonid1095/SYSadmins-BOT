import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent


class ReserveMonitorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        shutil.copy(ROOT / "monitor.sh", self.root)
        (self.root / "monitor.local.conf").write_text('HDD_MOUNT=""\nCRITICAL_SERVICES=""\n')
        self.watchdog = self.root / "watchdog"
        self.watchdog.mkdir()
        (self.watchdog / "state.json").write_text('{"facts": {"endpoints": {}}}')
        (self.root / "bot.env").write_text("TELEGRAM_TOKEN=fake\nOWNER_ID=1\n")
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                        BOT_ENV_FILE=str(self.root / "bot.env"), BOT_DATA_DIR=str(self.root),
                        MONITOR_STATE_DIR=str(self.root / "reserve"),
                        WATCHDOG_STATE_FILE=str(self.watchdog / "state.json"),
                        ATTEMPTS=str(self.root / "attempts"))
        self.stub("df", """printf 'header\ndisk 1 1 1 %s%% /\n' "$DISK_USAGE" """)
        self.stub("free", "printf 'Mem: 100 50 50 0 0 50\nSwap: 100 100 0\n'")
        self.stub("sleep", "exit 0")
        self.stub("nproc", "printf '1000\n'")
        for name in ("systemctl", "docker", "nvidia-smi", "sudo", "openssl"):
            self.stub(name, "exit 0")
        self.stub("curl", """
for argument in "$@"; do
    case "$argument" in
        text=*) printf '%s\n' "$argument" >> "$ATTEMPTS" ;;
    esac
done
if [ "$RECEIVE" = 1 ]; then
    printf '{"ok": true, "result": {"message_id": 1}}'
else
    printf '{"ok": false}'
fi
""")

    def stub(self, name, script):
        target = self.bin / name
        target.write_text(f"#!/bin/sh\n{script}\n")
        target.chmod(0o755)

    def delivery(self, ok):
        (self.watchdog / "delivery-pass.json").write_text(
            json.dumps({"ok": ok, "checked_at": time.time()}))

    def monitor(self, disk, receive):
        return subprocess.run(["bash", self.root / "monitor.sh"], text=True, capture_output=True,
                              env=dict(self.env, DISK_USAGE=str(disk), RECEIVE=str(receive)))

    def marks(self):
        state = self.root / "reserve" / f"delivered-{os.getuid()}"
        return state.read_text().splitlines() if state.exists() else []

    def test_existing_issue_retries_if_the_watchdog_delivery_breaks(self):
        self.delivery(True)
        self.assertEqual(self.monitor(93, 1).returncode, 0)
        self.assertFalse((self.root / "attempts").exists())
        self.assertNotIn("disk_critical", self.marks())

        self.delivery(False)
        self.assertEqual(self.monitor(93, 0).returncode, 1)
        self.assertEqual(self.marks(), [])
        self.assertEqual(self.monitor(94, 1).returncode, 0)
        self.assertIn("disk_critical", self.marks())
        self.assertIn("watchdog_degraded", self.marks())
        self.assertEqual(self.monitor(94, 1).returncode, 0)
        attempts = (self.root / "attempts").read_text()
        self.assertEqual(attempts.count("text="), 2)
        self.assertIn("94%", attempts)

    def test_failed_delivery_does_not_replay_recovered_disk_issue(self):
        self.delivery(False)
        self.assertEqual(self.monitor(93, 0).returncode, 1)
        self.assertEqual(self.monitor(60, 1).returncode, 0)
        self.assertNotIn("disk_critical", self.marks())
        self.assertEqual((self.root / "attempts").read_text().count("Системный диск почти полон"), 1)

    def test_emergency_is_marked_only_after_delivery(self):
        self.delivery(True)
        self.assertEqual(self.monitor(97, 0).returncode, 1)
        mark = self.root / "reserve" / "disk_emerg_last"
        self.assertFalse(mark.exists())
        self.assertEqual(self.monitor(98, 1).returncode, 0)
        self.assertEqual(mark.read_text().split()[1], "98")


if __name__ == "__main__":
    unittest.main()
