#!/usr/bin/env python3
"""Verify guard reports and getMe without sending Telegram requests or restarting services."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("lockout_notify", Path(__file__).with_name("lockout-notify.py"))
NOTIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NOTIFY)


class GuardReports(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "state.json"
        self.now = 1800000000

    def state(self):
        return json.loads(self.path.read_text())

    def test_file_descriptor_protocol(self):
        self.assertEqual(NOTIFY.input_groups(b"one\0\0\0two\0"), [["one"], [], ["two"]])
        self.assertEqual(NOTIFY.input_groups(b"\0\0"), [[], [], []])

    def test_pending_fixes_survive_delivery_failure_until_acknowledged(self):
        send = Mock(return_value=None)
        NOTIFY.deliver(self.path, [["restored access"], ["unbanned"], ["lookup failed"]], send, self.now)
        self.assertEqual(self.state()["pending"], {"restored access": self.now})
        self.assertEqual(self.state()["sent"], {kind: {} for kind in NOTIFY.KINDS})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

        send.return_value = 42
        NOTIFY.deliver(self.path, [[], ["unbanned"], []], send, self.now + 600)
        text = send.call_args.args[0]
        self.assertIn("restored access", text)
        self.assertIn("unbanned", text)
        self.assertNotIn("lookup failed", text)
        self.assertEqual(self.state()["pending"], {})
        self.assertEqual(self.state()["last_message_id"], 42)

        NOTIFY.deliver(self.path, [["restored access"], ["unbanned"], []], send, self.now + 1200)
        self.assertEqual(send.call_count, 2)

    def test_expired_repairs_are_not_replayed_and_report_is_bounded(self):
        send = Mock(return_value=None)
        fixes = [f"{i} " + "🚨" * 200 for i in range(20)]
        NOTIFY.deliver(self.path, [fixes, fixes, fixes], send, self.now)
        self.assertEqual(len(self.state()["pending"]), NOTIFY.MAX_PENDING)
        self.assertLess(len(send.call_args.args[0].encode("utf-16-le")) // 2, 4096)
        NOTIFY.deliver(self.path, [[], [], []], send, self.now + NOTIFY.FIX_TTL)
        self.assertEqual(self.state()["pending"], {})
        self.assertEqual(send.call_count, 1)

    def test_curl_requires_real_api_receipt_and_keeps_secret_out_of_argv(self):
        cases = [
            (0, 200, '{"ok":true,"result":{"message_id":42}}', 42),
            (1, 200, '{"ok":true,"result":{"message_id":42}}', None),
            (0, 429, '{"ok":true,"result":{"message_id":42}}', None),
            (0, 200, '{"ok":false,"result":{"message_id":42}}', None),
            (0, 200, '{"ok":true,"result":{"message_id":true}}', None),
            (0, 200, '{"ok":true}', None),
            (0, 200, 'not-json', None),
        ]
        for status, code, body, expected in cases:
            with self.subTest(body=body, code=code), patch.object(NOTIFY.subprocess, "run") as curl:
                curl.return_value = subprocess.CompletedProcess([], status, f"{body}\n{code}", "")
                token = "0:stub"
                message = 'строка\n"текст"'
                self.assertEqual(NOTIFY.telegram(token, "1", "", message), expected)
                self.assertNotIn(token, str(curl.call_args.args[0]))
                config = curl.call_args.kwargs["input"].splitlines()
                payload = json.loads(json.loads(config[1].partition(" = ")[2]))
                self.assertEqual(payload, {"chat_id": 1, "text": message})


class AliveGuard(unittest.TestCase):
    def test_getme_uses_config_descriptor(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            token = "0:stub"
            (root / "env").write_text(f"TELEGRAM_TOKEN={token}\n")
            systemctl = root / "systemctl"
            systemctl.write_text('#!/bin/bash\ncase "$1" in is-active) echo active ;; show) echo @1 ;; *) exit 1 ;; esac\n')
            curl = root / "curl"
            curl.write_text('''#!/bin/bash
[[ -z ${TELEGRAM_TOKEN:-} ]] || exit 1
for arg in "$@"; do [[ $arg != *0:stub* ]] || exit 1; done
while [[ $# -gt 1 && $1 != --config ]]; do shift; done
[[ $# -eq 2 && $(cat "$2") == 'url = "https://api.telegram.org/bot0:stub/getMe"' ]] || exit 1
echo '{"ok":true}'
''')
            for stub in (systemctl, curl):
                stub.chmod(0o700)
            env = os.environ.copy()
            env.pop("TELEGRAM_TOKEN", None)
            env.update(PATH=f"{root}:{env['PATH']}", CONF=str(root / "env"), STATE=str(root / "state"),
                       LOG=str(root / "log"), HEARTBEAT=str(root / "missing"), FAILS_TO_RESTART="3")
            subprocess.run([shutil.which("bash"), str(ALIVE_SCRIPT)], env=env, check=True, timeout=15)
            self.assertIn("нет_пульса 0 1", (root / "state").read_text())
            self.assertIn("проверка 1 из 3", (root / "log").read_text())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 verify.py <patched-bot-alive-guard.sh>")
    ALIVE_SCRIPT = Path(sys.argv.pop()).resolve()
    unittest.main()
