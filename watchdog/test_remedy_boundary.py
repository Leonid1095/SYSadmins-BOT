"""Confirmations permit one current, trusted offer."""

import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("remedy_helper", Path(__file__).with_name("remedy-helper.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class OfferBoundary(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.state = Path(self.scratch.name)
        self.now = datetime.now(timezone.utc)
        self.incident = self.now.strftime("%Y%m%dT%H%M%SZ")
        self.directory = self.state / "incidents" / self.incident
        self.directory.mkdir(parents=True)
        self.directory.chmod(0o750)
        self.directory.parent.chmod(0o750)
        self.result = {
            "created_at": self.now.isoformat(),
            "verdict": {"options": [{"action": "restart_unit", "target": "example.service"}]},
            "events": [{"kind": "systemd", "list_field": "failed",
                        "key": "example.service", "severity": "crit"}],
        }
        self.snapshot = {"updated_at": self.now.isoformat(),
                         "facts": {"systemd": {"failed": ["example.service"]}}}
        patched = patch.multiple(helper, STATE=self.state, RECEIPTS=self.state / "receipts")
        patched.start()
        self.addCleanup(patched.stop)
        self.write()

    def write(self):
        for path, value in ((self.directory / "verdict.json", self.result),
                            (self.state / "state.json", self.snapshot)):
            path.write_text(json.dumps(value))
            path.chmod(0o640)

    def test_live_offer_is_one_use(self):
        self.assertEqual(helper.load_offer(self.incident, "0", self.now),
                         ("restart_unit", "example.service"))
        helper.claim_offer(self.incident, "0")
        with self.assertRaisesRegex(helper.catalog.RemedyError, "использовано"):
            helper.claim_offer(self.incident, "0")

    def test_stale_or_recovered_offer_cannot_execute(self):
        with self.assertRaisesRegex(helper.catalog.RemedyError, "устарел"):
            helper.load_offer(self.incident, "0", self.now + timedelta(hours=1))
        self.snapshot["facts"]["systemd"]["failed"].clear()
        self.write()
        with self.assertRaisesRegex(helper.catalog.RemedyError, "цель вне"):
            helper.load_offer(self.incident, "0", self.now)

    def test_offer_for_unrelated_target_and_untrusted_file_rejected(self):
        self.result["verdict"]["options"][0]["target"] = "other.service"
        self.write()
        with self.assertRaisesRegex(helper.catalog.RemedyError, "фактам"):
            helper.load_offer(self.incident, "0", self.now)
        (self.directory / "verdict.json").chmod(0o666)
        with self.assertRaisesRegex(helper.catalog.RemedyError, "доверенной"):
            helper.load_offer(self.incident, "0", self.now)


class TelegramBoundary(unittest.TestCase):
    def test_confirmation_is_bound_to_message_and_consumed(self):
        import bot

        nonce = "x" * 16
        chat = types.SimpleNamespace(user_data={"remedy_confirmation": {
            "nonce": nonce, "message": 11, "incident": "20261128T160000Z", "index": 0,
            "until": bot.time.monotonic() + 300,
        }})
        data = types.SimpleNamespace(data=f"wdok:{nonce}", message=types.SimpleNamespace(message_id=12))
        with self.assertRaises(bot.incidents.IncidentError):
            bot._consume_remedy_confirmation(data, chat)
        data.message.message_id = 11
        self.assertEqual(bot._consume_remedy_confirmation(data, chat), ("20261128T160000Z", 0))
        with self.assertRaises(bot.incidents.IncidentError):
            bot._consume_remedy_confirmation(data, chat)


if __name__ == "__main__":
    unittest.main()
