"""Regressions for quiet delivery, stale observations and interrupted passes."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alert_policy  # noqa: E402
import analyst  # noqa: E402
import collect  # noqa: E402
import delta  # noqa: E402
import notify  # noqa: E402


def snapshot(disk=60, cpu=45, failed=(), remote=None):
    facts = {"disk": {"root": {"pct": disk}}, "cpu": {"util_pct": cpu},
             "systemd": {"failed": list(failed)}, "docker": {"stopped": []}}
    if remote is not None:
        facts["remote"] = remote
    return {"facts": facts}


class EventPolicy(unittest.TestCase):
    def update(self, sample, previous=None, now=1_700_000_000):
        with patch.object(delta.alert_settings, "load",
                          return_value=dict(delta.alert_settings.DEFAULTS)):
            return delta.update(sample, previous, now, True)[0]

    def test_disk_alert_is_atomic_with_snapshot_and_recovers_without_push(self):
        state = self.update(snapshot())
        started = self.update(snapshot(disk=98), state, 1_700_000_300)
        same = self.update(snapshot(disk=97), started, 1_700_000_600)
        self.assertEqual(same["outbox"], started["outbox"])
        self.assertEqual(same["outbox"][0]["events"][0]["kind"], "disk")
        same["outbox"] = []
        resolved = self.update(snapshot(disk=60), same, 1_700_000_900)
        self.assertEqual(resolved["outbox"], [])

    def test_only_sustained_cpu_warning_is_pushed(self):
        state = self.update(snapshot())
        first = self.update(snapshot(cpu=89), state, 1_700_000_300)
        self.assertEqual(first["outbox"], [])
        transient = self.update(snapshot(), first, 1_700_000_600)
        self.assertEqual(transient["alert_confirmation"], {})
        repeat = self.update(snapshot(cpu=90), first, 1_700_000_600)
        self.assertEqual(repeat["outbox"], [])
        self.assertEqual(len(repeat["alert_buffer"]), 1)
        due = self.update(snapshot(cpu=90), repeat, 1_700_001_200)
        self.assertEqual([e["kind"] for e in due["outbox"][0]["events"]], ["cpu"])

    def test_detector_gap_preserves_last_good_poll_and_blind_status(self):
        state = self.update(snapshot())
        unavailable = snapshot()
        unavailable["facts"].pop("systemd")
        missing = self.update(unavailable, state, 1_700_000_300)
        observed = self.update(snapshot(failed=["example.service"]), missing, 1_700_000_600)
        confirmed = self.update(snapshot(failed=["example.service"]), observed, 1_700_000_900)
        event = confirmed["outbox"][0]["events"][0]
        self.assertEqual(event["key"], "example.service")
        self.assertIsNone(alert_policy.band_at(event, missing["bands"], missing["facts"]))

    def test_all_remote_agents_down_yields_one_actionable_alert(self):
        agents = {
            str(i): {"reachable": False,
                     "error": "напрямую: timed out; через прокси: посредник ответил 503"}
            for i in range(4)
        }
        first = self.update(snapshot(remote=agents))
        self.assertEqual(first["outbox"], [])
        repeated = self.update(snapshot(remote=agents), first, 1_700_000_300)
        events = repeated["outbox"][0]["events"]
        self.assertEqual(len(events), 1)
        self.assertIn("0 из 4", events[0]["detail"])
        self.assertIn("HTTP 503", events[0]["detail"])

    def test_smart_failure_bit_is_not_discarded(self):
        finished = SimpleNamespace(returncode=8, stdout="SMART Health Status: FAILED!")
        with patch.object(collect.subprocess, "run", return_value=finished):
            self.assertIn("FAILED!", collect._smart_result(["smartctl"], 1))
        with patch.object(collect.subprocess, "run",
                          return_value=SimpleNamespace(returncode=2, stdout="unavailable")):
            self.assertIsNone(collect._smart_result(["smartctl"], 1))

    def test_model_options_cannot_downgrade_or_break_critical(self):
        for options in (1, [{"action": []}, {"action": "restart_unit", "target": {}}]):
            payload = {"severity": "info", "options": options}
            verdict = analyst.sanitize(payload, [{"severity": "crit"}])
            self.assertEqual(verdict["severity"], "crit")
            self.assertEqual([entry["action"] for entry in verdict["options"]], ["nothing"])


class DurableDelivery(unittest.TestCase):
    def test_pending_event_survives_after_snapshot_and_expires_when_recovered(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = delta.update(snapshot(), None, 1_700_000_000, True)[0]
            state = delta.update(snapshot(disk=98), state, 1_700_000_300, True)[0]
            with patch.multiple(delta, STATE_DIR=directory, STATE_FILE=str(root / "state.json")), \
                 patch.object(analyst, "INCIDENTS_DIR", str(root / "incidents")), \
                 patch.object(analyst, "prune_incidents"), \
                 patch.object(notify, "PENDING_DIR", str(root / "pending")), \
                 patch.dict(os.environ, {"TELEGRAM_TOKEN": "fake", "OWNER_ID": "1"}), \
                 patch.object(notify, "api_call", return_value={"ok": False}) as api:
                delta.save_state(state)
                self.assertEqual(notify.drain(), 1)
                self.assertEqual(len(list((root / "pending").glob("*.json"))), 1)
                self.assertEqual(delta.load_state()["outbox"], [])
                text = api.call_args.args[2]["text"]
                self.assertIn("Диск корневого раздела", text)
                self.assertIn("занято 98%", text)
                self.assertIn("Что проверить", text)

                recovered = delta.update(snapshot(), delta.load_state(), 1_700_000_600, True)[0]
                delta.save_state(recovered)
                self.assertEqual(notify.drain(), 0)
                self.assertEqual(api.call_count, 1)
                self.assertFalse(list((root / "pending").glob("*.json")))
                self.assertTrue(list((root / "incidents").glob("*/events.json")))

    def test_queue_materialization_failure_does_not_acknowledge_state_outbox(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = delta.update(snapshot(), None, 1_700_000_000, True)[0]
            state = delta.update(snapshot(disk=98), state, 1_700_000_300, True)[0]
            with patch.multiple(delta, STATE_DIR=directory, STATE_FILE=str(root / "state.json")), \
                 patch.object(analyst, "prepare_notice", side_effect=OSError("no space")), \
                 patch.object(notify, "PENDING_DIR", str(root / "pending")):
                delta.save_state(state)
                with self.assertRaises(OSError):
                    notify.drain()
                on_disk = json.loads((root / "state.json").read_text())
                self.assertEqual(len(on_disk["outbox"]), 1)


if __name__ == "__main__":
    unittest.main()
