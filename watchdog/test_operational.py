import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import alert_policy
import collect
import delta
import notify
import operational


class OperationalTests(unittest.TestCase):
    def test_offsite_uses_snapshot_age_instead_of_recent_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipt = Path(temporary, "last-success.json")
            now = datetime(2026, 11, 28, 18, tzinfo=timezone.utc)
            data = {"snapshot": "offsite-20261127T073251Z",
                    "verified_at": "2026-11-28T17:59:59Z", "parts": 2, "release_id": 1}
            receipt.write_text(json.dumps(data))
            row = operational.offsite_status(receipt, now)
            self.assertEqual((row["band"], row["age_hours"]), ("crit", 34))

            data["snapshot"] = "offsite-20261128T073254Z"
            receipt.write_text(json.dumps(data))
            self.assertEqual(operational.offsite_status(receipt, now)["band"], "ok")
            receipt.unlink()
            self.assertEqual(operational.offsite_status(receipt, now)["band"], "crit")

    def test_current_offsite_event_and_recovery_follow_receipt(self):
        def snapshot(band):
            return {"facts": {"offsite": {"external": {"band": band, "detail": band}}}}

        now = time.time()
        healthy, _, _ = delta.update(snapshot("ok"), None, now, True)
        overdue, events, _ = delta.update(snapshot("crit"), healthy, now + 300, True)
        self.assertEqual([event["kind"] for event in events], ["offsite"])
        self.assertEqual(overdue["outbox"][0]["events"][0]["detail"], "crit")
        recovered, _, _ = delta.update(snapshot("ok"), overdue, now + 600, True)
        self.assertEqual(alert_policy.band_at(events[0], recovered["bands"], recovered["facts"]), "ok")

    def test_restart_loop_uses_new_restarts_and_waits_for_stable_service(self):
        unit = "worker.service"

        def snapshot(count, active="active"):
            return {"facts": {"systemd": {"failed": [], "restart_counts": {
                unit: {"count": count, "active": active}}}}}

        now = time.time()
        state, events, _ = delta.update(snapshot(1024), None, now, True)
        self.assertEqual(events, [])
        state, _, _ = delta.update(snapshot(1025), state, now + 300, True)
        state, events, _ = delta.update(snapshot(1027), state, now + 600, True)
        self.assertEqual([(event["kind"], event["to"]) for event in events], [("restart_loop", "crit")])
        self.assertEqual(len(state["outbox"]), 1)

        state, events, _ = delta.update(snapshot(1027, "activating"), state, now + 1500, True)
        self.assertEqual(events, [])
        self.assertEqual(state["bands"][f"restart_loop.{unit}"], "crit")
        state, events, _ = delta.update(snapshot(1027), state, now + 1800, True)
        self.assertEqual([(event["kind"], event["to"]) for event in events], [("restart_loop", "ok")])

    def test_missing_certificate_data_is_distinct_from_an_unavailable_site(self):
        entries = {"https://up.invalid": {"http": 200}, "https://down.invalid": {"http": 502}}
        coverage = alert_policy.coverage({"endpoints": entries}, {})
        self.assertEqual(coverage["certificates"]["band"], "warn")
        self.assertIn("1 из 1", coverage["certificates"]["detail"])
        self.assertEqual(alert_policy.coverage({}, {"endpoints": entries})["endpoints"]["band"], "crit")

    def test_public_failure_is_visible_when_local_url_works(self):
        old = "https://old.invalid/"
        current = "https://current.invalid/"
        collector = collect.Collector()
        collector.facts["endpoints"] = {old: {"http": 200}}
        with patch.dict(os.environ, {"WATCHDOG_EXTERNAL_ENDPOINTS": f"{old} {current}",
                                    "HTTPS_PROXY": "http://proxy.invalid"}), \
                patch.object(collector, "_probe_external",
                             side_effect=lambda url, _: (200, None if url == old else 200)):
            readings = collector.external_sites()
            self.assertEqual(readings[old]["band"], "crit")
            self.assertIn("HTTP 200", readings[old]["detail"])
            self.assertEqual(readings[current]["band"], "ok")
            collector.facts["endpoints"][old]["http"] = 503
            readings = collector.external_sites()
            self.assertIsNone(readings[old]["band"])

    def test_external_route_loss_is_a_coverage_warning(self):
        collector = collect.Collector()
        with patch.dict(os.environ, {"WATCHDOG_EXTERNAL_ENDPOINTS": "https://example.invalid/",
                                    "HTTPS_PROXY": "http://proxy.invalid"}), \
                patch.object(collector, "_probe_external", return_value=(None, None)):
            self.assertEqual(collector.external_sites(), {})
            self.assertEqual(alert_policy.coverage({"external_sites": {}}, {})[
                "external_sites"]["band"], "warn")

    def test_delivery_pass_distinguishes_a_fresh_snapshot_from_a_failed_channel(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(delta, "STATE_DIR", temporary), \
                patch.object(notify.alert_settings, "load", return_value={"enabled": True}), \
                patch.object(notify, "drain", return_value=0), patch.object(notify, "api_call") as api:
            health = Path(temporary, "delivery-pass.json")
            api.return_value = {"ok": False}
            self.assertEqual(notify.drain_with_health(), 1)
            self.assertFalse(json.loads(health.read_text())["ok"])
            self.assertEqual(api.call_args.args[1], "getMe")
            api.return_value = {"ok": True}
            self.assertEqual(notify.drain_with_health(), 0)
            self.assertTrue(json.loads(health.read_text())["ok"])
