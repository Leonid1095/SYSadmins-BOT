import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import analyst
import duty
import followup
import notify
import operational
import safe_files
import triage


def event(kind, target, band):
    return {"kind": kind, "key": target, "slot": f"{kind}.{target}",
            "to": band, "severity": band, "detail": "Измерение подтверждено."}


class DutyDelivery(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.pending = self.root / "pending"
        self.pending.mkdir()
        self.patch(duty, "STATE", self.root)
        self.patch(duty, "REPORTS", self.root / "reports")
        self.patch(notify, "PENDING_DIR", str(self.pending))
        self.patch(analyst, "INCIDENTS_DIR", str(self.root / "incidents"))
        env = patch.dict(os.environ, {"WATCHDOG_DUTY_ENABLED": "1",
                                      "TELEGRAM_TOKEN": "fake", "OWNER_ID": "1"})
        env.start()
        self.addCleanup(env.stop)

    def patch(self, obj, name, value):
        mocked = patch.object(obj, name, value)
        mocked.start()
        self.addCleanup(mocked.stop)

    def put(self, events, id="20261128T190700Z", age=0, review=False):
        incident = analyst.prepare_notice({
            "id": id, "events": events, "review_group": review, "snapshot": {},
            "created_at": (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat(),
        })
        safe_files.atomic_json(self.pending / f"{id}.json", incident)
        return Path(incident["incident_dir"])

    def test_critical_message_does_not_wait_for_the_model(self):
        site = "https://test.invalid/"
        self.put([event("external_sites", site, "crit")], review=True)
        state = {"facts": {"external_sites": {site: {"band": "crit", "detail": "HTTPS молчит."}}},
                 "bands": {}}
        with patch.object(triage, "review", side_effect=AssertionError("model on alert delivery")), \
                patch.object(notify, "api_call", return_value={"ok": True, "result": {"message_id": 7}}) as api:
            self.assertEqual(notify.deliver(state), 0)
        self.assertIn("Нужно ваше решение", api.call_args.args[2]["text"])
        self.assertEqual(api.call_count, 1)

    def test_supervisor_recovery_does_not_send_a_new_alert(self):
        incident = self.put([event("pilot", duty.PILOT_UNIT, "warn")])
        row = {"band": "warn", "detail": "Проверяю.", "status": "verifying"}
        state = {"facts": {"pilot": {duty.PILOT_UNIT: row}}, "bands": {}}
        with patch.object(notify, "api_call") as api:
            self.assertEqual(notify.deliver(state), 0)
            self.assertEqual(duty.read(incident / "duty.json")["state"], "observing")
            row.update(band="ok", status="recovered")
            self.assertEqual(notify.deliver(state), 0)
        self.assertEqual(duty.read(incident / "duty.json")["state"], "recovered")
        self.assertEqual(duty.summary(time.time()), {"observing": 0, "owner": 0, "recovered": 1})
        self.assertEqual(list(self.pending.iterdir()), [])
        api.assert_not_called()

    def test_offsite_wait_is_bounded_and_uses_the_live_job(self):
        incident = self.put([event("offsite", "external", "warn")], age=10 * 60)
        state = {"facts": {"offsite": {"external": {"band": "warn", "detail": "Копия старая."}},
                           "offsite_job": {"state": "activating", "result": "success"}}, "bands": {}}
        with patch.object(notify, "api_call", return_value={"ok": True, "result": {"message_id": 7}}) as api:
            self.assertEqual(notify.deliver(state), 0)
            api.assert_not_called()
            state["facts"]["offsite_job"]["state"] = "failed"
            self.assertEqual(notify.deliver(state), 0)
        self.assertEqual(api.call_count, 1)
        self.assertTrue((incident / "message.json").is_file())

    def test_active_already_delivered_target_reuses_one_card(self):
        site = "https://test.invalid/"
        events = [event("external_sites", site, "crit")]
        original = self.put(events, id="20261128T190600Z")
        safe_files.atomic_json(original / "message.json", {"message_id": 9})
        duplicate = self.put(events)
        state = {"facts": {"external_sites": {site: {"band": "crit", "detail": "Сайт молчит."}}},
                 "bands": {}}
        with patch.object(notify, "api_call") as api:
            self.assertEqual(notify.deliver(state), 0)
        api.assert_not_called()
        self.assertEqual(duty.read(duplicate / "duty.json")["state"], "linked")
        self.assertEqual(list(self.pending.iterdir()), [])

    def test_a_new_outage_after_confirmed_recovery_is_delivered(self):
        site = "https://test.invalid/"
        failure = event("external_sites", site, "crit")
        original = self.put([failure], id="20261128T190600Z")
        safe_files.atomic_json(original / "message.json", {"message_id": 9, "sent_at": time.time() - 300})
        incident = self.put([failure])
        restored = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
        state = {"facts": {"external_sites": {site: {"band": "crit", "detail": "Сайт снова молчит."}}},
                 "bands": {}, "recent_transitions": [dict(failure, to="ok", at=restored)]}
        with patch.object(notify, "api_call", return_value={"ok": True, "result": {"message_id": 10}}) as api:
            self.assertEqual(notify.deliver(state), 0)
        self.assertEqual(api.call_count, 1)
        self.assertIsNone(api.call_args.args[2]["reply_parameters"])
        self.assertTrue((incident / "message.json").is_file())

    def test_failed_telegram_edit_does_not_erase_recovery_evidence(self):
        site = "https://test.invalid/"
        failure = event("external_sites", site, "crit")
        incident = self.put([failure])
        safe_files.atomic_json(incident / "message.json", {"message_id": 9})
        good = {"external_sites": {site: {"band": "ok", "detail": "Отвечает."}}}
        with patch.object(notify, "api_call", return_value={"ok": False}):
            outcome = followup.process(str(incident), {}, good, time.time(), "fake", "1")
        self.assertEqual(outcome, "не доставлено")
        self.assertEqual(duty.read(incident / "followup.json")["verified_recovered"], [failure["slot"]])
        self.assertEqual(duty.delivered({"external_sites": {site: {"band": "crit"}}}, {}), {})

    def test_later_diagnosis_updates_the_original_message_once(self):
        site = "https://test.invalid/"
        events = [event("external_sites", site, "crit")]
        incident = self.put(events)
        facts = {"external_sites": {site: {"band": "crit", "detail": "Сайт молчит."}}}
        with patch.object(notify, "api_call", return_value={"ok": True, "result": {"message_id": 7}}) as api:
            self.assertEqual(notify.deliver({"facts": facts, "bands": {}}), 0)
            report_path = duty.REPORTS / incident.name
            report_path.mkdir(parents=True)
            safe_files.atomic_json(report_path / "diagnosis.json", {
                "checked_at": time.time(), "summary": "Отказ подтверждён снаружи.",
                "causes": ["Локальный маршрут отвечает. Сбой подтверждён на внешнем пути к адресу."],
                "active_targets": [events[0]["slot"]],
            })
            followup.process(str(incident), {}, facts, time.time(), "fake", "1")
            followup.process(str(incident), {}, facts, time.time(), "fake", "1")
        self.assertEqual([call.args[1] for call in api.call_args_list], ["sendMessage", "editMessageText"])
        self.assertIn("На самом сервере сайт отвечает", api.call_args.args[2]["text"])
        self.assertEqual(duty.summary(time.time())["owner"], 1)


class DutyFacts(unittest.TestCase):
    def test_maintenance_marker_has_no_actionable_band(self):
        with patch.object(duty, "pilot_receipt", return_value={"status": "observing",
                                                              "reason": "maintenance"}):
            row = duty.pilot_facts(time.time())[duty.PILOT_UNIT]
        self.assertIsNone(row["band"])

    def test_locally_generated_restore_receipt_needs_actual_restore_proofs(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary, "last-restore.json")
            now = datetime(2026, 11, 28, 19, tzinfo=timezone.utc)
            valid = {"snapshot": "offsite-20261128T073254Z", "checked_at": "2026-11-28T18:59:00Z",
                     "remote_download": True, "all_sha256": True, "gpg_decryption": True,
                     "restored_plgamesbot_sqlite": True, "host_pg_restored": True}
            path.write_text(json.dumps(valid))
            self.assertEqual(operational.restore_status(path, now)["band"], "ok")
            valid["host_pg_restored"] = False
            path.write_text(json.dumps(valid))
            self.assertEqual(operational.restore_status(path, now)["band"], "crit")
