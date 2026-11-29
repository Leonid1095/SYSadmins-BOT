import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import alert_policy
import analyst
import notify
import safe_files
import triage


def metrics():
    return [
        {"kind": kind, "key": kind, "slot": f"{kind}.{kind}.{field}",
         "to": "warn", "severity": "warn", "detail": "повышенная нагрузка"}
        for kind, field in (("cpu", "util_pct"), ("memory", "used_pct"),
                            ("temperature", "cpu_c"))
    ]


def snapshot(events):
    facts = {"cpu": {"util_pct": 89}, "memory": {"used_pct": 91},
             "temperature": {"cpu_c": 83}}
    return {"facts": facts, "bands": {event["slot"]: event["to"] for event in events}}


def model_report(events, confidence="high", decision="observe"):
    return {"decision": decision, "confidence": confidence, "summary": "Нагрузку нужно перепроверить.",
            "question": "", "targets": [alert_policy.target_id(event) for event in events]}


class AlertGrouping(unittest.TestCase):
    def test_three_signals_across_checks_flush_once(self):
        events = metrics()
        state = snapshot(events)
        group, waiting = alert_policy.group_notifications(events[:2], state["bands"], state["facts"],
                                                          {}, 100)
        self.assertEqual(group, [])
        group, waiting = alert_policy.group_notifications(events[1:], state["bands"], state["facts"],
                                                          waiting, 400)
        self.assertEqual(group, events)
        self.assertEqual(waiting, {})

    def test_recovered_warning_is_dropped_and_critical_is_immediate(self):
        events = metrics()
        events[2].update(to="crit", severity="crit")
        state = snapshot(events)
        _, waiting = alert_policy.group_notifications(events[:1], state["bands"], state["facts"],
                                                       {}, 100)
        state["bands"][events[0]["slot"]] = "ok"
        group, waiting = alert_policy.group_notifications(events[2:], state["bands"], state["facts"],
                                                          waiting, 400)
        self.assertEqual(group, events[2:])
        self.assertEqual(waiting, {})


class AutomaticReview(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.pending = self.root / "pending"
        self.pending.mkdir()
        self.patch(notify, "PENDING_DIR", str(self.pending))
        self.patch(analyst, "INCIDENTS_DIR", str(self.root / "incidents"))
        self.patch(triage, "STATE_DIR", self.root)
        env = patch.dict(os.environ, {"TELEGRAM_TOKEN": "fake", "OWNER_ID": "1"})
        env.start()
        self.addCleanup(env.stop)

    def patch(self, obj, name, value):
        patcher = patch.object(obj, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def put(self, events, name="review", reviewed=True):
        notice = analyst.prepare_notice({
            "id": name, "created_at": datetime.now(timezone.utc).isoformat(),
            "events": events, "snapshot": {"facts": snapshot(events)["facts"]},
            "review_group": reviewed,
        })
        safe_files.atomic_json(self.pending / f"{name}.json", notice)
        return Path(notice["incident_dir"])

    def test_low_confidence_calls_owner_once_even_when_telegram_retries(self):
        events = metrics()
        incident = self.put(events)
        replies = [{"ok": False}, {"ok": True, "result": {"message_id": 1}}]
        with patch.object(triage, "_analyse", return_value=model_report(events, "limited")) as analyse, \
                patch.object(notify, "api_call", side_effect=replies) as api:
            self.assertEqual(notify.deliver(snapshot(events)), 1)
            self.assertEqual(notify.deliver(snapshot(events)), 0)
        self.assertEqual(analyse.call_count, 1)
        self.assertIn("не хватает данных", api.call_args.args[2]["text"])
        self.assertTrue((incident / "message.json").is_file())
        self.assertEqual(list(self.pending.iterdir()), [])

    def test_observation_is_silent_when_events_recover(self):
        events = metrics()
        incident = self.put(events)
        state = snapshot(events)
        with patch.object(triage, "_analyse", return_value=model_report(events)) as analyse, \
                patch.object(notify, "api_call") as api:
            self.assertEqual(notify.deliver(state), 0)
            self.assertTrue((incident / "triage.json").is_file())
            self.assertFalse((incident / "message.json").exists())
            state["bands"] = dict.fromkeys(state["bands"], "ok")
            self.assertEqual(notify.deliver(state), 0)
        self.assertEqual(analyse.call_count, 1)
        api.assert_not_called()
        self.assertEqual(list(self.pending.iterdir()), [])

    def test_persistent_observation_has_deadline(self):
        events = metrics()
        incident = self.put(events)
        status = dict(model_report(events), status="reviewed",
                      at=time.time() - triage.RECHECK_SECONDS)
        safe_files.atomic_json(incident / "triage.json", status)
        with patch.object(notify, "api_call", return_value={"ok": True,
                          "result": {"message_id": 1}}) as api:
            self.assertEqual(notify.deliver(snapshot(events)), 0)
        self.assertIn("Проблема сохраняется после повторной проверки", api.call_args.args[2]["text"])
        self.assertTrue((incident / "message.json").is_file())

    def test_critical_is_sent_before_model_and_before_older_warning(self):
        events = metrics()
        separate_warning = dict(events[0], slot="cpu.cpu.load_per_core_pct")
        self.put([separate_warning], "a", reviewed=False)
        events[1].update(to="crit", severity="crit")
        self.put(events, "b")
        state = snapshot(events + [separate_warning])
        state["facts"]["cpu"]["load_per_core_pct"] = 160
        order = []

        def send(_token, method, payload):
            order.append((method, payload["text"]))
            return {"ok": True, "result": {"message_id": len(order)}}

        def review(pending):
            order.append(("model", pending["incident"]))
            return dict(model_report(events, decision="owner"), status="reviewed")

        with patch.object(notify, "api_call", side_effect=send), \
                patch.object(triage, "review", side_effect=review):
            self.assertEqual(notify.deliver(state), 0)
        self.assertEqual([method for method, _ in order],
                         ["sendMessage", "sendMessage", "model", "editMessageText"])
        self.assertIn("Номер события b</tg-spoiler>", order[0][1])

    def test_critical_escalation_of_a_queued_warning_is_sent_once(self):
        warnings = metrics()
        self.put(warnings, "a")
        critical = dict(warnings[0], severity="crit", to="crit")
        self.put([critical], "b", reviewed=False)
        state = snapshot([critical, *warnings[1:]])
        with patch.object(triage, "_analyse", return_value=None), \
                patch.object(notify, "api_call", return_value={"ok": True,
                             "result": {"message_id": 1}}) as api:
            self.assertEqual(notify.deliver(state), 0)
        self.assertEqual(api.call_count, 1)
        self.assertIn("Номер события a</tg-spoiler>", api.call_args.args[2]["text"])
        self.assertEqual(list(self.pending.iterdir()), [])

    def test_model_unavailable_sends_facts(self):
        events = metrics()
        self.put(events)
        with patch.object(triage, "_analyse", return_value=None), \
                patch.object(notify, "api_call", return_value={"ok": True,
                             "result": {"message_id": 1}}) as api:
            self.assertEqual(notify.deliver(snapshot(events)), 0)
        self.assertIn("Сторож пока не смог подтвердить причину", api.call_args.args[2]["text"])

    def test_confident_label_alone_cannot_defer_an_incident(self):
        events = metrics()
        report = model_report(events[:2])
        self.assertFalse(triage.can_wait({"events": events}, report))
        report = model_report(events)
        self.assertFalse(triage.can_wait({"events": events, "awaiting_data": [events[0]]}, report))
        events[0].update(kind="coverage")
        self.assertFalse(triage.can_wait({"events": events}, model_report(events)))

    def test_parser_rejects_invented_evidence_and_scrubs_text(self):
        events = metrics()
        response = {"decision": "owner", "confidence": "limited",
                    "summary": "token=not-for-chat", "question": "", "evidence": [1, 4]}
        self.assertIsNone(triage.parse(json.dumps(response), events))
        response["evidence"] = [1]
        self.assertNotIn("not-for-chat", triage.parse(json.dumps(response), events)["summary"])

    def test_accepts_alternate_fields_used_by_minimax_without_native_schema(self):
        events = metrics()
        response = {"decision": "observe", "limited": False, "summary": "Доступность сохранена.",
                    "question": "", "signals": [1, 2, 3]}
        report = triage.parse(json.dumps(response), events)
        self.assertTrue(triage.can_wait({"events": events}, report))
        response["limited"] = True
        report = triage.parse(json.dumps(response), events)
        self.assertFalse(triage.can_wait({"events": events}, report))
