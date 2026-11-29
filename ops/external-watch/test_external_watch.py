import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

import external_dispatch as sender
import external_watch as monitor


def readings(first=True, second=True, outside=True):
    return {"result": "inconclusive" if not outside else "up" if first or second else "down",
            "targets": {"web": {"ok": first}, "voice": {"ok": second}},
            "controls": {"control": {"ok": outside}}}


class IncidentTests(unittest.TestCase):
    def setUp(self):
        self.config = monitor.Config("observer", {"web": "https://one.example/",
                                                 "voice": "https://two.example/"},
                                     {"control": "https://outside.example/"}, 2)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "state.json"
        self.receipts = Path(temporary.name) / "receipts.json"
        self.state = monitor.load_state(self.path)
        self.dispatch_state = sender.load_state(self.receipts)
        self.telegram = Mock(destination="transport", **{"deliver.return_value": 7})

    def sample(self, sample, now):
        return monitor.advance(self.state, sample, self.config, now)

    def fail_three(self):
        for now in (1000, 1060, 1120):
            self.sample(readings(False, False), now)

    def send_at(self, now):
        return sender.dispatch(self.dispatch_state, self.state, self.config, self.telegram,
                               now, lambda: monitor.save(self.receipts, self.dispatch_state))

    def test_three_samples_survive_restart_and_alert_is_sent_once(self):
        self.sample(readings(False, False), 1000)
        self.assertFalse(self.sample(readings(False, False), 1001))
        self.sample(readings(False, False), 1060)
        self.assertIsNone(self.state["active"])
        monitor.save(self.path, self.state)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.state = monitor.load_state(self.path)
        self.sample(readings(False, False), 1120)
        self.assertEqual(self.send_at(1120), "alert_confirmed")
        self.assertEqual(self.dispatch_state["receipts"]["1120"]["message_id"], 7)
        monitor.save(self.path, self.state)
        self.state = monitor.load_state(self.path)
        self.dispatch_state = sender.load_state(self.receipts)
        self.sample(readings(False, False), 1180)
        self.assertEqual(self.send_at(1180), "ready")
        self.assertEqual(self.telegram.deliver.call_count, 1)

    def test_gap_and_control_failure_reset_consecutive_samples(self):
        for at in (1000, 1060, 1600, 1660):
            self.sample(readings(False, False), at)
        self.assertEqual(self.state["failures"], 2)
        self.sample(readings(False, False, outside=False), 1720)
        self.sample(readings(False, False), 1780)
        self.assertEqual(self.state["failures"], 1)
        self.assertIsNone(self.state["active"])

    def test_control_failure_does_not_clear_open_incident(self):
        self.fail_three()
        self.sample(readings(), 1180)
        self.sample(readings(outside=False), 1240)
        self.sample(readings(), 1300)
        self.assertIsNotNone(self.state["active"])

    def test_recovery_is_confirmed_and_edits_original_message(self):
        self.fail_three()
        self.assertEqual(self.send_at(1120), "alert_confirmed")
        self.sample(readings(), 1180)
        self.assertEqual(self.send_at(1180), "ready")
        self.sample(readings(), 1240)
        self.assertEqual(self.send_at(1240), "recovery_edited")
        self.assertEqual(self.telegram.deliver.call_args.args[1], 7)
        self.assertIn("снова доступны из интернета", self.telegram.deliver.call_args.args[0])
        self.assertIsNone(self.state["active"])
        self.assertEqual(self.dispatch_state["receipts"]["1120"]["edited_at"], 1240)
        self.assertEqual(self.send_at(1300), "ready")

    def test_unconfigured_channel_does_not_send_stale_recovery(self):
        self.fail_three()
        self.sample(readings(), 1180)
        self.assertEqual(self.send_at(1180), "ready")
        self.sample(readings(), 1240)
        self.assertEqual(self.send_at(1240), "ready")
        self.telegram.deliver.assert_not_called()
        self.assertEqual(self.state["last_resolved"]["opened_at"], 1120)

    def test_failure_persists_attempt_before_send_and_respects_retry_after(self):
        self.fail_three()

        def fail(*_):
            pending = sender.load_state(self.receipts)["receipts"]["1120"]
            self.assertEqual(pending["attempts"], 1)
            self.assertNotIn("message_id", pending)
            raise monitor.DeliveryError("http_429", retry_after=130)

        self.telegram.deliver.side_effect = fail
        self.assertEqual(self.send_at(1120), "retry_http_429")
        self.dispatch_state = sender.load_state(self.receipts)
        self.assertEqual(self.dispatch_state["receipts"]["1120"]["next_attempt"], 1250)
        self.assertEqual(self.send_at(1240), "ready")
        self.telegram.deliver.side_effect = None
        self.assertEqual(self.send_at(1250), "alert_confirmed")

    def test_measure_requires_quorum_and_independent_control(self):
        web, voice = self.config.targets.values()
        control = self.config.controls["control"]
        for responses, expected in (({web: False, voice: False, control: True}, "down"),
                                    ({web: False, voice: False, control: False}, "inconclusive"),
                                    ({web: True, voice: False, control: True}, "up")):
            with patch.object(monitor, "probe", side_effect=lambda url: {"ok": responses[url]}):
                self.assertEqual(monitor.measure(self.config)["result"], expected)

    def test_sender_rejects_stale_and_tampered_observation(self):
        self.fail_three()
        self.assertEqual(self.send_at(1300), "stale_observation")
        self.state["last"]["targets"]["made-up name"] = {"ok": False}
        self.assertEqual(self.send_at(1120), "ready")
        self.telegram.deliver.assert_not_called()

    def test_sender_limits_new_incidents_without_discarding_a_retry(self):
        self.fail_three()
        self.dispatch_state["opened"] = [1010, 1020, 1030]
        self.assertEqual(self.send_at(1120), "ready")
        self.telegram.deliver.assert_not_called()
        self.dispatch_state["receipts"]["1120"] = {"attempts": 1, "next_attempt": 1120}
        self.assertEqual(self.send_at(1120), "alert_confirmed")
        self.assertEqual(self.dispatch_state["opened"], [1010, 1020, 1030])


class ProbeAndTransportTests(unittest.TestCase):
    def setUp(self):
        self.telegram = monitor.Telegram("1:example-test-secret-never-used", 17)

    def test_cross_origin_or_non_https_redirect_is_blocked(self):
        handler = monitor.SameOriginRedirect()
        request = Request("https://two.example/")
        for url in ("https://other.example/", "http://two.example/plain"):
            with self.subTest(url=url), self.assertRaises(HTTPError):
                handler.redirect_request(request, None, 302, "", {}, url)
        redirected = handler.redirect_request(request, None, 302, "", {}, "https://two.example/login")
        self.assertEqual(redirected.full_url, "https://two.example/login")

    def test_same_host_cannot_count_twice_or_as_control(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "settings.json"
            path.write_text(json.dumps({"observer": "outside", "quorum": 2,
                                        "targets": {"one": "https://a.example", "two": "https://b.example"},
                                        "controls": {"control": "https://a.example/control"}}))
            with self.assertRaises(monitor.ConfigError):
                monitor.Config.load(path)

    def test_probe_refuses_non_2xx_and_does_not_read_body(self):
        response = Mock(status=200)
        with patch.object(monitor, "build_opener") as build:
            build.return_value.open.return_value.__enter__.return_value = response
            self.assertEqual(monitor.probe("https://public.example"), {"ok": True, "status": 200})
            response.read.assert_not_called()
            response.status = 503
            self.assertEqual(monitor.probe("https://public.example"), {"ok": False, "status": 503})

    def test_transport_check_uses_get_me_and_get_chat_only(self):
        with patch.object(monitor.Telegram, "request", side_effect=[{"is_bot": True},
                                                                   {"id": 17}]) as req:
            self.telegram.confirm_chat()
        self.assertEqual([call.args[0] for call in req.call_args_list], ["getMe", "getChat"])

    def test_fleet_credential_parser_does_not_evaluate_shell(self):
        data = monitor.Telegram._parse_env('OTHER=$(echo ignored)\nTG_TOKEN="test-token"\nTG_CHAT=-17\n')
        self.assertEqual(data, {"token": "test-token", "chat_id": -17})
        with self.assertRaises(monitor.ConfigError):
            monitor.Telegram._parse_env('TG_TOKEN="one"\nTG_TOKEN="two"\nTG_CHAT=17\n')

    def test_delivery_requires_matching_chat_and_message(self):
        with patch.object(monitor.Telegram, "request",
                          return_value={"message_id": 99, "chat": {"id": 18}}):
            with self.assertRaises(monitor.DeliveryError):
                self.telegram.deliver("body")
        with patch.object(monitor.Telegram, "request",
                          return_value={"message_id": 99, "chat": {"id": 17}}):
            with self.assertRaises(monitor.DeliveryError):
                self.telegram.deliver("recovery", message_id=91)

    def test_telegram_false_ok_is_not_receipt(self):
        with patch.object(monitor, "build_opener") as build:
            response = build.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"ok":false,"result":{"chat":{"id":17},"message_id":2}}'
            with self.assertRaises(monitor.DeliveryError):
                self.telegram.deliver("body")

    def test_unchanged_edit_is_confirmed_after_unknown_previous_attempt(self):
        data = b'{"ok":false,"description":"Bad Request: message is not modified"}'
        error = HTTPError("https://api.telegram.org/", 400, "", {}, io.BytesIO(data))
        with patch.object(monitor, "build_opener") as build:
            build.return_value.open.side_effect = error
            self.assertEqual(self.telegram.deliver("recovery", message_id=17), 17)


if __name__ == "__main__":
    unittest.main()
