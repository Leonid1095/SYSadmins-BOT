import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import agent_pilot as pilot


HEALTHY = pilot.Observation("healthy", "function_ok")
FAILED = pilot.Observation("failed", "confirmed_failed", "generation-1")
SUPERVISOR = pilot.Observation("supervisor", "supervisor_wait")
MAINTENANCE = pilot.Observation("maintenance", "maintenance")


class PilotPolicy(unittest.TestCase):
    def test_waits_for_supervisor_and_repeated_stable_failure(self):
        state, restart = pilot.decision({}, SUPERVISOR, 100)
        self.assertFalse(restart)
        state, restart = pilot.decision(state, FAILED, 150)
        self.assertFalse(restart)
        self.assertEqual(state["reason"], "confirmation_wait")
        state, restart = pilot.decision(state, FAILED, 150 + pilot.FAILURE_GRACE)
        self.assertTrue(restart)
        self.assertEqual(state["status"], "verifying")

    def test_failure_generation_changes_reset_confirmation(self):
        state, _ = pilot.decision({}, FAILED, 100)
        current = pilot.Observation("failed", "confirmed_failed", "generation-2")
        followup, restart = pilot.decision(state, current, 250)
        self.assertFalse(restart)
        self.assertEqual(followup["eligible_since"], 250)

    def test_maintenance_breaks_confirmation(self):
        state, _ = pilot.decision({}, FAILED, 100)
        state, restart = pilot.decision(state, MAINTENANCE, 250)
        self.assertFalse(restart)
        self.assertIsNone(state["eligible_since"])
        state, restart = pilot.decision(state, FAILED, 300)
        self.assertFalse(restart)
        self.assertEqual(state["eligible_since"], 300)

    def test_post_start_requires_two_separate_function_checks(self):
        first, _ = pilot.decision({}, FAILED, 100)
        attempted, restart = pilot.decision(first, FAILED, 160)
        self.assertTrue(restart)
        verifying, restart = pilot.decision(attempted, HEALTHY, 165)
        self.assertFalse(restart)
        self.assertEqual(verifying["status"], "verifying")
        self.assertIsNone(verifying["verified_at"])
        still_pending, _ = pilot.decision(verifying, HEALTHY, 166)
        self.assertEqual(still_pending["status"], "verifying")
        recovered, restart = pilot.decision(still_pending, HEALTHY, 181)
        self.assertFalse(restart)
        self.assertEqual(recovered["status"], "recovered")
        self.assertEqual(recovered["verified_at"], 181)

    def test_no_repeat_after_an_unverified_action_and_no_retry_after_escalation(self):
        first, _ = pilot.decision({}, FAILED, 100)
        attempted, restart = pilot.decision(first, FAILED, 160)
        self.assertTrue(restart)
        waiting, restart = pilot.decision(attempted, FAILED, 190)
        self.assertFalse(restart)
        self.assertEqual(waiting["reason"], "after_restart")
        owner, restart = pilot.decision(waiting, FAILED, 300)
        self.assertFalse(restart)
        self.assertEqual(owner["reason"], "restart_not_verified")
        owner, restart = pilot.decision(owner, FAILED, 5000)
        self.assertFalse(restart)
        self.assertEqual(owner["status"], "owner")

    def test_recent_action_blocks_restart_in_a_new_incident(self):
        first, _ = pilot.decision({}, FAILED, 100)
        state, _ = pilot.decision(first, FAILED, 160)
        state, _ = pilot.decision(state, HEALTHY, 190)
        state, _ = pilot.decision(state, HEALTHY, 220)
        state, _ = pilot.decision(state, FAILED, 240)
        self.assertIsNone(state["attempted_at"])
        blocked, restart = pilot.decision(state, FAILED, 300)
        self.assertFalse(restart)
        self.assertEqual(blocked["reason"], "cooldown")

    def test_supervisor_wait_has_deadline(self):
        state, _ = pilot.decision({}, SUPERVISOR, 100)
        state, restart = pilot.decision(state, SUPERVISOR, 100 + pilot.VERIFY_GRACE)
        self.assertFalse(restart)
        self.assertEqual(state["reason"], "supervisor_not_recovered")


class PilotObservation(unittest.TestCase):
    def setUp(self):
        self.properties = {"UnitFileState": "enabled", "ActiveState": "failed", "SubState": "failed",
                           "MainPID": "0", "Result": "exit-code", "Job": "", "InvocationID": "a" * 32,
                           "StateChangeTimestampMonotonic": "300", "WorkingDirectory": "/opt/botagent"}
        self.addCleanup(patch.stopall)
        patch.object(pilot, "_maintenance", return_value=False).start()
        patch.object(pilot, "_expected_service", return_value=True).start()
        patch.object(pilot, "_properties", side_effect=lambda *args: self.properties).start()
        self.listeners = patch.object(pilot, "_listeners", return_value=set()).start()
        self.key = patch.object(pilot, "_credentials", return_value="testkey-not-a-credential").start()
        self.depends = patch.object(pilot, "_dependencies", return_value=True).start()

    def test_observes_only_eligible_failure(self):
        self.assertEqual(pilot.observe().stage, "failed")
        self.properties.update(UnitFileState="disabled")
        self.assertEqual(pilot.observe().reason, "unit_not_enabled")

    def test_no_root_action_after_systemd_has_rate_limited_restarts(self):
        self.properties.update(Result="start-limit-hit")
        self.assertEqual(pilot.observe().reason, "start_limit")

    def test_occupied_port_blocks_recovery(self):
        self.listeners.return_value = {"inode"}
        self.assertEqual(pilot.observe().reason, "port_in_use")

    def test_unknown_key_or_missing_dependency_blocks_recovery(self):
        self.key.return_value = None
        self.assertEqual(pilot.observe().reason, "probe_configuration")
        self.key.return_value = "testkey-not-a-credential"
        self.depends.return_value = False
        self.assertEqual(pilot.observe().reason, "dependencies_unavailable")

    def test_running_function_must_reply_on_same_owned_listener(self):
        self.properties.update(ActiveState="active", SubState="running", MainPID="314")
        self.listeners.return_value = {"inode"}
        with patch.object(pilot, "_owns_listener", return_value=True), patch.object(
            pilot, "_probe", return_value=True
        ):
            self.assertEqual(pilot.observe().stage, "healthy")
        with patch.object(pilot, "_owns_listener", return_value=True), patch.object(
            pilot, "_probe", return_value=False
        ):
            self.assertEqual(pilot.observe().reason, "function_check_failed")
        with patch.object(pilot, "_owns_listener", side_effect=[True, False]), patch.object(
            pilot, "_probe", return_value=True
        ):
            self.assertEqual(pilot.observe().stage, "supervisor")


class PilotHealthProbe(unittest.TestCase):
    def test_legacy_and_modern_response_requirements(self):
        response = Mock(status=200)
        response.getheader.return_value = None
        response.read.return_value = b'{"cpu":2,"memory":{"percent":30},"disk":{"percent":40}}'
        client = Mock()
        client.getresponse.return_value = response
        with patch.object(pilot.http.client, "HTTPConnection", return_value=client):
            self.assertTrue(pilot._probe("testkey-not-a-credential", require_signature=False))
            self.assertFalse(pilot._probe("testkey-not-a-credential", require_signature=True))
            response.getheader.return_value = "not-the-response-signature"
            self.assertFalse(pilot._probe("testkey-not-a-credential", require_signature=True))


class PilotExecution(unittest.TestCase):
    def test_claim_is_saved_before_fixed_restart_and_never_replayed(self):
        prior, _ = pilot.decision({}, FAILED, 100)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "bot-agent.json"

            def command(*args):
                self.assertEqual(args, ("--no-block", "--job-mode=fail", "restart", "--", pilot.UNIT))
                self.assertEqual(json.loads(path.read_text())["attempted_at"], 200)
                return ""

            inspect = Mock(return_value=FAILED)
            mock_command = Mock(side_effect=command)
            with patch.object(pilot, "_root_owned", return_value=True), patch.object(pilot, "_load", return_value=prior):
                attempted = pilot.run(root, inspect=inspect, clock=lambda: 200, command=mock_command)
            self.assertEqual(inspect.call_count, 2)
            self.assertEqual(attempted["status"], "verifying")
            with patch.object(pilot, "_root_owned", return_value=True), patch.object(pilot, "_load", return_value=attempted):
                owner = pilot.run(root, inspect=inspect, clock=lambda: 400, command=mock_command)
            self.assertEqual(owner["status"], "owner")
            mock_command.assert_called_once()

    def test_action_is_skipped_if_recheck_changes_under_lock(self):
        prior, _ = pilot.decision({}, FAILED, 100)
        with tempfile.TemporaryDirectory() as directory:
            command = Mock()
            inspect = Mock(side_effect=(FAILED, HEALTHY))
            with patch.object(pilot, "_root_owned", return_value=True), patch.object(pilot, "_load", return_value=prior):
                output = pilot.run(Path(directory), inspect=inspect, clock=lambda: 200, command=command)
            self.assertEqual(output["reason"], "second_function_check")
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
