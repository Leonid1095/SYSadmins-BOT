"""Tests of asynchronous evidence gathering without network or service changes."""

import os
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import diagnostics
import duty_worker
import safe_files
import triage


def event(kind, name, slot, detail="Проверка показала отклонение"):
    return {"kind": kind, "key": name, "slot": slot, "severity": "crit", "to": "crit",
            "detail": detail}


class DutyWorkerTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.source = self.base / "source"
        self.output = self.base / "output"
        self.incidents = self.source / "incidents"
        self.queue = self.source / "pending-notifications"
        for path in (self.source, self.incidents, self.queue, self.output):
            path.mkdir(mode=0o750)
        self.now = time.time()

    def timestamp(self, offset=0):
        return datetime.fromtimestamp(self.now + offset, timezone.utc).isoformat()

    def snapshot(self, *, age=1, facts=None, bands=None, transitions=None):
        safe_files.atomic_json(self.source / "state.json", {
            "updated_at": self.timestamp(-age),
            "facts": facts or {},
            "bands": bands or {},
            "recent_transitions": transitions or [],
        })

    def case(self, events, *, age=5, after_send=False, review=True, suffix=""):
        point = datetime.fromtimestamp(self.now - age, timezone.utc)
        name = point.strftime("%Y%m%dT%H%M%SZ") + suffix
        folder = self.incidents / name
        folder.mkdir(mode=0o750)
        data = {"incident": name, "incident_dir": str(folder), "created_at": point.isoformat(),
                "events": events, "meta": {"review_group": review}}
        safe_files.atomic_json(folder / "verdict.json", data)
        if after_send:
            safe_files.atomic_json(folder / "message.json", {"message_id": 1})
        else:
            safe_files.atomic_json(self.queue / f"{name}.json", data)
        return name

    def run_worker(self):
        return duty_worker.run_once(self.source, self.output, self.now)

    def test_detects_local_success_and_external_failure_and_limits_model_work(self):
        url = "https://test.example"
        evidence = event("external_sites", url, f"external_sites.{url}")
        first = self.case([evidence])
        second = self.case([evidence], age=20, after_send=True)
        facts = {"endpoints": {url: {"http": 200, "cert_days": 23}},
                 "external_sites": {url: {"band": "crit", "detail": "Снаружи HTTP 502"}}}
        self.snapshot(facts=facts)
        with patch.object(triage, "review") as model:
            self.assertEqual(self.run_worker(), 2)
            model.assert_called_once()
        payload = model.call_args.args[0]
        self.assertEqual(payload["incident_dir"], str(self.output / first))
        self.assertIn("Локальный HTTP 200", payload["events"][0]["detail"])
        for name in (first, second):
            report = safe_files.read_json(self.output / name / "diagnosis.json")
            self.assertEqual(report["status"], "observed")
            self.assertEqual(report["active_targets"], [f"external_sites.{url}"])
            self.assertTrue(report["causes"])
            self.assertFalse((self.incidents / name / "diagnosis.json").exists())

    def test_recovered_and_unknown_do_not_awaken_model(self):
        incidents = [
            self.case([event("cpu", "cpu", "cpu.cpu.util_pct")]),
            self.case([event("memory", "memory", "memory.memory.used_pct")], suffix="-1"),
        ]
        self.snapshot(facts={"cpu": {"util_pct": 20}}, bands={"cpu.cpu.util_pct": "ok"})
        with patch.object(triage, "review") as model:
            self.assertEqual(self.run_worker(), 2)
            model.assert_not_called()
        for name, expected in zip(incidents, ("recovered", "unknown")):
            report = safe_files.read_json(self.output / name / "diagnosis.json")
            self.assertEqual(report["status"], expected)
            self.assertEqual(report["active_targets"], [])

    def test_copies_backup_job_state_into_the_report(self):
        name = self.case([event("offsite", "Внешняя копия", "offsite.external")], review=False)
        job = {"state": "activating", "substate": "start", "result": "success", "execution_at": self.now}
        self.snapshot(facts={"offsite": {"external": {"band": "crit", "detail": "Внешняя копия устарела."}},
                             "offsite_job": job})
        self.assertEqual(self.run_worker(), 1)
        report = safe_files.read_json(self.output / name / "diagnosis.json")
        self.assertEqual(report["offsite_job"], job)

    def test_joins_unit_evidence_with_change_history(self):
        unit = "bot-agent.service"
        failed = dict(event("systemd", unit, None), list_field="failed")
        name = self.case([failed], after_send=True, review=False)
        facts = {"systemd": {"failed": [unit], "restart_counts": {unit: {"count": 3}}}}
        self.snapshot(facts=facts, transitions=[dict(failed, at=self.timestamp(-120))])
        with patch.object(diagnostics, "_journal_signals", return_value=("Процесс завершился.",)):
            self.assertEqual(self.run_worker(), 1)
        report = safe_files.read_json(self.output / name / "diagnosis.json")
        self.assertEqual([row["kind"] for row in report["checks"]],
                         ["systemd", "history", "systemd", "journal"])

    def test_does_not_follow_untrusted_directories_or_files(self):
        name = self.case([event("cpu", "cpu", "cpu.cpu.util_pct")], review=False)
        alias = self.incidents / (name + "-1")
        alias.symlink_to(self.incidents / name, target_is_directory=True)
        (self.queue / f"{alias.name}.json").symlink_to(self.queue / f"{name}.json")
        self.snapshot(facts={"cpu": {"util_pct": 100}}, bands={"cpu.cpu.util_pct": "crit"})
        os.chmod(self.queue / f"{name}.json", 0o660)
        self.assertEqual(self.run_worker(), 0)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_uses_fresh_snapshot_and_a_finite_model_deadline(self):
        name = self.case([event("cpu", "cpu", "cpu.cpu.util_pct")],
                         age=duty_worker.REVIEW_MAX_AGE + 60, after_send=True)
        with patch.object(triage, "review") as model:
            self.snapshot(age=duty_worker.SNAPSHOT_MAX_AGE + 10)
            self.assertEqual(self.run_worker(), 0)
            self.snapshot(facts={"cpu": {"util_pct": 100}}, bands={"cpu.cpu.util_pct": "crit"})
            self.assertEqual(self.run_worker(), 1)
            self.assertEqual(self.run_worker(), 0)
            model.assert_not_called()
        self.assertTrue((self.output / name / "diagnosis.json").is_file())


class BackupProbeTest(unittest.TestCase):
    @patch.object(diagnostics.subprocess, "run")
    def test_reads_fixed_unit_properties_and_parses_start_time(self, run):
        run.return_value = subprocess.CompletedProcess([], 0,
            "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\n"
            "ExecMainStartTimestamp=Sat 2026-11-28 07:00:00 UTC\n")
        job = diagnostics.offsite_job()
        self.assertEqual(job["state"], "activating")
        self.assertEqual(job["substate"], "start")
        expected = datetime(2026, 11, 28, 7, tzinfo=timezone.utc).timestamp()
        self.assertEqual(job["execution_at"], expected)
        self.assertEqual(run.call_args.args[0][-2:], ["--", "plgames-offsite-backup.service"])


if __name__ == "__main__":
    unittest.main()
