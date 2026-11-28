"""Регрессии аудита 07.11: настройки, границы починок, диалог, AI и argv.

Все данные вымышлены; сеть, отправка и исполнение починок подменены.
"""
import asyncio
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "watchdog"))
import alert_settings  # noqa: E402
import bot  # noqa: E402
import infra  # noqa: E402
import ai  # noqa: E402
import ai_config  # noqa: E402
import analyst  # noqa: E402
import catalog  # noqa: E402
import collect  # noqa: E402
import delta  # noqa: E402
import followup  # noqa: E402
import notify  # noqa: E402
import sandbox  # noqa: E402


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "monitor_subscribers.json"
        env = patch.dict(os.environ, {"BOT_DATA_DIR": self.tmp.name, "OWNER_ID": "1"})
        env.start()
        self.addCleanup(env.stop)

    def save(self, **settings):
        self.path.write_text(json.dumps({"1": settings, "2": {"enabled": False}}))

    def test_missing_settings_keep_monitoring_enabled(self):
        self.assertTrue(alert_settings.load()["enabled"])

    def test_invalid_values_and_other_owner_do_not_override_defaults(self):
        self.save(enabled="false", disk_warn=True, ram_warn=200, cpu_warn="70")
        self.assertEqual(alert_settings.load(), alert_settings.DEFAULTS)
        self.path.write_text('[]')
        self.assertEqual(alert_settings.load(), alert_settings.DEFAULTS)

    def test_disabled_skips_analysis_delivery_and_reminders(self):
        self.save(enabled=False)
        event = {"kind": "disk", "key": "root", "severity": "crit"}
        with patch.object(analyst.sys, "stdin", io.StringIO(json.dumps({"events": [event]}))), \
             patch.object(analyst.sys, "stdout", io.StringIO()), \
             patch.object(analyst, "analyse") as model, \
             patch.object(analyst, "new_incident_dir") as create:
            analyst.main()
            model.assert_not_called()
            create.assert_not_called()
        with patch.object(notify.sys, "stdin", io.StringIO('{"analysed": true}')), \
             patch.object(notify, "api_call") as send:
            self.assertEqual(notify.main(), 0)
            send.assert_not_called()
        with patch.object(followup, "send") as send:
            self.assertEqual(followup.main(), 0)
            send.assert_not_called()

    def test_preferences_change_local_and_remote_events_and_screen(self):
        self.save(disk_warn=70, ram_warn=80, cpu_warn=70, gpu_temp_warn=70)
        builder = delta.DeltaBuilder({"remote.demo.reachable": "ok"})
        facts = {"disk": {"root": {"pct": 75}}, "memory": {"used_pct": 85},
                 "cpu": {"util_pct": 75, "load_per_core_pct": 10, "cores": 4},
                 "remote": {"demo": {"reachable": True, "disk_pct": 75,
                                      "mem_pct": 85, "cpu_pct": 75, "gpu_temp": 72}}}
        builder.numeric(facts)
        builder.remote(facts)
        self.assertFalse(any(event.get("flapping") for event in builder.events),
                         "Разные метрики одного сервера не являются дребезгом")
        for slot in ("disk.root.pct", "memory.memory.used_pct", "cpu.cpu.util_pct",
                     "remote.demo.disk_pct", "remote.demo.mem_pct", "remote.demo.cpu_pct",
                     "remote.demo.gpu_temp"):
            self.assertEqual(builder.bands[slot], "warn", slot)
        self.assertIn("🟡 <b>Диск</b>", infra.render_host({"facts": facts}))
        self.save(disk_warn=80)
        other = delta.DeltaBuilder({})
        other.numeric(facts)
        self.assertEqual(other.bands["disk.root.pct"], "ok")

    def test_critical_threshold_cannot_precede_warning(self):
        self.save(disk_warn=95, cpu_warn=100)
        self.assertEqual(alert_settings.bands("disk_warn", (80, 90)), (95, 100))
        self.assertEqual(alert_settings.bands("cpu_warn", (85, 95)), (100, 100))

    def test_atomic_settings_write_preserves_group_read_access(self):
        bot._atomic_write_json(str(self.path), {"1": {"enabled": False}})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o660)
        self.assertFalse(alert_settings.load()["enabled"])

    def test_cpu_utilization_is_measured_separately_from_load(self):
        records = iter([io.StringIO('cpu 10 0 10 80 0 0 0 0\n'),
                        io.StringIO('cpu 50 0 30 120 0 0 0 0\n')])
        with patch('builtins.open', side_effect=lambda *a, **k: next(records)), \
             patch.object(collect.time, "sleep"):
            facts = collect.Collector().cpu()
        self.assertEqual(facts["util_pct"], 60)
        self.assertIn("load_per_core_pct", facts)


class ContainerPolicyTests(unittest.TestCase):
    def test_restart_cannot_bypass_clean_exit_or_ignore_policy(self):
        for action in ("start_container", "restart_container"):
            with self.subTest(action=action), \
                 patch.object(catalog, "_container_rows", return_value={"job": ("exited", "Exited (0)")}), \
                 patch.object(catalog, "ignored_containers", return_value=[]):
                with self.assertRaisesRegex(catalog.RemedyError, "кодом 0"):
                    catalog.resolve(action, "job")
            with patch.object(catalog, "ignored_containers", return_value=["room-*"]), \
                 patch.object(catalog, "_container_rows") as probe:
                with self.assertRaisesRegex(catalog.RemedyError, "штатно"):
                    catalog.resolve(action, "room-2")
                probe.assert_not_called()

    def test_failed_job_can_restart_but_missing_docker_cannot(self):
        with patch.object(catalog, "ignored_containers", return_value=[]), \
             patch.object(catalog, "_container_rows", return_value={"app": ("exited", "Exited (137)")}):
            self.assertEqual(catalog.resolve("restart_container", "app"), ["docker", "restart", "--", "app"])
        with patch.object(catalog, "_container_rows", return_value={}):
            with self.assertRaises(catalog.RemedyError):
                catalog.resolve("restart_container", "app")


class BotRegressionTests(unittest.TestCase):
    def test_proxy_error_does_not_claim_agent_key_is_missing(self):
        for payload in (ValueError("HTML proxy response"), {"status": 503}, {"error":"upstream busy"}, []):
            response = MagicMock(status_code=503)
            if isinstance(payload, Exception):
                response.json.side_effect = payload
            else:
                response.json.return_value = payload
            error = bot.requests.exceptions.HTTPError(response=response)
            with patch.object(bot.requests, "get", side_effect=error):
                text = asyncio.run(bot.fetch_server_status("demo", {"server_ip": "8.8.8.8", "secret_key": "fake"}, "1"))
            self.assertIn("посредника", text)
            self.assertNotIn("не настроен ключ", text)

    def test_answer_can_be_replied_to_for_the_next_question(self):
        incident = "20261107T120000Z"
        message = MagicMock(text="почему?")
        message.reply_to_message.text = f"Инцидент {incident}"
        thinking = MagicMock(edit_text=AsyncMock())
        message.reply_text = AsyncMock(return_value=thinking)
        update = MagicMock(effective_message=message)
        with patch.object(bot.incidents, "directory", return_value="/fake/incident"), \
             patch.object(bot.converse, "submit", return_value="f" * 16), \
             patch.object(bot.converse, "collect", return_value="Причина найдена"), \
             patch.object(bot.incidents, "record_choice"), \
             patch.object(bot, "ASK_POLL_SECONDS", 0):
            async def run_and_finish():
                context = MagicMock()
                await bot.ask_watchdog(update, context)
                thinking.edit_text.assert_not_awaited()
                task = context.application.create_task.call_args.args[0]
                await task
            asyncio.run(run_and_finish())
        text = thinking.edit_text.await_args.args[0]
        self.assertIn(incident, text)
        next_message = SimpleNamespace(reply_to_message=SimpleNamespace(text=text))
        self.assertTrue(bot.IncidentReplyFilter().filter(next_message))


class ProviderRegressionTests(unittest.TestCase):
    def test_openai_receives_scrubbed_facts_and_schema(self):
        captured = {}
        class Client:
            def __init__(self, **kwargs): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def post(self, url, **kwargs):
                captured.update(kwargs)
                return SimpleNamespace(status_code=200, json=lambda: {"choices": [{"message": {"content": "ok"}}]})
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "events.json").write_text('disk is full; password=do-not-send')
            options = sandbox.ModelOptions(provider="openai", model="fake", cwd=tmp,
                max_turns=1, system_prompt="system", base_url="http://example.invalid/v1",
                output_schema={"type": "object"})
            with patch('httpx.AsyncClient', Client):
                asyncio.run(ai._openai({"model": "fake"}, "analyze", options))
        messages = captured["json"]["messages"]
        self.assertIn("events.json", messages[1]["content"])
        self.assertIn("disk is full", messages[1]["content"])
        self.assertNotIn("do-not-send", str(captured))
        self.assertIn('"type": "object"', messages[0]["content"])

    def test_fallback_receives_its_own_access_prompt_and_connection_settings(self):
        seen = {}
        async def primary(*args): raise RuntimeError("offline")
        async def backup(spec, prompt, options):
            seen.update(vars(options))
            return "ok", {}
        with tempfile.TemporaryDirectory() as tmp:
            options = sandbox.options(cwd=tmp, system_prompt="Facts: {access}", max_turns=1)
            chain = [{"provider": options.provider, "model": "primary"},
                     {"provider": "openai", "model": "backup", "timeout_sec": 12,
                      "base_url": "http://example.invalid/v1", "api_key_env": "FAKE_KEY"}]
            with patch.object(ai_config, "chain", return_value=chain), \
                 patch.object(ai, "HEALTH_FILE", str(Path(tmp, "health.json"))), \
                 patch.dict(ai.PROVIDERS, {options.provider: primary, "openai": backup}):
                asyncio.run(ai.run("why", options))
        self.assertEqual(seen["provider"], "openai")
        self.assertEqual(seen["model"], "backup")
        self.assertEqual(seen["timeout_sec"], 12)
        self.assertEqual(seen["base_url"], "http://example.invalid/v1")
        self.assertEqual(seen["api_key_env"], "FAKE_KEY")
        self.assertIn("<<<FILE:", seen["system_prompt"])


class ShellRegressionTests(unittest.TestCase):
    def test_monitor_reads_preferences_and_disabled_exits_before_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "empty.env").touch()
            preferences = root / "monitor_subscribers.json"
            script = (ROOT / "monitor.sh").read_text().split('# Должен быть настроен хотя бы один канал')[0]
            script += '\nprintf "PREFS:%s:%s:%s:%s\\n" "$DISK_WARN" "$RAM_WARN" "$CPU_WARN" "$GPU_TEMP_WARN"\n'
            env = dict(os.environ, BOT_ENV_FILE=str(root / "empty.env"), BOT_DATA_DIR=tmp,
                       OWNER_ID="1", MONITOR_STATE_DIR=str(root / "state"))
            preferences.write_text(json.dumps({"1": {"enabled": True, "disk_warn": 70, "ram_warn": 75, "cpu_warn": 80, "gpu_temp_warn": 85}}))
            # BASH_SOURCE сохраняет путь реального скрипта через source /dev/stdin:
            # здесь подставляем только SCRIPT_DIR, код загрузки настроек настоящий.
            script = script.replace('SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"', f'SCRIPT_DIR="{ROOT}"')
            result = subprocess.run(['bash', '-c', script], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PREFS:70:75:80:85", result.stdout)
            preferences.write_text(json.dumps({"1": {"enabled": False}}))
            result = subprocess.run(['bash', '-c', script], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("PREFS:", result.stdout)

    def test_curl_secrets_are_delivered_through_descriptors_not_argv(self):
        source = (ROOT / "monitor.sh").read_text()
        functions = source[source.index('html_escape()'):source.index('# Антиспам:')]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            curl = root / 'curl'
            curl.write_text('#!/usr/bin/python3\nimport sys,json,os\na=sys.argv[1:]; c=[]\nfor i,x in enumerate(a):\n if x=="--config": c.append(open(a[i+1]).read())\nwith open(os.environ["CAPTURE"],"a") as f: f.write(json.dumps({"argv":a,"configs":c})+"\\n")\n')
            curl.chmod(0o755)
            env = dict(os.environ, PATH=tmp+':'+os.environ['PATH'], CAPTURE=str(root/'captured'),
                       BOT_TOKEN='FAKE-TG-SECRET', OWNER_ID='1', TELEGRAM_PROXY='http://user:FAKE-PROXY-SECRET@localhost:1234',
                       NTFY_TOKEN='FAKE-NTFY-SECRET',
                       NTFY_URL='http://ntfy.invalid', NTFY_TOPIC='test', WEBHOOK_URL='http://webhook.invalid/?key=FAKE-WEBHOOK-SECRET',
                       ALERT_EMAIL='test@example.invalid', SMTP_HOST='smtp.invalid', SMTP_PORT='465',
                       SMTP_USER='test', SMTP_PASS='FAKE-SMTP-SECRET')
            result = subprocess.run(['bash','-c',functions+'\nnotify probe\n'], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = [json.loads(line) for line in (root/'captured').read_text().splitlines()]
            self.assertEqual(len(calls),4)
            argv = str([call['argv'] for call in calls])
            configs = str([call['configs'] for call in calls])
            for secret in ('FAKE-TG-SECRET', 'FAKE-PROXY-SECRET', 'FAKE-NTFY-SECRET',
                           'FAKE-SMTP-SECRET', 'FAKE-WEBHOOK-SECRET'):
                self.assertNotIn(secret,argv)
                self.assertIn(secret,configs)


if __name__ == '__main__':
    unittest.main()
