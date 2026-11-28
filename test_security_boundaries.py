"""Security regressions: untrusted bytes/files never gain worker privileges."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'watchdog'))
import agent_auth  # noqa: E402
import ai  # noqa: E402
import analyst  # noqa: E402
import bot  # noqa: E402
import catalog  # noqa: E402
import collect  # noqa: E402
import converse  # noqa: E402
import incidents  # noqa: E402
import notify  # noqa: E402
import safe_files  # noqa: E402
import sandbox  # noqa: E402


class FilesystemBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.incidents = self.root / 'incidents'
        self.incident = self.incidents / '20261107T120000Z'
        self.incident.mkdir(parents=True)
        self.ask = self.root / 'ask'
        self.ask.mkdir()
        for name, value in [('ASK_DIR', self.ask), ('INCIDENTS_DIR', self.incidents)]:
            p = patch.object(converse, name, str(value))
            p.start()
            self.addCleanup(p.stop)

    def test_response_symlink_is_replaced_without_writing_target(self):
        token = converse.submit(str(self.incident), 'почему?')
        victim = self.root / 'victim'
        victim.write_text('unchanged')
        (self.ask / f'{token}.response').symlink_to(victim)
        with patch.object(converse, 'ask', return_value='answer'):
            self.assertEqual(converse.serve(), 1)
        self.assertEqual(victim.read_text(), 'unchanged')
        self.assertFalse((self.ask / f'{token}.response').is_symlink())
        self.assertEqual(converse.collect(token), 'answer')

    def test_request_symlink_and_fifo_never_reach_model_or_block(self):
        victim = self.root / 'outside.json'
        victim.write_text(json.dumps({'incident': self.incident.name, 'question': 'secret'}))
        (self.ask / ('a' * 16 + '.request')).symlink_to(victim)
        os.mkfifo(self.ask / ('b' * 16 + '.request'))
        with patch.object(converse, 'ask') as model:
            self.assertEqual(converse.serve(), 2)
            model.assert_not_called()
        self.assertTrue(victim.exists())

    def test_invalid_request_names_are_consumed_without_path_activation_loop(self):
        (self.ask / 'invalid.request').write_text('{}')
        self.assertEqual(converse.serve(), 0)
        self.assertEqual(list(self.ask.iterdir()), [])

    def test_non_object_and_oversized_requests_are_rejected(self):
        for token, content in [('a'*16, '[]'), ('b'*16, ' ' * 20000)]:
            (self.ask / f'{token}.request').write_text(content)
        with patch.object(converse, 'ask') as model:
            self.assertEqual(converse.serve(), 2)
            model.assert_not_called()

    def test_incident_symlink_and_trailing_newline_id_rejected(self):
        link = self.incidents / '20261107T130000Z'
        link.symlink_to(self.root, target_is_directory=True)
        for value in (link.name, self.incident.name + '\n', [], None):
            with self.subTest(value=value), self.assertRaises(converse.AskError):
                converse._incident_dir(value)

    def test_unsupported_question_type_is_rejected(self):
        for value in ({}, [], 42, None):
            with self.assertRaises(converse.AskError):
                converse._validate(str(self.incident), value)

    def test_old_lock_timestamp_does_not_evict_active_worker(self):
        with converse._Lock(str(self.incident)):
            os.utime(self.incident / '.ask.lock', (0, 0))
            with self.assertRaises(converse.AskError):
                with converse._Lock(str(self.incident)):
                    pass
        with converse._Lock(str(self.incident)):
            pass

    def test_missing_lock_permissions_fail_closed(self):
        with patch.object(converse.os, 'open', side_effect=PermissionError):
            with self.assertRaises(converse.AskError):
                with converse._Lock(str(self.incident)):
                    pass

    def test_quota_write_failure_and_corruption_stop_ai(self):
        with patch.object(safe_files, 'atomic_json', side_effect=PermissionError):
            with self.assertRaises(converse.AskError):
                converse._check_and_bump_daily_quota(str(self.incident))
        Path(converse._day_counter_path(str(self.incident))).write_text('[]')
        with self.assertRaises(converse.AskError):
            converse._check_and_bump_daily_quota(str(self.incident))

    def test_incident_dirs_cannot_replace_files_but_choices_are_appendable(self):
        with patch.object(analyst, 'INCIDENTS_DIR', str(self.incidents)):
            path = Path(analyst.new_incident_dir())
        self.assertEqual(path.stat().st_mode & 0o7777, 0o2750)
        self.assertEqual((path / 'choices.jsonl').stat().st_mode & 0o777, 0o660)
        with patch.object(incidents, 'INCIDENTS_DIR', str(self.incidents)):
            incidents.record_choice(path.name, {'choice': 'nothing'})
        self.assertIn('nothing', (path / 'choices.jsonl').read_text())

    def test_bundle_rejects_symlinks_and_special_files(self):
        victim = self.root / 'secret'
        victim.write_text('SHOULD NEVER LEAVE')
        (self.incident / 'facts.json').symlink_to(victim)
        context = self.incident / 'context'
        context.mkdir()
        (context / 'linked.txt').symlink_to(victim)
        os.mkfifo(context / 'fifo.txt')
        self.assertNotIn('SHOULD NEVER LEAVE', ai.bundle_incident(str(self.incident)))

    def test_bundle_rejects_linked_context_directory(self):
        (self.root / 'secret.txt').write_text('SHOULD NEVER LEAVE')
        (self.incident / 'context').symlink_to(self.root, target_is_directory=True)
        self.assertNotIn('SHOULD NEVER LEAVE', ai.bundle_incident(str(self.incident)))

    def test_large_context_is_truncated_instead_of_dropping_facts(self):
        (self.incident / 'facts.json').write_text('useful-prefix ' + 'x' * 30000)
        data = ai.bundle_incident(str(self.incident))
        self.assertIn('useful-prefix', data)
        self.assertLess(len(data), 25000)
        self.assertIn('обрезан', data)


class ModelBoundary(unittest.TestCase):
    def test_all_model_providers_receive_inline_access_without_tools(self):
        self.assertEqual(sandbox.ALLOWED_TOOLS, [])
        for provider in ('anthropic', 'minimax', 'openai'):
            self.assertIn('Инструментов у тебя нет', sandbox.access_text(provider))
        for tool in ('Read', 'Grep', 'Glob', 'Bash', 'Agent'):
            self.assertIn(tool, sandbox.DISALLOWED_TOOLS)

    def test_sdk_receives_no_tools_and_only_scrubbed_inline_files(self):
        seen = {}
        async def fake_query(prompt, options):
            seen.update(prompt=prompt, options=options)
            if False:
                yield None
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'facts.json').write_text('{"api_key": "short-credential"}')
            options = sandbox.options(tmp, 'facts {access}', 1)
            with patch('claude_agent_sdk.query', fake_query):
                asyncio.run(ai._anthropic({'model': 'test'}, 'why?', options))
        self.assertEqual(seen['options'].tools, [])
        self.assertEqual(seen['options'].allowed_tools, [])
        self.assertEqual(seen['options'].setting_sources, [])
        self.assertEqual(seen['options'].mcp_servers, {})
        self.assertTrue(seen['options'].strict_mcp_config)
        self.assertIn('<<<FILE:facts.json>>>', seen['prompt'])
        self.assertNotIn('short-credential', seen['prompt'])

    def test_short_json_secrets_raw_tokens_and_url_passwords_are_scrubbed(self):
        for text, secret in [('{"secret_key": "abc-def"}', 'abc-def'),
                             ('password: short-pass', 'short-pass'),
                             ('https://user:password@host.test', 'user:password'),
                             ('123456789:abcdefghijklmnopqrstuv', 'abcdefghijklmnopqrstuv'),
                             ('Authorization: Bearer my-secret', 'my-secret')]:
            with self.subTest(text=text):
                self.assertNotIn(secret, ai.scrub(text))

    def test_question_chain_has_global_timeout(self):
        async def slow(**kwargs):
            await asyncio.sleep(10)
        with patch.object(converse, 'ANSWER_TIMEOUT', .01), patch.object(converse, 'ai_run', slow):
            with self.assertRaises(asyncio.TimeoutError):
                asyncio.run(converse._run('/tmp', 'why'))


class AuthenticationBoundary(unittest.TestCase):
    def test_non_ascii_and_wrong_length_signatures_rejected_not_crashed(self):
        for signature in ('а'*64, '0'*63, '0'*65, 'Z'*64):
            headers = agent_auth.build_headers('fake', 'GET', '/status')
            headers[agent_auth.SIGNATURE_HEADER] = signature
            self.assertFalse(agent_auth.verify('fake', 'GET', '/status', headers, agent_auth.NonceCache())[0])

    def test_parallel_nonce_can_be_consumed_only_once(self):
        cache = agent_auth.NonceCache()
        with ThreadPoolExecutor(max_workers=16) as pool:
            answers = list(pool.map(lambda _: cache.check_and_store('a'*32), range(100)))
        self.assertEqual(sum(answers), 1)

    def test_full_cache_never_reopens_unexpired_replay(self):
        cache = agent_auth.NonceCache()
        cache.MAX_ENTRIES = 2
        self.assertTrue(cache.check_and_store('old', now=1000))
        self.assertTrue(cache.check_and_store('new', now=1001))
        self.assertFalse(cache.check_and_store('third', now=1002))
        self.assertFalse(cache.check_and_store('old', now=1002))
        self.assertTrue(cache.check_and_store('third', now=1500))

    def test_owner_in_group_is_blocked(self):
        update = SimpleNamespace(effective_user=SimpleNamespace(id=1),
                                 effective_chat=SimpleNamespace(type='group', id=-123))
        with patch.object(bot.config, 'OWNER_ID', '1'):
            with self.assertRaises(bot.ApplicationHandlerStop):
                asyncio.run(bot.owner_only(update, None))

    def test_network_security_unit_templates_and_timer_cannot_be_restarted(self):
        for unit in ('ssh@session.service', 'sshd@session.service', 'systemd-networkd.timer', 'ufw.service', 'networking.service'):
            with self.subTest(unit=unit), self.assertRaises(catalog.RemedyError):
                catalog.resolve('restart_unit', unit)
        with self.assertRaises(catalog.RemedyError):
            catalog.resolve('restart_unit', 'app.service\n')


class NetworkBoundary(unittest.TestCase):
    def test_saved_address_cannot_redirect_probe_to_local_metadata_or_credentials(self):
        for value in ('127.0.0.1', '169.254.169.254', '10.0.0.1', '203.0.113.1', 'x@127.0.0.1', '8.8.8.8/path', '::1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                agent_auth.status_url(value)

    def test_invalid_metrics_never_reach_detectors(self):
        base = {'cpu': 10, 'disk': {'percent': 10}, 'memory': {'percent': 10}}
        for data in ([], {}, dict(base, cpu=float('nan')), dict(base, cpu=True),
                     dict(base, cpu=101), dict(base, disk=[]), dict(base, gpu={'temp':'x'})):
            with self.subTest(data=data), self.assertRaises(ValueError):
                agent_auth.validate_status(data)
        self.assertEqual(agent_auth.validate_status(base), base)

    def test_redirects_are_rejected_by_collector(self):
        handler = collect._NoAgentRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, '', {}, 'http://127.0.0.1'))

    def test_manual_probe_bounds_body_and_closes_connection_on_rejection(self):
        response = MagicMock(status_code=200)
        response.iter_content.return_value = [b'x' * 65537]
        with patch.object(bot.requests, 'get', return_value=response):
            with self.assertRaises(ValueError):
                bot._get_agent_response('http://example.test', {})
        response.close.assert_called_once()

    def test_manual_probe_disables_redirects_and_explains_bad_json(self):
        response = MagicMock(status_code=200)
        response.json.return_value = []
        with patch.object(bot.requests, 'get', return_value=response) as get:
            answer = asyncio.run(bot.fetch_server_status('test', {'server_ip':'8.8.8.8', 'secret_key':'fake'}, '1'))
        self.assertFalse(get.call_args.kwargs['allow_redirects'])
        self.assertIn('некорректные метрики', answer)


class DeliveryBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        p = patch.object(notify, 'PENDING_DIR', str(self.root / 'pending'))
        p.start()
        self.addCleanup(p.stop)
        self.incident = self.root / '20261107T120000Z'
        self.incident.mkdir()
        self.result = {'analysed':True, 'incident':self.incident.name,
                       'incident_dir':str(self.incident), 'events':[],
                       'verdict':{'severity':'warn', 'headline':'problem', 'explanation':'details',
                                  'options':[{'action':'nothing','label':'OK'}]}}

    def run_notify(self, result, response):
        with patch.object(notify.sys, 'stdin', io.StringIO(json.dumps(result))), \
             patch.object(notify.sys, 'stdout', io.StringIO()), \
             patch.object(notify.sys, 'stderr', io.StringIO()), \
             patch.object(notify.alert_settings, 'load', return_value={'enabled':True}), \
             patch.object(notify, 'api_call', return_value=response):
            return notify.main()

    def test_failed_delivery_retries_next_tick_without_new_event(self):
        self.assertEqual(self.run_notify(self.result, {'ok':False,'description':'offline'}), 1)
        self.assertTrue(list((self.root / 'pending').glob('*.json')))
        self.assertEqual(self.run_notify({'analysed':False}, {'ok':True,'result':{'message_id':12}}), 0)
        self.assertEqual(list((self.root / 'pending').glob('*.json')), [])
        self.assertEqual(json.loads((self.incident / 'message.json').read_text())['message_id'], 12)

    def test_oversized_alert_keeps_id_and_valid_telegram_size(self):
        self.result['verdict']['explanation'] = '<>&😃'*4000
        text = notify._message_text(self.result)
        self.assertLessEqual(len(text.encode('utf-16-le'))//2, 16000)
        import html
        import re
        visible = html.unescape(re.sub('<[^>]+>', '', text))
        self.assertLess(len(visible.encode('utf-16-le'))//2, 4096)
        self.assertIn(self.incident.name, text)



class RuntimeAndInstallBoundary(unittest.TestCase):
    def test_provider_timeout_and_empty_answer_fall_back(self):
        async def slow(*args):
            await asyncio.sleep(10)
        async def empty(*args):
            return '', {}
        async def good(*args):
            return 'ok', {}
        for primary in (slow, empty):
            with tempfile.TemporaryDirectory() as tmp:
                options = sandbox.options(tmp, '{access}', 1)
                options.provider = 'minimax'
                specs = [{'provider':'minimax','model':'primary'},
                         {'provider':'anthropic','model':'backup'}]
                with patch.object(ai, 'AI_TOTAL_TIMEOUT', .1), \
                     patch.object(ai, 'HEALTH_FILE', str(Path(tmp, 'health.json'))), \
                     patch.object(ai.ai_config, 'chain', return_value=specs), \
                     patch.dict(ai.PROVIDERS, {'minimax':primary,'anthropic':good}):
                    answer, meta = asyncio.run(ai.run('why', options))
                self.assertEqual(answer, 'ok')
                self.assertEqual(meta['provider'], 'anthropic')

    def test_unrecorded_critical_upgrade_is_downgraded(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(analyst, 'STATE_DIR', tmp), \
             patch.object(safe_files, 'atomic_json', side_effect=PermissionError):
            result = analyst.choose_model([{'severity':'crit'}])
        self.assertFalse(result['upgraded'])
        self.assertEqual(result['tier'], 'normal')

    def test_flask_rejects_bad_hmac_without_collecting_metrics(self):
        import agent
        with patch.object(agent, 'SECRET_KEY', 'fake'), \
             patch.object(agent, 'get_cpu_usage') as cpu:
            response = agent.app.test_client().get('/status', headers={
                agent_auth.TIMESTAMP_HEADER:str(int(__import__('time').time())),
                agent_auth.NONCE_HEADER:'a'*32,
                agent_auth.SIGNATURE_HEADER:'é'*64})
        self.assertEqual(response.status_code, 403)
        cpu.assert_not_called()

    def test_real_http_redirect_is_never_followed(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        seen = []
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(302)
                self.send_header('Location', '/sensitive')
                self.end_headers()
            def log_message(self, *args):
                pass
        server = HTTPServer(('127.0.0.1', 0), Redirect)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f'http://127.0.0.1:{server.server_port}/status'
            with patch.object(agent_auth, 'status_url', return_value=url), \
                 patch.dict(os.environ, {'NO_PROXY':'*', 'HTTPS_PROXY':'', 'https_proxy':''}):
                remote = collect.Collector()._probe_agent('8.8.8.8', 'fake')
                text = asyncio.run(bot.fetch_server_status('test', {'server_ip':'8.8.8.8','secret_key':'fake'}, '1'))
            self.assertFalse(remote['reachable'])
            self.assertIn('302', text)
            self.assertEqual(seen, ['/status', '/status'])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_unsafe_or_missing_install_arguments_fail_before_install(self):
        import subprocess
        for name, args in [('install.sh',['--key','fake-secret']),
                           ('install.sh',['--key-file']),
                           ('install-monitor.sh',['--ntfy-token-file']),
                           ('install-monitor.sh',['--dir','/tmp/unsafe;command'])]:
            proc = subprocess.run(['bash', str(ROOT/name), *args],
                                  env=dict(os.environ, TELEGRAM_TOKEN='fake', OWNER_ID='1'),
                                  capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn('fake-secret', proc.stdout + proc.stderr)

    def test_monitor_installer_quotes_values_without_executing_them(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / 'executed'
            text = (ROOT/'install-monitor.sh').read_text()
            start = text.index('# monitor.local.conf (создаём')
            block = text[start:text.index('# cron (root,', start)]
            proc = subprocess.run(['bash','-c', block + '\nsource "$INSTALL_DIR/monitor.local.conf"'],
                env=dict(os.environ, INSTALL_DIR=tmp, NTFY_URL='https://example.test',
                         NTFY_TOPIC='test', NTFY_TOKEN='$(touch '+str(marker)+')'),
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(marker.exists())

    def test_monitor_retries_saved_message_after_all_channels_fail(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            curl = root / 'curl'
            curl.write_text('#!/bin/sh\n[ ! -e "$FAIL_FLAG" ]\n')
            curl.chmod(0o755)
            pending = root / 'notification.pending'
            pending.write_text('test message')
            flag = root / 'fail'
            flag.touch()
            text = (ROOT/'monitor.sh').read_text()
            start = text.index('# Значения для curl config')
            code = text[start:text.index('# --- Разделение ролей со сторожем',start)]
            code += "\ndeliver_pending"
            env = dict(os.environ, PATH=tmp+':'+os.environ['PATH'], FAIL_FLAG=str(flag),
                       STATE_DIR=tmp, BOT_TOKEN='fake', OWNER_ID='1', NTFY_URL='',
                       WEBHOOK_URL='', ALERT_EMAIL='')
            result = subprocess.run(['bash','-c',code], env=env, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(pending.exists())
            flag.unlink()
            result = subprocess.run(['bash','-c',code], env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(pending.exists())


if __name__ == '__main__':
    unittest.main()
