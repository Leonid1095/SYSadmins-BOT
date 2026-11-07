from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import collect
import deepen


class DockerCompletedJobs(unittest.TestCase):
    def snapshot(self, code="0", oom="false", service="migrate", state="exited", inspect_ok=True):
        listing = f"example-job-1\t{state}\tExited ({code})\t{service}\n"
        inspected = f"/example-job-1\t{code}\t{oom}\n" if inspect_ok else None
        with patch.object(collect, "_run", side_effect=[listing, inspected]):
            return collect.Collector().docker()

    def test_successful_migration_is_completed(self):
        result = self.snapshot()
        self.assertEqual(result["completed_jobs"], ["example-job-1"])
        self.assertEqual(result["stopped"], [])

    def test_failed_migration_remains_alert(self):
        self.assertEqual(self.snapshot(code="1")["stopped"], ["example-job-1"])

    def test_successful_minio_init_is_completed(self):
        self.assertEqual(self.snapshot(service="minio-init")["completed_jobs"], ["example-job-1"])

    def test_oom_job_remains_alert(self):
        self.assertEqual(self.snapshot(oom="true")["stopped"], ["example-job-1"])

    def test_inspect_failure_remains_alert(self):
        self.assertEqual(self.snapshot(inspect_ok=False)["stopped"], ["example-job-1"])

    def test_stopped_regular_service_remains_alert(self):
        self.assertEqual(self.snapshot(service="api")["stopped"], ["example-job-1"])

    def test_exited_health_is_not_current_unhealthy(self):
        with patch.object(collect, "_run", return_value="room\texited\tExited (143) (unhealthy)\troom\n"):
            result = collect.Collector().docker()
        self.assertEqual(result["unhealthy"], [])
        self.assertEqual(result["stopped"], ["room"])


class NginxVhostContext(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.sites = self.base / "sites"
        self.logs = self.base / "logs"
        self.sites.mkdir()
        self.logs.mkdir()
        self.patches = [patch.object(deepen, "NGINX_SITES_DIR", str(self.sites)),
                        patch.object(deepen, "NGINX_LOG_DIR", str(self.logs))]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def test_actual_config_and_dedicated_log_are_collected(self):
        (self.sites / "different-name.conf").write_text(
            "server {\n server_name example.test;\n proxy_pass http://127.0.0.1:3003;\n"
            f" error_log {self.logs}/app.log;\n"
            " proxy_set_header Authorization secret-value;\n}\n")
        (self.logs / "app.log").write_text(
            'error, server: example.test, request: "GET /?key=secret-key HTTP/1.1"\n')
        (self.logs / "error.log").write_text("error, server: other.test, wrong-backend\n")
        result = deepen._http_context("https://example.test")
        text = "\n".join(result.values())
        self.assertIn("127.0.0.1:3003", text)
        self.assertIn("different-name.conf", text)
        self.assertIn("server: example.test", text)
        self.assertNotIn("secret-value", text)
        self.assertNotIn("secret-key", text)
        self.assertNotIn("wrong-backend", text)

    def test_shared_log_is_filtered_by_exact_host(self):
        (self.logs / "error.log").write_text(
            "error, server: other.test, other-failure\n"
            "error, server: example.test.evil, false-match\n"
            "error, server: example.test, correct-failure\n")
        text = "\n".join(deepen._http_context("https://example.test").values())
        self.assertIn("correct-failure", text)
        self.assertNotIn("other-failure", text)
        self.assertNotIn("false-match", text)

    def test_log_outside_nginx_directory_is_not_read(self):
        secret = self.base / "secret"
        secret.write_text("server: example.test, private-value\n")
        (self.sites / "site").write_text(
            f"server_name example.test;\nerror_log {secret};\n")
        (self.logs / "error.log").write_text("")
        text = "\n".join(deepen._http_context("https://example.test").values())
        self.assertNotIn("private-value", text)

    def test_invalid_host_is_rejected(self):
        self.assertEqual(deepen._http_context("https://[invalid"), {})

    def test_canonical_redirect_in_same_config_has_relevant_errors(self):
        (self.sites / "app.conf").write_text(
            "server_name old.test;\nreturn 301 https://new.test$request_uri;\n"
            f"server_name new.test;\nerror_log {self.logs}/app.log;\n")
        (self.logs / "app.log").write_text("error, server: new.test, backend-refused\n")
        text = "\n".join(deepen._http_context("https://old.test").values())
        self.assertIn("return 301 https://new.test", text)
        self.assertIn("backend-refused", text)


if __name__ == "__main__":
    unittest.main()
