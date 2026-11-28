#!/usr/bin/env python3
"""Check patched offsite scripts without Docker, credentials, or network access."""

import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import textwrap
import unittest
from datetime import datetime, timezone
from tempfile import TemporaryDirectory
from unittest.mock import patch


def load_transfer(path):
    spec = importlib.util.spec_from_file_location("offsite_release", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BackupModes(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.spool = self.root / "spool"
        self.log = self.root / "backup.log"
        self.stub = self.root / "transfer.py"
        self.script = self.root / "backup.sh"
        self.tag = datetime.now(timezone.utc).strftime("offsite-%Y%m%dT010000Z")

        source = (SCRIPTS / "offsite-backup.sh").read_text()
        preamble, staging = source.split('\n[ -f "$ENV_FILE" ]', 1)
        _, suffix = staging.split('\nsnapshot="$SPOOL/', 1)
        preamble = preamble.replace("findmnt -rn -M /mnt/hdd -t ext4", "true")
        settings = {"LOG": self.log, "SPOOL": self.spool, "TRANSFER": self.stub}
        lines = []
        for line in preamble.splitlines():
            key = line.partition("=")[0]
            if key in settings:
                line = f"{key}={shlex.quote(str(settings[key]))}"
            lines.append(line)
        fixture_stage = f'''
log "build"
STAGE=$(mktemp -d "$SPOOL/.plain.XXXXXX")
PARTS=$(mktemp -d "$SPOOL/.parts.XXXXXX")
snapshot="$SPOOL/{self.tag}"
'''
        self.script.write_text("\n".join(lines) + fixture_stage + suffix.partition("\n")[2])

        self.stub.write_text(textwrap.dedent(f'''\
            import sys
            from pathlib import Path
            import runpy
            transfer = runpy.run_path({str(SCRIPTS / 'offsite-release.py')!r})
            if sys.argv[1] == "--last-verified":
                result = transfer["verified_receipt"](Path(sys.argv[2]))
                if result:
                    print(result["snapshot"])
            else:
                snapshot = Path(sys.argv[1])
                if (snapshot.parent / "fail").exists():
                    sys.exit("simulated unavailable transport")
                stamp = transfer["snapshot_timestamp"](snapshot.name)
                transfer["write_receipt"](snapshot.parent, {{
                    "snapshot": snapshot.name, "snapshot_at": stamp.isoformat(),
                    "verified_at": stamp.isoformat(), "release_id": 1,
                    "sha256sums": "a" * 64, "parts": 1,
                }})
        '''))

    def run_job(self, *flags, status=0):
        proc = subprocess.run(["bash", self.script, *flags], capture_output=True, text=True)
        self.assertEqual(proc.returncode, status, proc.stderr)

    def test_scheduled_publishes_fresh_snapshot_and_deduplicates(self):
        self.spool.mkdir()
        (self.spool / "last-success.json").write_text(json.dumps({"snapshot": self.tag}))
        self.run_job("--scheduled")
        self.assertEqual(TRANSFER.verified_receipt(self.spool)["snapshot"], self.tag)
        self.assertFalse((self.spool / self.tag).exists())
        self.run_job("--scheduled")
        self.assertEqual(self.log.read_text().count(" build\n"), 1)

    def test_failed_publication_leaves_snapshot_for_scheduled_retry(self):
        self.spool.mkdir()
        failure = self.spool / "fail"
        failure.touch()
        self.run_job("--scheduled", status=1)
        self.assertIsNone(TRANSFER.verified_receipt(self.spool))
        self.assertTrue((self.spool / self.tag).is_dir())
        failure.unlink()
        self.run_job("--scheduled")
        self.assertFalse((self.spool / self.tag).exists())
        self.assertEqual(TRANSFER.verified_receipt(self.spool)["snapshot"], self.tag)
        self.assertEqual(self.log.read_text().count(" build\n"), 1)

    def test_prepare_only_and_explicit_upload(self):
        self.run_job("--prepare-only")
        self.assertIsNone(TRANSFER.verified_receipt(self.spool))
        self.assertTrue((self.spool / self.tag).is_dir())
        self.run_job("--prepare-only", status=1)
        self.run_job("--send-pending")
        self.assertFalse((self.spool / self.tag).exists())
        self.run_job("--send-pending", status=1)
        self.assertEqual(TRANSFER.verified_receipt(self.spool)["snapshot"], self.tag)


class ReleaseReceipt(unittest.TestCase):
    def test_receipt_is_private_and_never_reverts_to_older_snapshot(self):
        with TemporaryDirectory() as work:
            directory = Path(work)
            receipt = {
                "snapshot": "offsite-20261128T073000Z", "verified_at": "2026-11-28T07:34:00+00:00",
                "release_id": 123, "sha256sums": "a" * 64, "parts": 2,
            }
            TRANSFER.write_receipt(directory, receipt)
            self.assertEqual(TRANSFER.verified_receipt(directory), receipt)
            TRANSFER.write_receipt(directory, receipt | {"snapshot": "offsite-20261127T073000Z"})
            self.assertEqual(TRANSFER.verified_receipt(directory), receipt)
            self.assertEqual((directory / "last-success.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(directory.iterdir()), [directory / "last-success.json"])
            invalid = receipt | {"snapshot_at": "2026-11-28T07:31:00Z"}
            (directory / "last-success.json").write_text(json.dumps(invalid))
            self.assertIsNone(TRANSFER.verified_receipt(directory))

    def test_checks_after_publish_before_issuing_receipt(self):
        tag = "offsite-20261128T073000Z"
        checksums = {"SHA256SUMS": (10, "a" * 64), "slice.tar.gz.gpg.000000": (2, "b" * 64)}
        assets = {
            name: {"state": "uploaded", "size": size, "digest": f"sha256:{digest}"}
            for name, (size, digest) in checksums.items()
        }
        for final_assets in (assets, {}):
            with (
                self.subTest(valid=bool(final_assets)),
                patch.object(TRANSFER, "local_assets", return_value=checksums),
                patch.object(TRANSFER, "repository", return_value=("private/pinned", "main")),
                patch.object(TRANSFER, "release_for", return_value={"id": 123, "draft": True}),
                patch.object(TRANSFER, "upload"),
                patch.object(TRANSFER, "github") as github,
                patch.object(TRANSFER, "api", return_value={"draft": False, "tag_name": tag}),
                patch.object(TRANSFER, "remote_assets", side_effect=(assets, final_assets)) as remote,
            ):
                if final_assets:
                    receipt = TRANSFER.publish(Path(tag))
                    self.assertEqual(receipt["snapshot_at"], "2026-11-28T07:30:00+00:00")
                    self.assertEqual(receipt["parts"], 1)
                else:
                    with self.assertRaisesRegex(ValueError, "remote inventory"):
                        TRANSFER.publish(Path(tag))
                self.assertEqual(remote.call_count, 2)
                github.assert_called_once()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 verify.py <directory-with-patched-offsite-scripts>")
    SCRIPTS = Path(sys.argv.pop()).resolve()
    TRANSFER = load_transfer(SCRIPTS / "offsite-release.py")
    unittest.main()
