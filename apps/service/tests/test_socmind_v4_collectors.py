"""Offline regression tests for SOCMind AI (initial baseline 02a8b42).

From a trusted SOCMind project root:
    python3 /path/to/test_socmind_v4_collectors.py -v

Run in a dedicated test process. Temporary files, synthetic events, no real
system logs, no tokens or network. The test uses the repository's Python
collectors and mocks their transport and platform-specific event source.
A failure identifies a missing behavior. This is not a PG16/browser test.
If a future collector introduces an explicit opt-in flag, adjust the test
configuration to match the documented flag. Keep production opt-in defaults.
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

COLLECTORS = Path(__file__).resolve().parents[3] / "collector"
if not (COLLECTORS / "socmind_collector.py").is_file():
    COLLECTORS = Path.cwd() / "collector"
if not (COLLECTORS / "socmind_collector.py").is_file():
    raise SystemExit("Run this from the SOCMind repository root.")
sys.path.insert(0, str(COLLECTORS))
import socmind_collector as linux
import windows_collector as windows

ASSET = "00000000-0000-4000-8000-000000000001"
EVENTS = "/api/v1/infra/ingest/endpoint-events"
NOW = datetime.now(timezone.utc).replace(microsecond=0)
WIN_ROWS = [
    {"Id": 4624, "RecordId": 10, "Time": (NOW - timedelta(seconds=30)).isoformat()},
    {"Id": 4625, "RecordId": 11, "Time": NOW.isoformat()},
]


def fail_line(when, pid):
    return (f"{when.isoformat()} lab sshd[{pid}]: Failed password for "
            "invalid user training from 203.0.113.10 port 22 ssh2\n")


class EndToTransport(unittest.TestCase):
    """Test what one iteration hands to HTTP, before any backend processing."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        self.log = work / "auth.log"
        self.log.touch()
        self.calls = []
        env = {
            "SOCMIND_API_URL": "https://offline.invalid",
            "SOCMIND_COLLECTOR_TOKEN": "synthetic-local-placeholder",
            "SOCMIND_ASSET_ID": ASSET,
            "SOCMIND_BUFFER_PATH": str(work / "buffer.jsonl"),
            "SOCMIND_AUTH_CHECKPOINT_PATH": str(work / "checkpoint.json"),
            "SOCMIND_AUTH_LOG_PATH": str(self.log),
            "SOCMIND_WINDOWS_SECURITY_EVENTS": "true",
            "SOCMIND_ENABLE_DOCKER": "false",
        }
        for obj in (
            patch.dict(os.environ, env, clear=True),
            patch.object(sys, "argv", ["test-collector", "--once"]),
            patch.object(linux, "build_vm_metrics", return_value=[]),
            patch.object(windows, "collect_windows_metrics", return_value=[]),
            patch.object(linux, "_post_with_retry", side_effect=self.record),
            patch.object(windows, "_post_with_retry", side_effect=self.record),
            patch.object(windows, "_ps_json", return_value=WIN_ROWS),
            patch("socket.socket.connect", side_effect=AssertionError("network disabled")),
            patch("subprocess.run", side_effect=AssertionError("real event access disabled")),
        ):
            obj.start()
            self.addCleanup(obj.stop)

    def record(self, base, token, endpoint, payload, **kwargs):
        self.calls.append((endpoint, payload))
        return True

    def events(self):
        return [row for endpoint, payload in self.calls if endpoint == EVENTS
                for row in payload["events"]]

    def test_windows_parser_control(self):
        parsed = windows.collect_windows_logon_events(ASSET)
        self.assertCountEqual([e["event_type"] for e in parsed],
                              ["win_logon_success", "win_logon_failure"])

    def test_windows_loop_sends_both_events(self):
        self.assertEqual(windows.main(), 0)
        self.assertIn("/api/v1/infra/collectors/heartbeat", [ep for ep, _ in self.calls])
        self.assertCountEqual([e["event_type"] for e in self.events()],
                              ["win_logon_success", "win_logon_failure"],
                              "No Windows Security logon delivery through main()")

    def test_linux_backlog_preserves_individual_source_times(self):
        # Start with an empty file so a tail-only first startup also works.
        self.assertEqual(linux.main(), 0)
        times = [NOW - timedelta(minutes=n) for n in (41, 31, 21, 11, 1)]
        self.log.write_text("".join(fail_line(t, i) for i, t in enumerate(times)))
        self.assertEqual(linux.main(), 0)
        observed = [datetime.fromisoformat(e["recorded_at"].replace("Z", "+00:00"))
                    for e in self.events()]
        self.assertEqual(len(observed), 5)
        self.assertEqual(observed, times,
                         f"40 min of records became {len(set(observed))} distinct event times")

    def test_linux_checkpoint_does_not_resend_unchanged_log(self):
        linux.main()
        self.log.write_text(fail_line(NOW, 7))
        linux.main()
        linux.main()
        self.assertEqual(len(self.events()), 1)

    def test_linux_replaced_log_larger_than_old_file(self):
        linux.main()
        self.log.write_text(fail_line(NOW, 1))
        linux.main()
        self.assertEqual(len(self.events()), 1)
        self.log.rename(self.log.with_suffix(".old"))
        self.log.write_text(fail_line(NOW, 2) + fail_line(NOW, 3))
        linux.main()
        self.assertEqual(len({e["idempotency_key"] for e in self.events()}), 3,
                         "The first entry after rotation was skipped")


if __name__ == "__main__":
    unittest.main()
