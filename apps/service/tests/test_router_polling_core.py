"""Offline transport tests. No real router credentials or network requests."""
import importlib.util
import json
import ssl
import tempfile
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "collector/router_collector.py").exists():
    ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("router_collector", ROOT / "collector/router_collector.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)


class Adapter:
    def read_snapshot(self):
        return {"cpu_percent": 12, "wan_up": False, "wan_rx_bytes": 0,
                "password": "fixture-secret", "radios": {"5g": {"enabled": True, "psk": "fixture-secret"}},
                "devices": [{"mac_address": "aa:bb:cc:dd:ee:ff", "password": "fixture-secret"}]}


class PollingTests(unittest.TestCase):
    def test_normalize(self):
        snapshot = rc.normalize_snapshot(Adapter().read_snapshot())
        self.assertIs(snapshot["wan_up"], False)
        self.assertEqual(snapshot["wan_rx_bytes"], 0)
        self.assertNotIn("fixture-secret", json.dumps(snapshot))
        self.assertTrue(snapshot["capabilities"]["router_auth_session"])
        self.assertIsNone(rc.compute_delta_kbps(9000, 100, 10))

    def test_empty_read_not_authenticated(self):
        with self.assertRaises(rc.SnapshotError):
            rc.normalize_snapshot({"password": "fixture-secret", "cpu_percent": -1})

    def test_https_required(self):
        with self.assertRaises(ValueError):
            rc.validate_https("http://router.invalid/read")
        with self.assertRaises(ValueError):
            rc.validate_https("https://user:password@router.invalid/read")

    def test_queue_persists_and_retries(self):
        with tempfile.TemporaryDirectory() as d:
            queue = rc.OfflineQueue(Path(d) / "queue.json", 2)
            calls = []
            def handler(request):
                calls.append(json.loads(request.content))
                self.assertEqual(request.url.path, "/api/v1/infra/ingest/router")
                return httpx.Response(503 if len(calls) == 1 else 200)
            collector = rc.RouterCollector(api_url="https://test.invalid", collector_token="smc_fixture",
                asset_id="fixture", adapter=Adapter(), queue=queue, transport=httpx.MockTransport(handler))
            try:
                self.assertFalse(collector.poll_once())
                self.assertEqual(len(queue.items), 1)
                reloaded = rc.OfflineQueue(queue.path, 2)
                self.assertEqual(reloaded.items, queue.items)
                self.assertTrue(collector.flush())
                self.assertEqual(calls[0], calls[1])
                self.assertEqual(queue.items, [])
            finally:
                collector.client.close()

    def test_auth_revocation_no_ack(self):
        with tempfile.TemporaryDirectory() as d:
            q = rc.OfflineQueue(Path(d) / "queue.json")
            c = rc.RouterCollector(api_url="https://test.invalid", collector_token="smc_fixture",
                asset_id="fixture", adapter=Adapter(), queue=q,
                transport=httpx.MockTransport(lambda _: httpx.Response(403)))
            try:
                self.assertFalse(c.poll_once())
                self.assertEqual(len(q.items), 1)
            finally:
                c.client.close()

    def test_json_session_marker_and_redirect(self):
        ca = ssl.get_default_verify_paths().cafile
        if not ca:
            self.skipTest("No system CA")
        for status, body in [(302, {}), (200, {"status": "login"})]:
            a = rc.VerifiedJsonAdapter("https://router.invalid/verified-status", ca,
                httpx.BasicAuth("fixture", "fixture"), "status", "authenticated",
                transport=httpx.MockTransport(lambda _: httpx.Response(status, json=body)))
            try:
                with self.assertRaises(rc.RouterSessionExpiredError):
                    a.read_snapshot()
            finally:
                a.close()


if __name__ == "__main__":
    unittest.main()
