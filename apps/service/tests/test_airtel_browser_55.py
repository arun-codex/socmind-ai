"""Offline candidate adapter tests. No real credentials or network writes."""
import json
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from airtel_browser_poll import AirtelBrowserAdapter, IDS, WAN_URL, is_wan_frame, prove_protected
from router_collector import OfflineQueue, RouterCollector, RouterSessionExpiredError, SnapshotError


def fields(seconds, rx=1000, tx=2000):
    return {"Connect_Interface_0": "PPPoE", "If_Conn_Uptime_0": f"0:0:0:{seconds}",
            "RecvBytes_counts_0": str(rx), "SendBytes_count_0": str(tx),
            "RecvPackets_counts_0": "1", "SendPackets_count_0": "2",
            "RecvErrs_counts_0": "0", "SendErrs_count_0": "0"}


class Frame:
    url = WAN_URL
    def __init__(self):
        self.data = fields(10)
    def evaluate(self, script, ids):
        assert ids == list(IDS)
        return self.data


class Page:
    def __init__(self):
        self.frame = Frame()
        self.frames = [self.frame]


class BrowserAdapterTests(unittest.TestCase):
    def test_protection_gate(self):
        ca = ssl.get_default_verify_paths().cafile
        for code in (401, 403):
            prove_protected(Path(ca), transport=httpx.MockTransport(lambda r: httpx.Response(code)))
        for code in (200, 302, 404, 500):
            with self.assertRaises(SnapshotError):
                prove_protected(Path(ca), transport=httpx.MockTransport(lambda r: httpx.Response(code)))

    def test_exact_origin_and_path(self):
        self.assertTrue(is_wan_frame(WAN_URL))
        self.assertFalse(is_wan_frame(WAN_URL.replace("https:", "http:")))
        self.assertFalse(is_wan_frame(WAN_URL.replace("192.168.1.1", "example.invalid")))
        self.assertFalse(is_wan_frame(WAN_URL + "/unexpected"))

    def test_initial_duplicate_and_refresh(self):
        page = Page()
        a = AirtelBrowserAdapter(page)
        with self.assertRaises(SnapshotError):
            a.read_snapshot()
        with self.assertRaises(SnapshotError):
            a.read_snapshot()
        page.frame.data = fields(20, 1010, 2010)
        self.assertEqual(a.read_snapshot(), {"wan_rx_bytes": 1010, "wan_tx_bytes": 2010})
        page.frame.data = {}
        with self.assertRaises(SnapshotError):
            a.read_snapshot()

    def test_missing_frame_requires_new_baseline(self):
        page = Page()
        a = AirtelBrowserAdapter(page)
        with self.assertRaises(SnapshotError):
            a.read_snapshot()
        page.frames = []
        with self.assertRaises(RouterSessionExpiredError):
            a.read_snapshot()
        page.frames = [page.frame]
        page.frame.data = fields(20)
        with self.assertRaises(SnapshotError):
            a.read_snapshot()

    def test_frozen_and_reset(self):
        page = Page()
        a = AirtelBrowserAdapter(page, expiry_seconds=10)
        with patch("airtel_browser_poll.time.monotonic", side_effect=[0, 11, 12, 13]):
            with self.assertRaises(SnapshotError):
                a.read_snapshot()
            with self.assertRaises(RouterSessionExpiredError):
                a.read_snapshot()
            page.frame.data = fields(1)
            with self.assertRaises(SnapshotError):
                a.read_snapshot()
            page.frame.data = fields(2)
            self.assertEqual(a.read_snapshot()["wan_rx_bytes"], 1000)

    def test_collector_upload_requires_fresh_sample(self):
        page = Page()
        a = AirtelBrowserAdapter(page)
        calls = []
        def handler(r):
            calls.append(json.loads(r.content))
            return httpx.Response(200)
        with tempfile.TemporaryDirectory() as d:
            c = RouterCollector(api_url="https://staging.invalid", collector_token="smc_fixture",
                asset_id="fixture", adapter=a, queue=OfflineQueue(Path(d) / "queue.json"),
                transport=httpx.MockTransport(handler))
            try:
                with self.assertRaises(SnapshotError):
                    c.poll_once()
                self.assertEqual(calls, [])
                page.frame.data = fields(20)
                self.assertTrue(c.poll_once())
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0]["capabilities"]["router_auth_session"])
                self.assertEqual(calls[0]["source"], "router_collector")
                self.assertEqual(calls[0]["wan_rx_bytes"], 1000)
                self.assertNotIn("fields", calls[0])
            finally:
                c.client.close()


if __name__ == "__main__":
    unittest.main()
