"""Offline fixture tests based on verified WAN DOM field identifiers."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from airtel_aap4221zy import WanFrameError, bandwidth_kbps, parse_wan_fields


def fields(index="0", interface="PPPoE", rx=100000, tx=10000, uptime="0: 1: 0: 0"):
    values = {"Connect_Interface": interface, "If_Conn_Uptime": uptime,
              "RecvBytes_counts": str(rx), "SendBytes_count": str(tx),
              "RecvPackets_counts": "100", "SendPackets_count": "50",
              "RecvErrs_counts": "2", "SendErrs_count": "0"}
    return {f"{key}_{index}": value for key, value in values.items()}


class AirtelWanTests(unittest.TestCase):
    def test_pppoe_not_management(self):
        data = {**fields("0", "IPoE", 999999), **fields("1", "PPPoE")}
        sample = parse_wan_fields(data)
        self.assertEqual(sample.canonical(), {"wan_rx_bytes": 100000, "wan_tx_bytes": 10000})
        self.assertEqual(sample.connection_uptime_seconds, 3600)
        self.assertEqual(sample.rx_errors, 2)
        self.assertEqual(parse_wan_fields(data, "IPoE").rx_bytes, 999999)

    def test_blank_and_partial_refresh(self):
        for data in ({}, {"Connect_Interface_0": "PPPoE"}):
            with self.assertRaises(WanFrameError):
                parse_wan_fields(data)

    def test_bad_counter_and_ambiguous_interface(self):
        for value in ("-1", "1e5", "N/A", str(2**63)):
            data = fields()
            data["RecvBytes_counts_0"] = value
            with self.assertRaises(WanFrameError):
                parse_wan_fields(data)
        with self.assertRaises(WanFrameError):
            parse_wan_fields({**fields("0"), **fields("1")})

    def test_valid_rates_and_reset(self):
        t = datetime.now(timezone.utc)
        first = parse_wan_fields(fields())
        second = parse_wan_fields(fields(rx=112500, tx=12500, uptime="0: 1: 0: 10"))
        self.assertEqual(bandwidth_kbps(first, second, t, t + timedelta(seconds=10)), (10, 2))
        reset = parse_wan_fields(fields(rx=1, tx=1, uptime="0: 0: 0: 2"))
        self.assertIsNone(bandwidth_kbps(first, reset, t, t + timedelta(seconds=10)))
        self.assertIsNone(bandwidth_kbps(first, first, t, t + timedelta(seconds=10)))
        self.assertIsNone(bandwidth_kbps(first, second, t, t))
        restarted = parse_wan_fields(fields(rx=200000, tx=20000, uptime="0: 0: 0: 2"))
        self.assertIsNone(bandwidth_kbps(first, restarted, t, t + timedelta(seconds=10)))

    def test_zero_is_real_value(self):
        self.assertEqual(parse_wan_fields(fields(rx=0, tx=0)).canonical(),
                         {"wan_rx_bytes": 0, "wan_tx_bytes": 0})

if __name__ == "__main__":
    unittest.main()

