import json
import socket
import sys
import tempfile
import threading
from pathlib import Path

import httpx
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from secure_edge_syslog import Queue, safe_event, receive_detailed, flush
from edge_syslog_diagnostics import BurstLimiter, Diagnostics, invalid_reason
from edge_network_analytics import summarize, summarize_series


@pytest.mark.parametrize("raw,category",[
    (b"<134>dnsmasq-dhcp: DHCPACK fixture","dhcp_server"),
    (b"<134>pppd: PPPoE link up","wan_dhcp"),
    (b"<134>hostapd: AP-STA-CONNECTED fixture","wlan"),
    (b"<134>TR-369 agent notification","remote_mgmt"),
    (b"<134>nftables: packet drop fixture","firewall"),
    (b"<134>unrecognized vendor fixture","router_system"),
    (b"<134>inadyn: update complete","ddns"),
])
def test_fixture_classification(raw,category):
    event=safe_event(raw,"192.168.1.1",b"x"*32)
    assert event["category"]==category
    assert "fixture" not in json.dumps(event)
    assert "192.168.1.1" not in json.dumps(event)

def test_live_udp_distinct_reasons():
    with tempfile.TemporaryDirectory() as d:
        q=Queue(Path(d))
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as rx,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as tx:
            rx.bind(("127.0.0.1",0))
            rx.settimeout(1)
            lim=BurstLimiter(rate=1,burst=10)
            def send(data,allowed={"127.0.0.1"}):
                tx.sendto(data,rx.getsockname())
                return receive_detailed(rx,q,allowed,lim)[0]
            assert send(b"test",{"192.168.1.1"})=="reject_source"
            assert send(b"x"*9000)=="reject_oversize"
            assert send(b"")=="reject_empty"
            assert send(b"<999>fixture")=="reject_invalid_pri"
            assert send(b"<134>\x01\x02fixture")=="reject_binary"
            assert send(b"<134>DHCPACK fixture")=="accepted"
            assert send(b"<134>DHCPACK fixture")=="duplicate"
        q.close()

def test_burst_and_refill():
    lim=BurstLimiter(rate=50,burst=200)
    values=[lim.allow("router",now=10) for _ in range(450)]
    assert sum(values)==200
    assert sum(lim.allow("router",now=11) for _ in range(60))==50
    assert not lim.allow("router",now=9)

def test_diagnostics_reconcile():
    d=Diagnostics()
    for reason in ("accepted","duplicate","reject_source","reject_rate_limit","reject_oversize"):
        d.record(reason,category="wlan")
    assert d.report()=={"accepted":1,"duplicate":1,"rejected":3,"capacity_dropped":0,
                        "rejection_reasons":{"source":1,"rate_limit":1,"oversize":1},"categories":{"wlan":1}}

def test_slow_upload_does_not_ack_new_row():
    with tempfile.TemporaryDirectory() as d:
        q=Queue(Path(d),limit=2)
        first=safe_event(b"DHCPACK first","127.0.0.1",q.key)
        q.put(first)
        started=threading.Event()
        release=threading.Event()
        failures=[]
        def worker():
            other=Queue(Path(d),limit=2)
            def handler(_):
                started.set()
                assert release.wait(3)
                return httpx.Response(200)
            try:
                with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                    assert flush(other,client,"https://staging.invalid","test","smc_fixture")
            except Exception as exc:
                failures.append(exc)
            finally:
                other.close()
        t=threading.Thread(target=worker)
        t.start()
        try:
            assert started.wait(3)
            # Same connection remains writable while upload waits; overflow evicts old row.
            q.put(safe_event(b"DHCPACK second","127.0.0.1",q.key))
            q.put(safe_event(b"DHCPACK third","127.0.0.1",q.key))
            assert q.count()==2
        finally:
            release.set()
            t.join(5)
        assert not failures and not t.is_alive()
        assert q.count()==2
        q.close()

def test_analytics_missing_not_zero():
    assert summarize_series([0,1,None])=={"valid":2,"missing":1,"median":.5,"p95":1,"min":0,"max":1}
    r=summarize([{"gateway_latency_ms":1,"gateway_packet_loss_pct":0,"wifi":{"signal_dbm":-80}},
                 {"gateway_latency_ms":None,"gateway_packet_loss_pct":100,"wifi":{}}])
    assert r["series"]["gateway_latency_ms"]["valid"]==1
    assert len(r["observations"])==3

def test_pending_summary_readonly():
    from edge_network_analytics import pending_summary
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"queue.sqlite3"
        assert pending_summary(path)["available"] is False
        q=Queue(Path(d))
        q.put(safe_event(b"DHCPACK example", "127.0.0.1",q.key))
        info=pending_summary(path)
        assert info["pending"]==1 and info["categories"]=={"dhcp_server":1}
        assert info["scope"]=="pending_queue_only" and q.count()==1
        q.close()
