import json
import socket
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from secure_edge_syslog import Queue, safe_event, receive, flush, endpoint
from router_syslog import PerSourceRateLimiter
from edge_network_observe import neighbor_counts, rate, wifi_metrics

def test_metadata_only_and_dedup():
    now=datetime.now(timezone.utc)
    raw=b'<134>hostapd wifi PSK="secret phrase" MAC=aa:bb:cc:dd:ee:ff'
    event=safe_event(raw,"192.168.1.1",b"x"*32,received_at=now)
    assert event["category"]=="wlan"
    assert "secret" not in json.dumps(event) and "aa:bb" not in json.dumps(event)
    assert "192.168.1.1" not in json.dumps(event)
    assert event == safe_event(raw,"192.168.1.1",b"x"*32,received_at=now)

def test_udp_receive_and_reject():
    with tempfile.TemporaryDirectory() as d:
        q=Queue(Path(d))
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as rx, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as tx:
            rx.bind(("127.0.0.1",0))
            rx.settimeout(2)
            lim=PerSourceRateLimiter(10)
            tx.sendto(b"<134>DHCP lease test",rx.getsockname())
            assert receive(rx,q,{"192.168.1.1"},lim)==("rejected",0)
            tx.sendto(b"<134>DHCP lease test",rx.getsockname())
            assert receive(rx,q,{"127.0.0.1"},lim)==("accepted",0)
            tx.sendto(b"<134>DHCP lease test",rx.getsockname())
            assert receive(rx,q,{"127.0.0.1"},lim)==("duplicate",0)
            tx.sendto(b"x"*9000,rx.getsockname())
            assert receive(rx,q,{"127.0.0.1"},lim)==("rejected",0)
        q.close()

def test_persistence_capacity_and_retry():
    with tempfile.TemporaryDirectory() as d:
        q=Queue(Path(d),2)
        for i in range(3):
            e=safe_event(f"<134>DHCP lease fixture{i}".encode(),"127.0.0.1",q.key)
            q.put(e)
        assert q.count()==2
        q.close()
        q=Queue(Path(d),2)
        assert q.count()==2
        calls=[]
        def handler(req):
            calls.append(json.loads(req.content))
            return httpx.Response(503 if len(calls)==1 else 403 if len(calls)==2 else 200)
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            assert not flush(q,client,"https://staging.invalid","fixture","smc_fixture")
            assert not flush(q,client,"https://staging.invalid","fixture","smc_fixture")
            assert q.count()==2
            assert flush(q,client,"https://staging.invalid","fixture","smc_fixture")
        assert q.count()==0 and calls[0]["security_events"]==calls[2]["security_events"]
        assert calls[0]["source"]=="router_syslog" and "router_auth_session" not in calls[0]["capabilities"]
        q.close()

@pytest.mark.parametrize("url",["http://api.invalid","https://user:pass@api.invalid","https://api.invalid/path","https://api.invalid/?token=x"])
def test_reject_invalid_destinations(url):
    with pytest.raises(ValueError):
        endpoint(url)

def test_interface_scope():
    mac="aa:bb:cc:dd:ee:ff"
    rows=[{"dev":"wlan0","lladdr":mac,"state":["STALE"]},{"dev":"wlan0","lladdr":mac,"state":["REACHABLE"]},
          {"dev":"docker0","lladdr":"02:11:22:33:44:55","state":["REACHABLE"]},
          {"dev":"wlan0","lladdr":"ff:ff:ff:ff:ff:ff","state":["REACHABLE"]}]
    assert neighbor_counts(rows,"wlan0")=={"observed_devices":1,"reachable":1,"probing":0,"stale":0}
    assert rate(100,200,1)==0.8 and rate(200,100,1) is None
    assert wifi_metrics("Not connected.")=={}
    assert wifi_metrics("Connected to fixture\nfreq: 5180\nsignal: -55 dBm")["signal_dbm"]==-55
