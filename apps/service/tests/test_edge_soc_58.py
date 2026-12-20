import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from edge_soc_intelligence import Intelligence, anomaly, pending_events
from edge_network_observe import neighbor_states

T = 1_800_000_000
A, B, C = "a"*64, "b"*64, "c"*64

def sample(latency=2, loss=0, dl=100, ul=50, signal=-55, ids=None):
    return {"scope":"local_interface_only","interface":"wlan0","gateway_latency_ms":latency,
            "gateway_packet_loss_pct":loss,"download_kbps":dl,"upload_kbps":ul,
            "wifi":{"signal_dbm":signal},"device_ids":ids}

def event(i, cat="firewall", sev="medium", t=T):
    return {"event_key":f"{i:064x}","category":cat,"severity":sev,
            "timestamp":datetime.fromtimestamp(t,timezone.utc).isoformat(),
            "summary":"not stored: private contents"}

@pytest.fixture
def eng(tmp_path):
    tmp_path.chmod(0o700)
    e=Intelligence(tmp_path)
    yield e
    e.close()

def test_baseline_robust_and_missing():
    assert anomaly("download_kbps",100,[100]*12)=="normal"
    assert anomaly("download_kbps",5200,[100]*11+[20000])=="baseline_deviation"
    assert anomaly("download_kbps",90000,[100]*11)=="warming_up"
    assert anomaly("signal_dbm",-85,[])=="absolute_threshold"
    assert anomaly("gateway_latency_ms",None,[1]*12) is None

def test_warmup_and_sustained_spike(eng):
    for i in range(12):
        assert not eng.cycle(sample(),[],T+i*60)["findings"]
    for i in range(12,15):
        r=eng.cycle(sample(dl=20000),[],T+i*60)
        if i<14: assert not r["findings"]
    assert r["findings"][0]["rule"]=="download_kbps"
    assert r["baseline_samples"]["download_kbps"]==12
    assert not any(x["priority"]=="high" for x in r["findings"])
    assert eng.cycle(sample(),[],T+15*60)["findings"]
    assert not eng.cycle(sample(),[],T+16*60)["findings"]

def test_missing_breaks_streak_and_cannot_resolve(eng):
    for i,v in enumerate([80,80,None,80,80,80]):
        r=eng.cycle(sample(latency=v),[],T+60*i)
        if i<5: assert not r["findings"]
    assert r["findings"][0]["rule"]=="gateway_latency_ms"
    for i in range(6,10):
        r=eng.cycle(sample(latency=None),[],T+60*i)
    assert r["findings"][0]["status"]=="stale_evidence"
    assert r["latest_reading"]["gateway_latency_ms"] is None

def test_gap_breaks_streak(eng):
    eng.cycle(sample(latency=99),[],T)
    eng.cycle(sample(latency=99),[],T+60)
    assert not eng.cycle(sample(latency=99),[],T+600)["findings"]

def test_device_warmup_and_repeat(eng):
    for i in range(3):
        r=eng.cycle(sample(ids=[A,B,A]),[],T+60*i)
    assert r["devices"]["observed"]==2
    assert r["devices"]["newly_observed_review"]==0
    assert not eng.cycle(sample(ids=[A,B,C]),[],T+180)["findings"]
    r=eng.cycle(sample(ids=[A,B,C]),[],T+240)
    assert r["devices"]["newly_observed_review"]==1
    assert r["findings"][0]["kind"]=="device_review"
    r=eng.cycle(sample(ids=None),[],T+300)
    assert r["devices"]["observed"] is None
    assert r["findings"]
    assert C not in json.dumps(r)

def test_device_absence_not_disconnect(eng):
    eng.cycle(sample(ids=[A]),[],T)
    r=eng.cycle(sample(ids=[]),[],T+60)
    assert r["devices"]["observed"] is None
    assert r["devices"]["known_last_7_days"]==1
    assert not r["findings"]

def test_syslog_correlation_idempotency_priority(eng):
    events=[event(1),event(2),event(3,"remote_mgmt"),event(4,"remote_mgmt"),
            event(5,"dhcp_server","high"),event(6,"wlan","high")]
    r=eng.cycle(sample(),events*2,T)
    assert r["syslog"]["distinct_events_last_5min"]==6
    assert r["findings"][0]["priority"]=="high"
    assert r["findings"][0]["evidence"]["distinct_events"]==4
    r=eng.cycle(sample(),events,T+60)
    assert r["syslog"]["distinct_events_last_5min"]==6
    assert len(r["recent_transitions"])==2
    assert "private contents" not in str(eng.db.execute("SELECT * FROM events").fetchall())
    assert eng.cycle(sample(),None,T+600)["findings"][0]["status"]=="stale_evidence"
    assert eng.cycle(sample(),[],T+660)["findings"]
    r=eng.cycle(sample(),[],T+720)
    assert not r["findings"]
    assert r["recent_transitions"][0]["state"]=="review_window_ended"

def test_benign_and_old_future_events(eng):
    events=[event(i,"dhcp_server","high") for i in range(10)]
    events += [event(20,t=T-600),event(21,t=T+1),event(22,"firewall","low")]
    events += [{"event_key":"bad","category":"firewall","severity":"critical","timestamp":"bad"}]
    r=eng.cycle(sample(),events,T)
    assert not r["findings"]
    assert r["syslog"]["distinct_events_last_5min"]==11

def test_scope_and_replay(eng):
    eng.cycle(sample(),[],T)
    with pytest.raises(ValueError): eng.cycle(sample(),[],T)
    with pytest.raises(ValueError): eng.cycle({**sample(),"scope":"router"},[],T+60)
    assert eng.report(T)["history_samples"]==1

def test_restart_persistence_and_permissions(eng,tmp_path):
    eng.cycle(sample(latency=80),[],T)
    eng.cycle(sample(latency=80),[],T+60)
    another=Intelligence(tmp_path)
    try:
        assert another.device_key==eng.device_key
        assert another.cycle(sample(latency=80),[],T+120)["findings"]
        assert (tmp_path/"device.key").stat().st_mode&0o077==0
        assert (tmp_path/"intelligence.sqlite3").stat().st_mode&0o077==0
    finally: another.close()

def test_read_only_queue(tmp_path):
    p=tmp_path/"queue.sqlite3"
    assert pending_events(p) is None
    with sqlite3.connect(p) as db:
        db.execute("CREATE TABLE pending(id INTEGER PRIMARY KEY,event TEXT)")
        db.execute("INSERT INTO pending(event) VALUES (?)",(json.dumps(event(1)),))
    assert len(pending_events(p))==1
    with sqlite3.connect(p) as db:
        assert db.execute("SELECT count(*) FROM pending").fetchone()[0]==1

def test_bad_metric_values(eng):
    r=eng.cycle(sample(latency=float("nan"),loss=101,dl=-5,signal=12,ul=True),[],T)
    assert all(v is None for v in r["latest_reading"].values())
    assert not r["findings"]

def test_neighbors_dual_stack():
    rows=[{"dev":"wlan0","lladdr":"02:11:22:33:44:55","state":["STALE"]},
          {"dev":"wlan0","lladdr":"02:11:22:33:44:55","state":["REACHABLE"]},
          {"dev":"docker0","lladdr":"02:11:22:33:44:66","state":["REACHABLE"]},
          {"dev":"wlan0","lladdr":"ff:ff:ff:ff:ff:ff","state":["REACHABLE"]}]
    assert len(neighbor_states(rows,"wlan0"))==1

def test_retention_and_bounded_baseline(eng):
    for i in range(130):
        eng.cycle(sample(),[],T+60*i)
    assert eng.report(T+60*129)["baseline_samples"]["upload_kbps"]==120
    r=eng.cycle(sample(),[],T+8*86400)
    assert r["history_samples"]==1
    assert r["baseline_samples"]["upload_kbps"]==1


def test_cross_source_temporal_context(eng):
    for i in range(3):
        r=eng.cycle(sample(latency=90),[event(1,"wan_dhcp",t=T)],T+i*60)
    by_rule={f["rule"]:f for f in r["findings"]}
    assert by_rule["wan_gateway_context"]["kind"]=="performance_context"
    assert by_rule["wan_gateway_context"]["evidence"]["attribution"]=="temporal overlap only"
    assert not any(f["priority"]=="high" for f in r["findings"])
