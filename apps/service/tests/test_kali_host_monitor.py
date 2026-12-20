import json
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import httpx
import pytest
from test_edge_siem_59 import lab

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from kali_host_monitor import normalize, open_queue, enqueue, flush, validate_origin, EVENTS, METRICS

def row(ident, msg, priority=6, pid="1"):
    return {"SYSLOG_IDENTIFIER": ident, "MESSAGE": msg, "PRIORITY":str(priority),
            "__CURSOR":"test-cursor","__REALTIME_TIMESTAMP":str(int(time.time()*1e6)), "_PID":pid}

def test_journal_redaction():
    a=normalize("asset",row("sudo","codex : COMMAND=/bin/echo private_secret"))
    assert a["event_type"]=="sudo_command" and a["username"] is None
    assert "private_secret" not in json.dumps(a) and "codex" not in json.dumps(a)
    b=normalize("asset",row("sshd","Failed password for alice from 192.0.2.3 port 22 ssh2"))
    assert b["source_ip"]=="192.0.2.3" and "alice" not in json.dumps(b)
    assert normalize("asset",row("other","Failed password for alice from 192.0.2.3")) is None
    assert normalize("asset",row("systemd","password=secret",3,pid="42")) is None
    assert normalize("asset",row("kernel","private details",3))["summary"]=="Kernel error"

def test_queue_persists_across_reopen(tmp_path):
    path=tmp_path/"q.db"
    db=open_queue(path)
    with db:
        enqueue(db,"a",EVENTS,{"asset_id":"a","events":[{"event_type":"test"}]},time.time())
        enqueue(db,"a",EVENTS,{"asset_id":"a","events":[{"event_type":"test"}]},time.time())
    db.close()
    db=open_queue(path)
    with httpx.Client(base_url="http://127.0.0.1",transport=httpx.MockTransport(lambda req:httpx.Response(503))) as c:
        assert flush(db,c,"test")==0
    assert db.execute("select count(*) from queue").fetchone()[0]==1
    with httpx.Client(base_url="http://127.0.0.1",transport=httpx.MockTransport(lambda req:httpx.Response(200))) as c:
        assert flush(db,c,"test")==1
    assert db.execute("select count(*) from queue").fetchone()[0]==0
    db.close()

def test_host_health_and_logs_scoped(lab):
    c,_,csrf=lab
    def create(name):
        r=c.post("/api/v1/infra/assets",headers=csrf,json={"name":name,"asset_type":"vm","target":"local","environment":"personal"})
        assert r.status_code==201
        aid=r.json()["id"]
        r=c.post("/api/v1/infra/collectors",headers=csrf,json={"name":name+" collector","collector_type":"vm","asset_id":aid})
        assert r.status_code==201
        return aid,{"X-Collector-Token":r.json()["token"]}
    a,h=create("Kali fixture")
    b,hb=create("Other fixture")
    now=datetime.now(timezone.utc)
    for aid,headers,value in [(a,h,12),(b,hb,81),(a,h,15)]:
        ts=(now+timedelta(seconds=value/100)).isoformat()
        r=c.post(METRICS,headers=headers,json={"metrics":[{"asset_id":aid,"metric_name":"cpu_percent","metric_value":value,"recorded_at":ts,"idempotency_key":aid+str(value),"unit":"%"}]})
        assert r.status_code==200
    hosts={x["id"]:x for x in c.get("/api/v1/infra/host-health?data_mode=live").json()["items"]}
    assert hosts[a]["metrics"]["cpu_percent"]["value"]==15
    assert hosts[b]["metrics"]["cpu_percent"]["value"]==81
    ev=normalize(a,row("sudo","codex : COMMAND=private"))
    assert c.post(EVENTS,headers=h,json={"asset_id":b,"events":[ev]}).status_code==403
    assert c.post(EVENTS,headers=h,json={"asset_id":a,"events":[ev]}).json()["accepted"]==1
    assert c.post(EVENTS,headers=h,json={"asset_id":a,"events":[ev]}).json()["duplicates"]==1
    r=c.get("/api/v1/infra/endpoints/events",params={"asset_id":a,"data_mode":"live"})
    assert r.status_code==200 and r.json()["items"][0]["summary"]==ev["summary"]


def test_origin_allowlist():
    assert validate_origin("http://127.0.0.1:18159") == "http://127.0.0.1:18159"
    assert validate_origin("https://52.184.97.227.sslip.io", allow_remote=True, allowed_origin="https://52.184.97.227.sslip.io") == "https://52.184.97.227.sslip.io"
    with pytest.raises(ValueError):
        validate_origin("https://52.184.97.227.sslip.io")
    with pytest.raises(ValueError):
        validate_origin("https://52.184.97.227.sslip.io", allow_remote=True)
    with pytest.raises(ValueError):
        validate_origin("https://evil.example", allow_remote=True, allowed_origin="https://52.184.97.227.sslip.io")
    with pytest.raises(ValueError):
        validate_origin("http://52.184.97.227.sslip.io", allow_remote=True, allowed_origin="http://52.184.97.227.sslip.io")
    with pytest.raises(ValueError):
        validate_origin("https://user@52.184.97.227.sslip.io", allow_remote=True, allowed_origin="https://user@52.184.97.227.sslip.io")
