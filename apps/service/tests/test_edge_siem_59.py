import os
import sys
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest
import httpx
from fastapi.testclient import TestClient
from sqlalchemy import select, func
from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import Alert, InfraAsset, EdgeIntelEpisode, Incident, User
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from edge_siem_publish import endpoint, payloads, send

@pytest.fixture
def lab(tmp_path,monkeypatch):
    # Optional PG test is restricted to an explicitly named disposable DB.
    url=os.getenv("SOCMIND_59_TEST_PG_URL") or f"sqlite:///{tmp_path/'edge.db'}"
    if not url.startswith("sqlite:"):
        assert url.rsplit("/",1)[-1]=="socmind_59_test"
    monkeypatch.setenv("DATABASE_URL",url)
    monkeypatch.setenv("ENVIRONMENT","development")
    monkeypatch.setenv("COOKIE_SECURE","false")
    monkeypatch.setenv("SEED_ADMIN_HANDLE","admin")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD","LocalTest!59pass")
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(url)
    if url.startswith("sqlite:"):
        Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
        a=InfraAsset(name="Local test edge",asset_type="router",target="lab",data_mode="live")
        db.add(a)
        db.add(User(handle="viewer59-"+uuid.uuid4().hex[:8],password_hash=hash_password("LocalViewer!59pass"),role="viewer",active=True))
        db.flush()
        aid=str(a.id)
    with TestClient(app) as c:
        login=c.post("/api/v1/session/login",json={"handle":"admin","password":"LocalTest!59pass"})
        assert login.status_code==200,login.text
        csrf={"X-CSRF-Token":login.json()["csrf_token"]}
        yield c,aid,csrf
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path/'unused.db'}")

def body(aid,rule="security_activity",opened=None,ob=None):
    t=datetime.now(timezone.utc)-timedelta(seconds=3)
    return {"asset_id":aid,"rule":rule,"opened_at":(opened or t).isoformat(),"observed_at":(ob or t).isoformat(),
            "evidence":{"distinct_events":4,"window_seconds":300,"categories":{"firewall":2,"remote_mgmt":2}}}

def test_ingest_end_to_end(lab):
    c,aid,csrf=lab
    r=c.post("/api/v1/edge-intelligence/enroll",json={"asset_id":aid})
    assert r.status_code==403
    r=c.post("/api/v1/edge-intelligence/enroll",json={"asset_id":aid},headers=csrf)
    assert r.status_code==201,r.text
    source=r.json()
    h={"X-Edge-Token":source["token"]}
    b=body(aid)
    url="/api/v1/edge-intelligence/ingest"
    assert c.post(url,json=b).status_code==401
    assert c.post(url,json={**b,"asset_id":str(uuid.uuid4())},headers=h).status_code==403
    assert c.post(url,json={**b,"evidence":{"distinct_events":1,"window_seconds":300,"categories":{"firewall":1}}},headers=h).status_code==422
    assert c.post(url,json={**b,"evidence":{**b["evidence"],"raw":"secret"}},headers=h).status_code==422
    r=c.post(url,json=b,headers=h)
    assert r.status_code==200,r.text
    alert_id=r.json()["alert_id"]
    assert r.json()["risk"]==50
    assert c.post(url,json=b,headers=h).json()["duplicate"]
    high={**b,"rule":"correlated_security_activity","observed_at":datetime.now(timezone.utc).isoformat()}
    r=c.post(url,json=high,headers=h)
    assert r.status_code==200,r.text
    assert r.json()["alert_id"]==alert_id and r.json()["risk"]==75
    incident_id=r.json()["incident_id"]
    assert incident_id
    a=c.get("/api/v1/alerts/"+alert_id).json()
    assert a["state"]=="escalated" and a["facts"]["mitre_attack"]==[] and a["facts"]["review_only"]
    assert c.get("/api/v1/incidents/"+incident_id).status_code==200
    assert c.get("/api/v1/incidents/"+incident_id+"/alerts").json()["items"][0]["id"]==alert_id
    assert alert_id in [x["id"] for x in c.get("/api/v1/alerts?data_mode=live").json()["items"]]
    assert alert_id not in [x["id"] for x in c.get("/api/v1/alerts?data_mode=demo").json()["items"]]
    with session_scope() as db:
        assert db.scalar(select(func.count()).select_from(EdgeIntelEpisode).where(EdgeIntelEpisode.source_id==uuid.UUID(source["id"])))==1
        alert=db.get(Alert,uuid.UUID(alert_id))
        alert.state="false_positive"
        alert.disposition="Lab review"
        alert.version+=1
    later={**high,"observed_at":(datetime.now(timezone.utc)+timedelta(seconds=1)).isoformat()}
    assert c.post(url,json=later,headers=h).status_code==200
    assert c.get("/api/v1/alerts/"+alert_id).json()["state"]=="false_positive"
    assert c.post("/api/v1/edge-intelligence/sources/"+source["id"]+"/revoke",headers=csrf).status_code==200
    assert c.post(url,json=later,headers=h).status_code==401

def test_client_guard_and_payload():
    with pytest.raises(ValueError): endpoint("http://example.com",local_test=True)
    with pytest.raises(ValueError): endpoint("https://example.com")
    with pytest.raises(ValueError): endpoint("https://evil.example",allow_remote=True,allowed_origin="https://52.184.97.227.sslip.io")
    assert endpoint("https://52.184.97.227.sslip.io",allow_remote=True,allowed_origin="https://52.184.97.227.sslip.io").endswith("/ingest")
    assert endpoint("http://127.0.0.1:18159",local_test=True).endswith("/ingest")
    now=datetime.now(timezone.utc).timestamp()
    report={"scope":"local_interface_only","sample_status":"fresh","last_sample_at":now,"findings":[
        {"rule":"security_activity","status":"open","opened_at":now-60,"evidence":{}},
        {"rule":"correlated_security_activity","status":"open","opened_at":now-30,"evidence":{}},
        {"rule":"signal_dbm","status":"stale_evidence","opened_at":now-60,"evidence":{}}]}
    msgs=payloads(report,str(uuid.uuid4()))
    assert len(msgs)==1 and msgs[0]["rule"]=="correlated_security_activity"
    assert datetime.fromisoformat(msgs[0]["opened_at"]).timestamp()==pytest.approx(now-60)
    with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(403))) as client:
        assert send(client,"http://127.0.0.1","fixture",msgs*2)==[403]


def test_device_and_metric_validation_and_viewer(lab):
    c,aid,csrf=lab
    src=c.post("/api/v1/edge-intelligence/enroll",json={"asset_id":aid},headers=csrf).json()
    h={"X-Edge-Token":src["token"]}
    url="/api/v1/edge-intelligence/ingest"
    b=body(aid)
    b.update(rule="newly_observed_devices",evidence={"scope":"local_neighbor_cache","repeated_new_observations":2})
    r=c.post(url,json=b,headers=h)
    assert r.status_code==200,r.text
    assert r.json()["risk"]==25 and not r.json()["incident_id"]
    aid_alert=r.json()["alert_id"]
    assert c.post(url,json={**b,"observed_at":(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()},headers=h).status_code==422
    perf={**b,"rule":"gateway_latency_ms","evidence":{"metric":"gateway_latency_ms","value":55,"reason":"absolute_threshold","baseline_samples":0}}
    assert c.post(url,json={**perf,"evidence":{**perf["evidence"],"value":1}},headers=h).status_code==422
    assert c.post(url,json={**perf,"evidence":{**perf["evidence"],"reason":"baseline_deviation"}},headers=h).status_code==422
    r=c.post(url,json=perf,headers=h)
    assert r.status_code==200,r.text
    assert r.json()["risk"]==45
    assert c.get("/api/v1/alerts/"+aid_alert).json()["facts"]["edge_evidence"]["repeated_new_observations"]==2
    with session_scope() as db:
        viewer=db.scalar(select(User).where(User.handle.like("viewer59-%")))
        handle=viewer.handle
    c.cookies.clear()
    login=c.post("/api/v1/session/login",json={"handle":handle,"password":"LocalViewer!59pass"})
    assert login.status_code==200,login.text
    assert c.get("/api/v1/alerts/"+aid_alert).status_code==403
    assert c.get("/api/v1/alerts/"+aid_alert+"/notes").status_code==403
    assert c.get("/api/v1/alerts?data_mode=live").status_code==403
    assert aid_alert not in [x["id"] for x in c.get("/api/v1/alerts").json()["items"]]
    assert c.post("/api/v1/edge-intelligence/enroll",json={"asset_id":aid},headers={"X-CSRF-Token":login.json()["csrf_token"]}).status_code==403
