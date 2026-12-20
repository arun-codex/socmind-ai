#!/usr/bin/env python3
"""Opt-in edge report publisher. Reads only sanitized local intelligence status."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import httpx


def endpoint(origin, *, local_test=False, allow_remote=False, allowed_origin=None):
    clean=origin.rstrip("/")
    u=urlsplit(clean)
    if not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("","/"):
        raise ValueError("API origin required")
    if allowed_origin is not None and clean != allowed_origin.rstrip("/"):
        raise ValueError("Origin does not match explicit --allowed-origin")
    if local_test and u.hostname in ("127.0.0.1","::1") and u.scheme=="http":
        return clean+"/api/v1/edge-intelligence/ingest"
    if allow_remote and u.scheme=="https":
        return clean+"/api/v1/edge-intelligence/ingest"
    raise ValueError("Remote HTTPS requires explicit approval; HTTP allowed only on loopback for testing")


def iso(value):
    return datetime.fromtimestamp(value,timezone.utc).isoformat()


def payloads(report, asset_id):
    if report.get("scope")!="local_interface_only" or report.get("sample_status")!="fresh":
        return []
    findings=[f for f in report["findings"] if f["status"]=="open"]
    medium=next((f for f in findings if f["rule"]=="security_activity"),None)
    high=next((f for f in findings if f["rule"]=="correlated_security_activity"),None)
    out=[]
    for f in findings:
        if high and f is medium:
            continue
        opened=medium["opened_at"] if f is high and medium else f["opened_at"]
        out.append({"asset_id":str(uuid.UUID(asset_id)),"rule":f["rule"],"opened_at":iso(opened),
                    "observed_at":iso(report["last_sample_at"]),"evidence":f["evidence"]})
    return out


def read_token(path):
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode)&0o077:
        raise ValueError("Private token file required")
    token=path.read_text().strip()
    if not token.startswith("sme_") or len(token)!=47:
        raise ValueError("Dedicated edge token required")
    return token


MAX_OUTBOX = 1000
MAX_OUTBOX_AGE = 7 * 86400


def open_outbox(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(path)
    db.execute(
        "CREATE TABLE IF NOT EXISTS outbox ("
        "id TEXT PRIMARY KEY, "
        "body TEXT NOT NULL, "
        "created_at REAL NOT NULL, "
        "attempts INTEGER NOT NULL DEFAULT 0)"
    )
    return db


def enqueue_findings(db: sqlite3.Connection, messages: list[dict], *, now: float | None = None) -> int:
    ts = time.time() if now is None else now
    added = 0
    with db:
        for msg in messages:
            key_src = f"{msg['asset_id']}|{msg['rule']}|{msg['opened_at']}|{msg['observed_at']}"
            key = hashlib.sha256(key_src.encode()).hexdigest()
            cur = db.execute(
                "INSERT OR IGNORE INTO outbox (id, body, created_at, attempts) VALUES (?,?,?,0)",
                (key, json.dumps(msg, sort_keys=True), ts),
            )
            added += cur.rowcount
        db.execute("DELETE FROM outbox WHERE created_at < ?", (ts - MAX_OUTBOX_AGE,))
        excess = max(0, (db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] or 0) - MAX_OUTBOX)
        if excess:
            db.execute(
                "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox ORDER BY created_at ASC LIMIT ?)",
                (excess,),
            )
    return added


def flush_outbox(db: sqlite3.Connection, client: httpx.Client, url: str, token: str, *, batch_limit: int = 50) -> tuple[int, list[int | None]]:
    rows = db.execute(
        "SELECT id, body FROM outbox ORDER BY created_at ASC, id ASC LIMIT ?",
        (batch_limit,),
    ).fetchall()
    sent = 0
    statuses: list[int | None] = []
    for row_id, raw_body in rows:
        body = json.loads(raw_body)
        try:
            r = client.post(url, json=body, headers={"X-Edge-Token": token}, timeout=10)
            statuses.append(r.status_code)
            if r.status_code == 200:
                with db:
                    db.execute("DELETE FROM outbox WHERE id = ?", (row_id,))
                sent += 1
            else:
                with db:
                    db.execute("UPDATE outbox SET attempts = attempts + 1 WHERE id = ?", (row_id,))
                if r.status_code in (401, 403, 429):
                    break
                break
        except httpx.HTTPError:
            statuses.append(None)
            with db:
                db.execute("UPDATE outbox SET attempts = attempts + 1 WHERE id = ?", (row_id,))
            break
    return sent, statuses


def send(client, url, token, messages):
    statuses=[]
    for body in messages:
        try:
            r=client.post(url,json=body,headers={"X-Edge-Token":token},timeout=10)
            statuses.append(r.status_code)
            if r.status_code in (401,403,429):
                break
        except httpx.HTTPError:
            statuses.append(None)
            break
    return statuses


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--origin",required=True)
    p.add_argument("--asset-id",required=True)
    p.add_argument("--token-file",type=Path,required=True)
    p.add_argument("--state",type=Path,default=Path.home()/".local/state/socmind-edge-intelligence")
    p.add_argument("--outbox",type=Path,default=Path.home()/".local/state/socmind-edge-intelligence/siem-outbox.sqlite3")
    p.add_argument("--interface",default="wlan0")
    p.add_argument("--local-test",action="store_true")
    p.add_argument("--allow-remote",action="store_true")
    p.add_argument("--allowed-origin",default=None)
    p.add_argument("--send",action="store_true")
    p.add_argument("--follow",action="store_true")
    a=p.parse_args()
    url=endpoint(a.origin,local_test=a.local_test,allow_remote=a.allow_remote,allowed_origin=a.allowed_origin)
    token=read_token(a.token_file)
    delay=60
    os.umask(0o077)
    with open_outbox(a.outbox) as outbox, httpx.Client(verify=True,trust_env=False,follow_redirects=False) as client:
        while True:
            result=subprocess.run([sys.executable,str(Path(__file__).with_name("edge_soc_intelligence.py")),
                "status","--state",str(a.state),"--interface",a.interface],capture_output=True,text=True,timeout=15,check=True)
            messages=payloads(json.loads(result.stdout),a.asset_id)
            enqueued=enqueue_findings(outbox,messages) if a.send else 0
            sent,statuses=flush_outbox(outbox,client,url,token) if a.send else (0,[])
            pending=outbox.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
            print(json.dumps({"findings":len(messages),"enqueued":enqueued,"sent":sent,"pending":pending,"http_statuses":statuses}),flush=True)
            if any(s in (401,403) for s in statuses):
                # EX_NOPERM: let service supervision stop until token replacement.
                raise SystemExit(77)
            ok=pending==0 and all(s==200 for s in statuses)
            if not a.follow:
                raise SystemExit(0 if ok else 1)
            delay=60 if ok else min(300,delay*2)
            time.sleep(delay)


if __name__=="__main__":
    main()
