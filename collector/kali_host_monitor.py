#!/usr/bin/env python3
"""Read-only host health and allowlisted journal summaries, with a durable local queue."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from socmind_collector import build_vm_metrics

METRICS = "/api/v1/infra/ingest/metrics"
EVENTS = "/api/v1/infra/ingest/endpoint-events"
HEARTBEAT = "/api/v1/infra/collectors/heartbeat"
MAX_QUEUE = 5000
MAX_AGE = 6 * 86400

def normalize(asset, entry):
    """Only fixed summaries; never submit raw MESSAGE, username or command fields."""
    try:
        stamp = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
        cursor = entry["__CURSOR"]
        ident = entry.get("SYSLOG_IDENTIFIER")
        msg = entry.get("MESSAGE")
        priority = int(entry.get("PRIORITY", 6))
        if not isinstance(cursor, str) or not isinstance(msg, str) or not 0 <= priority <= 7:
            return None
    except (ValueError, TypeError, KeyError):
        return None
    if not time.time() - MAX_AGE <= stamp <= time.time() + 30:
        return None
    ip = None
    if ident == "sshd":
        match = re.search(r"^(Failed|Accepted) (?:password|publickey) for (?:invalid user )?\S+ from (\S+)", msg)
        if not match:
            return None
        try:
            ip = str(ipaddress.ip_address(match[2]))
        except ValueError:
            return None
        kind, severity, summary = ("ssh_auth_failure", "medium", "Failed SSH authentication") if match[1] == "Failed" else ("ssh_auth_success", "info", "Successful SSH authentication")
    elif ident == "sudo" and ("COMMAND=" in msg or "authentication failure" in msg.lower()):
        kind, severity, summary = ("sudo_auth_failure", "medium", "Sudo authentication failure") if "authentication failure" in msg.lower() else ("sudo_command", "info", "Sudo command invocation (details withheld)")
    elif ident == "kernel" and "[UFW BLOCK]" in msg:
        m = re.search(r"\bSRC=(\S+)", msg)
        if m:
            try:
                ip = str(ipaddress.ip_address(m[1]))
            except ValueError:
                pass
        kind, severity, summary = "ufw_block", "low", "Local firewall block"
    elif ident == "kernel" and priority <= 4:
        kind, severity, summary = "kernel_warning", "medium" if priority <= 3 else "low", "Kernel error" if priority <= 3 else "Kernel warning"
    elif ident == "systemd" and entry.get("_PID") == "1" and priority <= 4:
        kind, severity, summary = "system_service_warning", "medium" if priority <= 3 else "low", "System service error" if priority <= 3 else "System service warning"
    elif ident == "systemd" and entry.get("_PID") == "1" and msg.startswith("Startup finished in "):
        kind, severity, summary = "system_startup", "info", "System startup completed"
    else:
        return None
    return dict(event_type=kind, severity=severity, summary=summary, source_ip=ip, username=None,
                recorded_at=datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
                idempotency_key=hashlib.sha256((asset+"|"+cursor).encode()).hexdigest())

def validate_origin(origin, *, local_test=False, allow_remote=False, allowed_origin=None):
    clean = origin.rstrip("/")
    u = urlsplit(clean)
    if not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise ValueError("Invalid API origin URL")
    if allowed_origin is not None:
        if clean != allowed_origin.rstrip("/"):
            raise ValueError("Origin does not match explicit --allowed-origin")
    if u.scheme == "http":
        if (u.hostname in ("127.0.0.1", "::1")) and (local_test or (u.hostname == "127.0.0.1" and u.port == 18159)):
            return clean
        raise ValueError("HTTP origin is allowed only on isolated loopback")
    if u.scheme == "https" and allow_remote:
        if not allowed_origin:
            raise ValueError("Remote HTTPS origin requires explicit --allowed-origin allowlist")
        return clean
    raise ValueError("Remote HTTPS requires --allow-remote and explicit --allowed-origin")


def journal(asset, since):
    # Separate bounded queries, so systemd chatter cannot crowd out sudo/SSH.
    entries = []
    capped = False
    jctl = shutil.which("journalctl") or "/usr/bin/journalctl"
    for ident in ("sshd","sudo","kernel","systemd"):
        args = [jctl, "--no-pager", "-o", "json", "--since", "@"+str(int(since)), "-n", "500", "SYSLOG_IDENTIFIER="+ident]
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        if result.returncode:
            raise RuntimeError("journal unavailable")
        lines = result.stdout.splitlines()
        capped |= len(lines) >= 500
        for line in lines:
            try:
                event = normalize(asset, json.loads(line))
            except (ValueError, TypeError):
                continue
            if event:
                entries.append(event)
    return entries,capped

def open_queue(path):
    db=sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS queue (id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, body TEXT NOT NULL, created REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS seen (id TEXT PRIMARY KEY, created REAL NOT NULL)")
    return db

def enqueue(db, key, endpoint, body, created):
    db.execute("INSERT OR IGNORE INTO queue VALUES (?,?,?,?)",(key,endpoint,json.dumps(body),created))

def flush(db, client, token):
    sent=0
    items=db.execute("SELECT id,endpoint,body FROM queue ORDER BY created,id LIMIT 200").fetchall()
    while items:
        key,endpoint,body=items.pop(0)
        ids=[key]
        payload=json.loads(body)
        if endpoint==EVENTS:
            # One bounded batch per asset instead of triggering SSE for every journal line.
            kept=[]
            for other_id,other_endpoint,other_body in items:
                other=json.loads(other_body)
                if other_endpoint==EVENTS and other["asset_id"]==payload["asset_id"] and len(ids)<100:
                    payload["events"].extend(other["events"])
                    ids.append(other_id)
                else:
                    kept.append((other_id,other_endpoint,other_body))
            items=kept
        try:
            r=client.post(endpoint,json=payload,headers={"X-Collector-Token":token},timeout=10)
        except httpx.HTTPError:
            break
        if r.status_code in (401,403):
            raise SystemExit(77)
        if r.status_code != 200:
            print("ingest_status="+str(r.status_code),flush=True)
            break
        with db:
            db.executemany("DELETE FROM queue WHERE id=?",[(i,) for i in ids])
        sent+=len(ids)
    return sent

def cycle(db,client,token,asset):
    now=time.time()
    rows=build_vm_metrics(asset,datetime.fromtimestamp(now,timezone.utc).isoformat())
    with db:
        if rows:
            enqueue(db,rows[0]["idempotency_key"],METRICS,{"metrics":rows},now)
    status="unavailable"
    try:
        prev=db.execute("SELECT value FROM state WHERE key='journal_since'").fetchone()
        since=max(now-MAX_AGE,float(prev[0])-120) if prev else now-86400
        events,capped=journal(asset,since)
        with db:
            for e in events:
                stamp=datetime.fromisoformat(e["recorded_at"]).timestamp()
                if db.execute("INSERT OR IGNORE INTO seen VALUES (?,?)",(e["idempotency_key"],stamp)).rowcount:
                    enqueue(db,e["idempotency_key"],EVENTS,{"asset_id":asset,"events":[e]},stamp)
            db.execute("INSERT OR REPLACE INTO state VALUES ('journal_since',?)",(str(now),))
        status="bounded" if capped else "readable"
    except (RuntimeError, OSError, subprocess.SubprocessError):
        pass
    with db:
        db.execute("DELETE FROM seen WHERE created<?",(now-MAX_AGE,))
        expired=db.execute("DELETE FROM queue WHERE created<?",(now-MAX_AGE,)).rowcount
        excess=max(0,db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]-MAX_QUEUE)
        if excess:
            db.execute("DELETE FROM queue WHERE id IN (SELECT id FROM queue ORDER BY created LIMIT ?)",(excess,))
    sent=flush(db,client,token)
    try:
        r=client.post(HEARTBEAT,headers={"X-Collector-Token":token},json={"version":"5.9-kali","capabilities":{"vm":True,"journal_status":status}},timeout=10)
        if r.status_code in (401,403):
            raise SystemExit(77)
        hb=r.status_code
    except httpx.HTTPError:
        hb=None
    print(json.dumps({"metrics":len(rows),"journal":status,"sent":sent,"pending":db.execute("SELECT COUNT(*) FROM queue").fetchone()[0],"dropped":expired+excess,"heartbeat_http":hb}),flush=True)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--origin",required=True)
    p.add_argument("--asset-id",required=True,type=UUID)
    p.add_argument("--token-file",required=True,type=Path)
    p.add_argument("--state",required=True,type=Path)
    p.add_argument("--once",action="store_true")
    p.add_argument("--local-test",action="store_true")
    p.add_argument("--allow-remote",action="store_true")
    p.add_argument("--allowed-origin",default=None)
    a=p.parse_args()
    try:
        origin=validate_origin(a.origin,local_test=a.local_test,allow_remote=a.allow_remote,allowed_origin=a.allowed_origin)
    except ValueError as exc:
        raise SystemExit(str(exc))
    u=urlsplit(origin)
    if a.token_file.is_symlink() or not a.token_file.is_file() or a.token_file.stat().st_mode & 0o077:
        raise SystemExit("Private scoped collector token required")
    token=a.token_file.read_text().strip()
    if not token.startswith("smc_") or len(token)!=47:
        raise SystemExit("Invalid collector token format")
    os.umask(0o077)
    a.state.mkdir(parents=True,exist_ok=True,mode=0o700)
    with open_queue(a.state/"queue.sqlite3") as db, httpx.Client(base_url=origin,trust_env=False,verify=True,follow_redirects=False) as client:
        health_resp = client.get("/api/v1/health",timeout=10)
        if health_resp.status_code != 200:
            raise SystemExit(f"Health check failed: HTTP {health_resp.status_code}")
        health = health_resp.json()
        if u.scheme == "http":
            if health.get("api_instance")!="socmind-59-isolated":
                raise SystemExit("Not isolated lab")
        elif not health.get("db_ready", False):
            raise SystemExit("Remote API database is not ready")
        while True:
            cycle(db,client,token,str(a.asset_id))
            if a.once:
                return
            time.sleep(60)

if __name__=="__main__":
    main()
