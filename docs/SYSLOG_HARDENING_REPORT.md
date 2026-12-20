# SOCMind AI — Hardened Router Syslog Receiver Patch

**Branch:** `feature/syslog-receiver-hardening` (branched from `8ac0832`)  
**Status:** Validated locally — **NOT** merged to `main` and **NOT** auto-deployed to Azure.

## Changes Implemented

1. **Dedicated Pinned Docker Image** (`collector/syslog.Dockerfile`):
   - Minimal `python:3.12-slim` image with pinned `httpx==0.28.1` and non-root `socmind` user (no runtime `pip install`).
2. **Hardened Receiver** (`collector/router_syslog.py`):
   - Counters: `received`, `accepted`, `rejected`, `duplicate`, `dropped`, `batches_sent`, `batches_failed`.
   - Bounded offline buffer (`deque(maxlen=500)`) + event batching (`SOCMIND_SYSLOG_BATCH_SIZE=10`, `SOCMIND_SYSLOG_FLUSH_SECONDS=2.0`).
   - Explicit HTTP status inspection (`200/201` accepted, `401/403` logged & counted rejected, `429/5xx`/network errors requeued with backoff).
   - **1-minute time-bucketed SHA-256 deduplication**: collapses duplicate bursts inside the same minute without permanently discarding legitimate recurring events in subsequent minutes.
   - Capacity-aware rate limiter (`SOCMIND_SYSLOG_MAX_PPS=50` default).
   - Periodic receiver heartbeats (`source: "direct_syslog"`, `capabilities: {"syslog_udp": true}`).
   - Secure-by-default binding (`127.0.0.1:5514/udp`, refuses `0.0.0.0` unless `SYSLOG_PUBLIC_UDP_ENABLED=true`).
3. **Internal Network Compose Override** (`compose.syslog.azure.yml`):
   - Builds `collector/syslog.Dockerfile`, explicitly joins `default` network to reach `http://api:8000` privately, waits for `api` healthy, keeps loopback binding by default.
4. **Frontend SSE Debounce & Live Syslog Label** (`apps/web/src/app/infrastructure/networks/page.tsx`):
   - Debounces SSE-triggered refreshes (`1500 ms`) to eliminate excessive API polling bursts.
   - Displays actual `Direct Syslog` state (`active` / `stale` / `awaiting events` / `unconfigured`) instead of a static label.
5. **Regression Tests** (`apps/service/tests/test_phase50_syslog.py`):
   - **5 / 5 passed in 0.25s** (added `test_time_bucketed_dedup_and_forwarder_retries`).

## Permanent Secure Transport Recommendation

For ongoing production monitoring, prefer either:
- **Local HTTPS Edge Relay** (Kali `192.168.1.8:5514/udp` → outbound HTTPS `https://52.184.97.227.sslip.io`), **or**
- **WireGuard / private VPN tunnel** between home LAN and Azure VM so UDP `5514` is never exposed to the public Internet.
