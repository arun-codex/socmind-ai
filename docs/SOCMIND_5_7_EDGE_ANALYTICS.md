# SOCMind 5.7 — local edge analytics and reliable processing
Base c5086fe; separate worktree. UI/backend unchanged, no push, no Azure
deployment or router setting changes.

## Improvements
- Detailed receive counters distinguish source, oversized datagrams,
  rate limiting, empty, invalid PRI, binary, malformed, parse and storage
  errors. First matching reason wins; capacity eviction separately tracked.
- Bounded monotonic token bucket 50/s, burst 200, source-IP filter remains.
  Socket receive buffer requested 512 KiB; actual OS allocation may vary.
  Not a lossless receiver: UDP and SQLite or kernel overload can drop
  packets before receipt. Counters account only for observed datagrams.
- Standard protocol marker classification for DHCP, WAN, WLAN, remote
  management, firewall, NAT, NTP, DDNS and maintenance, fallback to
  prior classification. Synthetic fixtures only, NOT a verified Airtel
  proprietary schema. No raw message/identity/secret stored or exported.
- Upload worker uses separate SQLite connection and HTTPS client
  (certificate checks, no redirects/proxy). Acknowledges by immutable event
  key instead of row number, preventing stale acknowledgement of another
  queued event after overflow. No real upload performed. Retry at least
  once semantics remain; backend may count ambiguous retry twice.
  Permanent rejected batch requires operator review; no silent discard.
- Local analytics: bounded sample series with median, nearest-rank p95,
  min/max, valid/missing counts, cautious packet-loss and signal
  observations. Nonzero ping exit status allowed for loss output,
  missing data never fabricated as zero. Pending queue summary is not
  full historical network analytics. No packet contents, active scans,
  identities or credentials. Link and neighbor estimates are local only.

## Actual verification
- 43 targeted tests passed; 13 new parametrized/independent test cases.
  Tests include socket sender/invalid/oversize filtering, token-bucket
  refill, diagnostics reconciliation, known protocol fixtures, missing
  metrics, queue summary, and slow mocked upload while receiver writes.
- Local real UDP loopback burst of 450 synthetic DHCP datagrams: 202
  accepted, 248 rate-limited, 0 duplicate, 0 capacity drops, 450 accounted
  for. No production request. This is not a physical-router burst test.
- 3 live wlan0 samples (2 s byte-counter windows and 3 pings each):
  median download 4206.21 kbps, upload 141.48 kbps, latency 0.832 ms,
  maximum of three latency averages 1.484 ms, loss 0%, signal -54 dBm,
  three observed neighbors. Short sample, not long-term baseline.
- Prior eight genuine router events remained queued private, all
  router_system and low. Raw contents were deliberately discarded in
  5.6; cannot retrospectively diagnose its 434 rejected datagrams or
  reclassify old events. No new router test in 5.7.
- Python compile and git diff --check passed.
- Updated only new LAN observation service on Kali. Saved previous scripts
  under ~/.local/share/socmind-secure-edge/rollback-5-6.aQQEEc.
  Restart active at 192.168.1.8:5514, mode observe, unit boot-disabled;
  new counter schema verified and all 8 queued rows retained.
  Existing cron, UI, firewall, router and Azure unchanged.
- Full backend suite not rerun; prior joblib collection error unresolved.
  No full build, UI E2E or authenticated WAN claims.

## Local usage
  cd /mnt/Projects/SOCMind-Ai-5-7
  python3 collector/edge_network_analytics.py --interface wlan0 --samples 3
  python3 collector/edge_network_analytics.py --pending-syslog
  journalctl --user -u socmind-secure-edge.service -n 10 --no-pager

Rollback only local relay code (preserve state):
  dest="$HOME/.local/share/socmind-secure-edge"
  cp -p "$dest/rollback-5-6.aQQEEc/secure_edge_syslog.py" "$dest/"
  cp -p "$dest/rollback-5-6.aQQEEc/edge_network_observe.py" "$dest/"
  systemctl --user restart socmind-secure-edge.service

HOLD for production: further actual router burst observation and approval
before router settings changes, isolated authenticated staging API test,
token scope, backend regression and production deployment approval.
