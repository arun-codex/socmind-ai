# SOCMind AI 5.8 — Local Unified SOC Intelligence

## Release status
Isolated branch feature/socmind-5-8-unified-intelligence based on 9c40a6f.
Local implementation only. No Azure deployment, GitHub push, router settings,
existing Syslog service, collector tokens, database schema or frontend changed.
The current production UI cannot display these new local findings yet.

## Architecture
edge_network_observe.py samples wlan0 counters, gateway ICMP and connected
radio, and optionally computes local HMAC pseudonyms for observed unicast
neighbor MACs. It does not scan other devices. edge_soc_intelligence.py combines
these samples with a read-only copy of already sanitized pending Syslog metadata
and writes private, bounded SQLite state. No API calls, raw packets, raw
management pages, IPs, MACs, credentials, or cookies are stored by the engine.
The local pseudonyms are linkable on this device only; they are not anonymous
against an actor with the key. The key is kept in a separate 0600 file.

## Detection and priority
- Baselines: last 120 accepted normal/warm-up values, maximum age 7 days, at
  least 12 values per metric before median/MAD (6 scaled MAD and metric-specific
  minimum deviation) detection. High latency >=50 ms, loss >=30%, weak signal
  <=-80 dBm have absolute heuristics even during warm-up. Values are local,
  not WAN aggregate. Bandwidth anomaly floors are 5000/3000 kbps down/up.
- Performance findings require 3 consecutive abnormal observations; 2 normal
  observations recover a finding. Missing values reset streaks, not findings;
  evidence older than 180 seconds is stale. Baseline anomalies are excluded
  from training. Counter resets result in missing rates, not false zeroes.
- Device discovery uses the existing neighbor cache (dual-stack MAC dedup).
  First 3 nonempty inventories establish known devices. A subsequent new
  pseudonym must appear in 2 consecutive inventories before review. Absence
  is not physical disconnect; MAC randomization can create new pseudonyms.
- Syslog correlation uses distinct event fingerprints of locally observed
  pending metadata in a 5-minute window. Three medium/high/critical firewall
  or remote-management events create a medium review; at least two of each
  category creates a high review. These are category overlaps, not verified
  attacks. Routine DHCP, WLAN, and other categories do not raise security
  findings. A WAN/maintenance event overlapping sustained gateway latency/loss
  creates a medium operational-context finding, not causal attribution.
- Priority: high (correlated security review), medium (security review or
  gateway performance/context), low (bandwidth/radio/newly observed device).
  Nothing automatically becomes critical; no blocking, scanning, or remediation.
  Findings sort open before stale and high before medium before low. Review
  windows end after two nonmatching observations; this is not remediation.
- Pending queue read failures are distinguished from an empty queue. The queue
  is not complete history, and events uploaded/evicted before observation can
  be missed. Existing 5.7 dedup is local, not global. No new router log burst
  was requested or generated.
- State: up to 10,000 metric samples, 10,000 distinct events, 512 devices,
  120 baseline values per metric, 2,000 transitions; 7-day record retention
  applied per successful cycle. Active rules are fixed/bounded. No raw message
  text retained; unknown categories/severity or invalid timestamps skipped.
  SQLite file may retain allocated pages, not guaranteed secure deletion.

## Install / operate (Kali)
From the review worktree:
```bash
install -d -m 700 ~/.local/share/socmind-edge-intelligence ~/.config/systemd/user
install -m 600 collector/edge_soc_intelligence.py collector/edge_network_observe.py ~/.local/share/socmind-edge-intelligence/
install -m 600 collector/socmind-edge-intelligence.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user start socmind-edge-intelligence.service
systemctl --user status socmind-edge-intelligence.service
python3 ~/.local/share/socmind-edge-intelligence/edge_soc_intelligence.py status
```
Local service installed and started for testing; boot enablement remains
disabled. Existing socmind-secure-edge.service remains active. To opt in to
automatic user-session startup: systemctl --user enable socmind-edge-intelligence.service.
Use restart/stop for this service only. To uninstall without deleting evidence:
```bash
systemctl --user disable --now socmind-edge-intelligence.service
rm ~/.config/systemd/user/socmind-edge-intelligence.service
systemctl --user daemon-reload
```
State remains at ~/.local/state/socmind-edge-intelligence/. Do not run concurrent
manual observation while the service is active; status is safe. On observation
failure the service retries; do not treat old data as current.

## Verification
- 15 Phase 5.8 tests + 37 focused regression tests: 52 passed in 1.11s.
  Tests cover median/MAD, warm-up, sustained spikes, recovery, missing data,
  sample gaps, pseudonym review, benign events, dedup, cross-source temporal
  context, replay prevention, permissions, restart, read-only queue, retention.
  Synthetic scenarios did not enter real state or Azure.
- Python compile, git diff --check and systemd unit verification passed.
- Full backend suite attempted: 11 collection errors because system Python
  lacks joblib, same pre-existing environment blocker. No full-suite pass
  claimed. Frontend was not changed or rebuilt.
- First 2 real local samples on Dec 20, 2026: download 4406.22 / 4182.17 kbps,
  upload 104.02 / 68.82 kbps, gateway latency 0.828 / 0.836 ms, 0% loss both,
  signal -54 / -53 dBm, 4 observed neighbors both. Zero review findings.
  Baseline still warming up. Imported 8 previously captured router_system
  metadata events, none in recent 5 minutes, no new genuine security incident.
  Real-world detection accuracy not established by these observations.
- Local service active and disabled at boot; previous Syslog service active.

## Deployment / rollback
Keep current Azure deployment untouched. This is an edge-only feature with
no production API integration. A later approved release must define an
authenticated, tenant-scoped ingestion contract, persist source-labeled
idempotent findings, map to existing incident UI without redesign, and test
against staging PostgreSQL before any production change. To roll back locally,
stop/disable only the new service and keep its private state for review; the
5.7 observation and Syslog collectors remain intact.
