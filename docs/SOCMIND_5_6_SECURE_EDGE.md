# SOCMind 5.6 — Secure edge monitoring (local review)
Base 76a91c9; isolated worktree, no frontend/backend changes, no push or
Azure deployment. Router settings and original collectors unchanged.

## Approach
The Airtel HTTPS CA is still unresolved, and the visible router UI offered
no SNMP setting. This is an alternative telemetry source, NOT authenticated
router-wide polling. The new secure_edge_syslog.py binds solely to the
specified address on 192.168.1.0/24 (default 192.168.1.8:5514 UDP), permits
only the configured router IP (default 192.168.1.1), rejects oversized
datagrams, and rate limits. UDP source IP filtering is not cryptographic
authentication; a LAN sender may spoof it. No firewall changes.
Existing parser classifies events, but the local relay discards raw text,
MAC/IP strings, tokens and other message content before persisting.
A local 0600 random key creates bounded time-bucketed fingerprints.
Private SQLite queue persists up to 500 pending events and 2000 recent
fingerprints by default. Oldest entries drop on capacity, reported in
runtime counters. It uses receipt timestamps, not assumed router time.
No cross-collector fingerprint equivalence; do not operate overlapping
direct/relay forwarding for the same events. Retries are at least once;
an ambiguous successful response can cause backend occurrence increments.
The synchronous HTTPS forwarder can lose some UDP datagrams during outage;
no guaranteed delivery. A permanently rejected batch needs operator action.
Upload mode requires explicit approval flag, HTTPS origin, scoped router
token and asset UUID. Uses only existing router_syslog source and security
events; never sets router_auth_session or writes router polling metrics.
Existing UI may still group both Syslog sources under its Syslog label.
No credentials or Azure URL are installed by this phase.

edge_network_observe.py is a separate local-only diagnostic, not a new
uploading collector. Measures only named interface counters, neighbor
cache (MAC-dedup, reachable/probing/stale, multicast excluded), gateway
ping and radio link. No packet capture, browsing history, scans or
credentials. Does not change existing Wi-Fi cron. Local counts do not
represent all router clients. Router CPU/RAM/cellular/WAN totals remain
unavailable without a supported source.

## Actual local tests
- 30 focused tests passed (8 new tests plus prior Syslog/polling/WAN tests).
  Actual ephemeral loopback UDP receiver accepted allowlisted fixture,
  rejected wrong source and oversized datagram, deduplicated repeat.
  Mock HTTPS 503/403/200 verified queue persistence and acknowledgement.
  No actual production API traffic or real router event tested.
- Live wlan0 diagnostic: 4076.41 kbps down / 59.90 kbps up;
  gateway 0.834 ms, 0% loss on 3 pings; signal -55 dBm, 5180 MHz,
  negotiated RX/TX 1170/585 Mbps, 3 observed neighbors (2 reachable,
  1 stale). Rates are short-window observations, not maximum speeds.
- Exact LAN UDP bind tested successfully. New systemd unit verified,
  installed in user directory and started (active, disabled at boot).
  Listener in observe mode confirmed at 192.168.1.8:5514, pending=0
  at initial check. No genuine router datagrams verified yet.
- Full backend regression not rerun (prior 5.5 missing joblib);
  no UI or production build changes.

## Owner-approved real event test
Current router destination is not modified. Confirm current router remote
destination in UI and preserve its original IP and port. A temporary test
may interrupt direct delivery to Azure. With explicit approval only,
set remote destination to 192.168.1.8 UDP 5514, keep existing categories,
observe for a bounded window, then restore original IP/port. Do not send
synthetic logs to production or upload collected local test events.
Reserve stable LAN IP only with separate approval; DHCP change may break
the bind and router delivery. To permanently switch, verify staging API,
dedicated scoped token, source behavior, backups and security review;
then obtain explicit approval for cloud forwarding and router settings.

Local status:
  systemctl --user status socmind-secure-edge.service
  journalctl --user -u socmind-secure-edge.service -n 20 --no-pager
Stop:
  systemctl --user stop socmind-secure-edge.service
Restart only with same local settings:
  systemctl --user restart socmind-secure-edge.service
Rollback:
  systemctl --user disable --now socmind-secure-edge.service
  Remove only the new unit, daemon-reload, and retain private state for
  review. Restore original router remote destination if it was changed.
  No existing collector, token or firewall rule should be removed.

Release HOLD: real router delivery and staging end-to-end validation
remain outstanding. No production approval or deployment.

## Owner-approved live local Syslog test (2026-12-20)
Owner explicitly approved a temporary destination change and restoration.
Original router UI verified Active, Local File and Remote, 52.184.97.227:5514.
Changed only destination IP to 192.168.1.8 and verified persisted on reopening.
Receiver baseline pending=0; actual local delivery produced 8 accepted
unique events (all router_system, low severity), 32 duplicate packets
suppressed, 434 rejected packets, 0 queue-capacity drops at final stats.
Queue read-only query verified 8 pending sanitized metadata-only rows;
first/last accepted at 15:28:34 and 15:29:04 UTC. Rejection count combines
source, rate limit and parse checks; cause not measured, no raw logs retained.
Ended observation early after acceptance and burst, restored original
52.184.97.227:5514, reopened UI and verified IP/port, Active, and original
mode. Local observation remains active, not boot-enabled. No upload
configured, no production API writes; Azure receipt after restore not
independently checked. Real LAN delivery proved, not encrypted or
cryptographically authenticated router identity. Production relay still
HOLD until rejection diagnostics and real staging ingestion validation.
