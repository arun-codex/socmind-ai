# SOCMind 5.5 — Continuous Airtel polling candidate (HOLD)
Base aa61362, separate worktree. No UI/backend changes, no production writes,
no GitHub push, no Azure deployment or router configuration changes.

## Implementation
airtel_browser_poll.py uses the known Airtel WAN frame and bounded DOM field
allowlist from 5.4, with a dedicated 0700 Chromium profile on Kali. Strict
TLS verification is mandatory in HTTPX and Chromium; Chromium sandbox
enabled, no insecure certificate flags. No credentials or cookies are
extracted, logged or forwarded. Browser authentication is owner-interactive.
Only the two WAN byte counters pass the normalization boundary. Other router
metrics and automatic login/renewal remain unsupported by this adapter.

Preflight requires a trusted CA and a credential-free HTTP 401/403 on the
observed WAN frame. A 200, redirect or other response is an unresolved
firmware-authentication gate, not evidence of denial. Even a 401/403 is
a candidate negative control, not sufficient proof of this firmware's
session semantics. Confirm it with a fresh browser context and owner login
before approving uploads. The live page must refresh; initial, missing,
blank, duplicate or reset frames are rejected. Frozen frames signal expiry.
Use only the normal router UI; never disable TLS or export session cookies.
The browser-based candidate requires a logged-in graphical session and
manual reauthentication when the session expires; it is not unattended
authentication. Systemd restarts do not replace a valid router login.

Modes:
- diagnose: strictly verified HTTPS and credential-free negative control.
- observe: up to five fresh observations by default, no API writes.
- upload: explicitly gated by SOCMIND_AIRTEL_UPLOAD_APPROVED=true,
  dedicated scoped token, asset UUID and an approved staging API URL.
  Reuses the 5.3 bounded private queue and HTTPS retries.
  Never enable for production before genuine staging validation and approval.

## Local installation (performed, not enabled)
Installed only the new socmind-airtel-browser-polling.service plus files
under ~/.local/share/socmind-airtel-polling and private config directory
~/.config/socmind-airtel-polling. Venv uses existing system packages,
no package installation. systemd-analyze --user verify passed; service is
disabled and inactive. No polling.env or token provisioned. Existing services
not modified. Host user systemd manager already reports degraded.
The service requires graphical-session.target and the imported desktop
environment; confirm actual GUI startup and browser sandbox before enable.

## Owner actions
1. Obtain the CA/issuer from independently trusted Airtel/vendor material,
   verify router certificate matches 192.168.1.1, and establish trust in
   the dedicated Chromium environment through normal trust configuration.
   Do not trust a certificate solely because it was presented by the router.
2. Put the verified CA bundle in a local private location.
3. In a local terminal:
   export SOCMIND_ROUTER_CA_BUNDLE=/actual/private/verified-router-ca.pem
   cd /mnt/Projects/SOCMind-Ai-5-5
   python3 collector/airtel_browser_poll.py diagnose
4. If preflight succeeds, run:
   python3 collector/airtel_browser_poll.py observe --samples 5
   Log in privately in the new window, open Traffic Status > WAN,
   keep its normal refresh active. This is strictly local, no uploads.
5. After genuine endpoint/auth proof, provision a separate polling token
   on a staging instance. Create 0600 polling.env in the new config dir,
   setting SOCMIND_ROUTER_CA_BUNDLE, SOCMIND_API_URL (staging HTTPS),
   SOCMIND_COLLECTOR_TOKEN, SOCMIND_ROUTER_ASSET_ID,
   SOCMIND_POLL_INTERVAL_SECONDS=30, SOCMIND_AIRTEL_UPLOAD_APPROVED=true.
   Run foreground upload against staging first. Only then start the unit.
   systemctl --user start socmind-airtel-browser-polling.service
   systemctl --user status socmind-airtel-browser-polling.service
   journalctl --user -u socmind-airtel-browser-polling.service -n 30
   systemctl --user stop socmind-airtel-browser-polling.service
   Enable only after actual successful verification.
6. Rollback: disable --now only this new user service; remove its unit
   and run systemctl --user daemon-reload. Retain private queue and profile
   until reviewed. Revoke only the dedicated polling token if provisioned.

## Verified results
- Actual Kali TLS handshake with system trust: failed, unable to get local
  issuer certificate. Diagnose exited 78; unapproved upload exited 78.
- New adapter tests 6/6, WAN parser 5/5, collector core 6/6 passed;
  17/17 targeted; compile passed. All mock tests only.
- Systemd unit verified and disabled/inactive. No authenticated browser
  launched and no real uploads performed in 5.5.
- Full pytest attempted using local disposable SQLite, blocked during
  collection by missing joblib (11 collection errors, exit 2).
  No full regression/build/Playwright UI pass claimed.
- Actual authenticated service-to-staging cycles 0/5. Five prior 5.4
  browser samples were not collector uploads. No production API requests.

## Release gate
HOLD until TLS and firmware-specific authorization verified, five real
authenticated staging API/PG16 cycles, session expiry and renewal behavior,
source isolation, all remaining metrics and complete release tests.
