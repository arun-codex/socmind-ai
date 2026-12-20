# SOCMind 5.4 — Airtel firmware WAN parser

Base: 76db6ed0857158baf5203aa27a8fc272c2e1e173 (5.3 review foundation).
Branch: feature/socmind-5-4-airtel-telemetry.
This is an offline parser milestone, not production release or unattended authentication.

## Router discovery
Owner-authenticated browser, Airtel AAP4221ZY_R_1.11. Observed rendered
WAN frame /cgi-bin/traffic_wan_frame2.cgi under the normal Traffic Status page.
Exact observed cell IDs: Connect_Interface_N, If_Conn_Uptime_N,
SendPackets_count_N, SendErrs_count_N, SendBytes_count_N,
RecvPackets_counts_N, RecvErrs_counts_N, RecvBytes_counts_N.
The DOM refresh can momentarily be blank. Such a frame is rejected.
PPPoE internet counters are kept separate from IPoE. Connection uptime
is not system uptime, and negotiated interface link rate is not throughput.

## Verification
2026-12-20: five complete browser observations over 59.409 seconds,
one transitional empty frame rejected. Offline replay through the parser
passed. Average observed download/upload 5046.68 / 152.32 kbps.
No raw real device records or credentials included in source/tests.
Five parser unit tests and six existing polling core unit tests passed;
parser compiled. No full backend or UI build run in this parser-only phase.

## Integration boundary
parse_wan_fields accepts rendered field text from a verified read-only
transport and returns typed counters. canonical() emits only WAN byte
fields. It never authenticates, fetches pages or asserts authentication.
bandwidth_kbps computes interval averages, returning no rate for
nonpositive elapsed time, unchanged interface uptime, resets or
interface changes. The browser observations are not collector uploads.

## Remaining gates
Obtain independently trusted router certificate/CA and valid hostname
identity; the observed certificate could not be verified for the router
IP. Confirm supported owner-authorized background authentication and
revalidate expiry/renewal. Do not disable TLS checks, copy browser
cookies into the collector, or guess endpoints. Integrate a verified
transport before collecting all other status fields or claiming live
polling. Run at least five genuine authenticated collector-to-isolated
API/PG16 cycles, full regressions and seven-tab browser verification.
No production API writes, deployment, public port changes, or main merge
in this phase. Preserve the existing syslog and wlan0 collectors.
