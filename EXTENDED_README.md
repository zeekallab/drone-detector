# Drone detector — extended documentation (v0.13.0)

## Logging and finding delivery — v0.14.0

`alert` is now **`manipulation_detection`**. Update searches/dashboards to use the
new name. `event_type`, `evidence`, and `protocol` retain their names.

- `detection`: first confirmed protocol observation.
- `update`: routine activity, at most once per 60 seconds by default.
- `manipulation`: prompt record for a newly observed finding description, once
  per description per protocol/connection. Repeats wait for an update or final.
- `final`: close/timeout summary only when activity or findings remain unreported.

A flight change alone does not create an immediate record. SDK commands share
one host-pair summary while contributing connections remain active; its final
record is emitted when the last contributing connection closes. Wi-Fi
uses BSSID scope and flushes on inactivity or shutdown. The scopes are local to
each worker; cluster video identity sharing does not aggregate attack state.
A rare connection confirmed by multiple protocol parsers has separate protocol
records. Final timestamps represent flush time, not flight time; `video_active`
in a final record means video was observed during the summarized activity.

ARP evidence is checked on the next eligible drone packet and on close;
ARP packets alone do not initiate a drone row. Capture visibility, thresholds,
and timing still determine whether a finding qualifies. Accelerating replay
can change which thresholds are met. These indicators do not prove takeover.

`DroneDetector::log_interval` controls routine updates.
`DroneDetector::immediate_detections=F` disables prompt finding records;
`DroneDetector::final_updates=F` disables final summaries. Both default to `T`.
Disabling both restores the legacy shared minute gate and can hide short-lived
findings. The default is recommended. Legacy threshold regression tests explicitly
use that compatibility policy; `tests/test_logging_policy.py` tests defaults.

Earlier version notes and validation counts below describe their original
release; the policy above supersedes earlier minute-only logging descriptions.

[Back to the project overview](README.md)

## What's new — v0.13.0

Confirmed Tello SDK drone/controller pairs are shared across cluster workers by
`cluster.zeek`, loaded by the default package. This fixes the worker-local
correlation limitation for video and SDK command identification. The video parser,
protocol confirmation, field layout and rate limits are unchanged.

## Cluster correlation

The full package automatically loads `cluster.zeek`. Standalone Zeek keeps local
pair learning without network publication. In a cluster, the worker that confirms
SDK state publishes the ordered drone/controller pair and observation time via
`Cluster::publish_hrw` to a proxy, which relays it to the worker topic. Workers
never rebroadcast imported evidence. No packets, video payloads or log records
are sent by this mechanism.

Pairs publish initially and refresh at most once every 10 seconds per originating
worker/pair. The receiving and publication caches each retain at most
`DroneTello::max_known_pairs` entries (default 1,024). Imported evidence cannot
roll back a newer observation, survives for at most `correlation_age` (120 seconds
by default), and is rejected if more than five seconds ahead of the receiving
node's clock. Keep cluster clocks synchronized. Omitted evidence due to a storage
bound sets the existing `activity_limited` warning on subsequent SDK records.

```zeek
# Optional tuning after loading the full package:
redef DroneTello::pair_publish_interval = 10secs;
```

The interval must be positive and shorter than `correlation_age`. A working Zeek
cluster backend and proxy pool are required. If a proxy is unavailable, local
pair learning still works; subsequent SDK state retries publication. Evidence
can take up to the refresh interval to reach a newly connected worker; very short
streams or missing/reordered messages may still be missed. This is best-effort
sharing of observed protocol evidence, not authentication or persistent state.
SDK command histories and counters remain worker-local; this change does not
provide cluster-wide maneuver/churn aggregation or ARP correlation.

Validated with Zeek 9.0.1: four real Broker-connected processes (manager, proxy,
SDK worker, video worker), synthetic UDP-content events split between workers,
one video log record, publication throttling/refresh, expiry, out-of-order input,
and receiver bounds. Run `python3 tests/test_cluster.py` separately from the
normal suite; it requires local loopback sockets. Live Corelight validation is
still required. [Validation results](validation/v0.13.0-results.md).

## Earlier updates — v0.12.2

`sdk_related_uids` is omitted when empty or when it only repeats the record's
`uid`. If any tracked contributing UID differs, the full tracked set is retained,
including a singleton containing a different UID. Tracking bounds and the
`activity_limited` warning remain unchanged.

## Earlier updates — v0.12.1

Tello SDK flight telemetry is trimmed to height, time-of-flight distance and
battery status, with original values and units. All existing detection, freshness
and rate-limit behavior is retained. MAVLink output is unchanged.

## Earlier updates — v0.12.0

- **Readable flight telemetry:** renames `telemetry` to `flight_telemetry`.
  MAVLink output groups GPS coordinates, sea-level `altitude` in meters, `motion`,
  `battery_status` and decoded `mode` in a compact object.
- **Less clutter:** omits observation timestamps, message sources, armed state,
  relative height and redundant flight metadata from MAVLink presentation.
  System/component IDs appear only when a snapshot contains multiple sources.
- **Battery and motion:** prefer fresh battery-specific percentages over aggregate
  readings. Round displayed speeds to two decimals; nonzero magnitudes below
  0.01 display as +0.01 or -0.01, while exact zero stays zero.
- **Safe presentation changes:** timestamps and original precision remain internal
  for freshness and anomaly checks. `telemetry_limited` appears only when true.
  Migrate searches using the old field/nested paths; see the schema below.

## Earlier updates — v0.11.0

- **One place for detections:** all three MAVLink anomaly indicators now appear
  as readable descriptions in `manipulation_detection`, alongside the existing detections.
- **Simpler output:** removes the separate `anomaly_indicators` field. Update
  searches that used it to search `manipulation_detection`; thresholds and minute limits are unchanged.
- **ARP and Wi-Fi enabled by default:** ARP interception and the Wi-Fi modules
  (drone AP inventory, Remote ID, deauthentication bursts) load with the package.

## ARP and Wi-Fi alerts (enabled by default)

Both load with the package; no extra `@load` line is needed. Both write detections
into `manipulation_detection` in `drone.log`.

**ARP** fires only when one IPv4 broadcast domain's ARP and the drone flow reach
the same worker. Routed feeds may omit ARP; do not combine overlapping networks.
Legitimate proxy ARP can resemble interception. [Details and exclusions](#arp-interception-pattern).

**Wi-Fi** reads 802.11 frames from a monitor-mode (radiotap) capture interface, or
from raw 802.11 forwarded inside GRE protocol 0x8200 (plain, or wrapped in VXLAN on
`DroneRadio::vxlan_ports`, default UDP 4789), with an optional GRE key carrying
channel and signal. GRE to any destination is accepted unless `DroneRadio::gre_decoys`
lists the allowed ones. It
logs a drone access-point inventory (`protocol: 802.11`), Remote ID broadcasts
(`protocol: remote-id`) and deauthentication bursts. An ordinary Ethernet mirror
has no 802.11 frames, so it simply logs nothing. The input uses `raw_packet`, which
runs per packet; turn it off on sensors that never see wireless frames:

```zeek
redef DroneRadio::enabled = F;
```

Live Corelight compatibility/performance for the Wi-Fi input is unvalidated.
[Details and capture testing](#wireless-deauthentication-burst).

## Earlier updates — v0.10.0

- **Rapid replay-like control alert:** detect bursts of repeated, checksum-valid
  binary Tello joystick messages whose copies arrive 10 ms to under 2 seconds apart.
- **Distinct-message threshold:** require 20 repeat observations involving at
  least 10 distinct complete payloads within 10 seconds, on a confirmed direction.
- **Replay coverage:** all six Replay captures now alert; they did not meet the
  existing older-replay rule. No extra rows or rate-limit exceptions are introduced.
- **Evidence and limits:** two new counters describe rapid repeats. Capture
  duplication can resemble replay; this is not proof of accepted commands or takeover.
  See [Replay review](docs/replay-review.md).

## Additional capture coverage — IP spoofing

All ten UVic ISOT IP-spoofing captures already trigger the existing **replay-like
control traffic** alert for checksum-valid Tello joystick messages. No additional
spoofing rule or runtime complexity is needed for these samples. This detects the
control pattern, not proof of a forged sender or takeover.
[Findings, attribution and reproduction](docs/ip-spoofing-review.md).

## Earlier updates — v0.9.0

- **Control source-port churn alert:** detect validated SDK commands using many
  source ports for the same drone/controller pair; enabled by default.
- **Patterns survive port changes:** SDK maneuver history now spans connections
  within an ordered host pair, closing the gap in all eight Unauth captures.
- **Quieter command logging:** at most one SDK command summary per minute per
  host pair. Summaries carry command counts and bounded contributing UID evidence.
- **Earlier-port replies:** count recognized replies at host-pair level after a
  recent validated command; do not claim unique request/reply matching.
- **Measured coverage:** all eight Unauth captures alert, with total output reduced
  from 57–223 rows to 9–33. [Review and limitations](docs/unauth-review.md).

## Earlier updates — v0.8.0

- **Video presence:** default-enabled Tello SDK H.264 detection writes
  `video_active=true` and `video_codec="H264"` in the existing `drone.log`.
- **Corroborated evidence:** require recent SDK telemetry for the same drone and
  receiver, plus H.264 parameter sets, an IDR slice and distinct slice prefixes.
  UDP/11111 or a `streamon` command alone does not identify video.
- **Quiet reporting:** one video-flow observation on confirmation, then at most
  once per minute per connection. Video is an observation, not an attack alert.
- **Coverage:** two selected Video captures pass. This identifies a transmitted
  stream, not proof of FPV piloting, viewing, or universal drone-video coverage.

## Earlier updates — v0.7.0

- **Repetitive maneuver alert:** flag sustained opposing Tello SDK movement or
  rotation requests on a command flow correlated with recent drone telemetry.
  Enabled in the default package; no additional module is needed.
- **Response context:** count observed `ok`, `error` and `unknown command`
  replies without treating them as proof of a successful maneuver or takeover.
- **Injection capture review:** six of eight UVic injection captures meet the
  behavioral rule; two have ordinary-looking command sequences that remain
  unflagged. See [findings and limitations](docs/injection-review.md).

## Earlier updates — v0.6.0

- **Optional MITM signal:** correlate repeated reciprocal ARP claims with a
  confirmed drone flow and append an **ARP interception pattern** to `manipulation_detection`.
- **Evidence fields:** show the claiming MACs and affected IPs in the existing
  minute-limited `drone.log`; no trusted-controller list is required.
- **Capture validation:** reviewed all 12 UVic MITM captures; 11 meet the rule,
  with one one-sided case explicitly outside coverage. Three normal flights
  produce no alerts. See [MITM findings](docs/mitm-review.md).
- **Explicit opt-in** at the time (enabled by default since v0.15.0): needs one local
  IPv4 broadcast domain's ARP and drone traffic on the same worker. See requirements below.

## Earlier updates — v0.5.0

- **New `manipulation_detection` field:** human-readable replay-like and malformed-control findings
  in the existing minute-limited `drone.log`.
- **Binary Tello identification:** validate declared length, header CRC8 and frame
  CRC16 before evaluating joystick replay/integrity patterns.
- **Wireless alert** (opt-in at the time; enabled by default since v0.15.0): deauthentication
  bursts and EAPOL context from 802.11 frames; not a claim of successful password cracking.
- **Documented alert definitions:** see the [alert reference](#alert-reference)
  for descriptions, thresholds, examples and input requirements.

## Earlier updates — v0.4.0 and v0.3.0

- **Tello SDK support:** detect repeated structured status messages and correlate
  commands with recently observed drone/controller pairs. Record battery, height,
  orientation and raw motion values. v0.5.0 adds separate binary Tello identification.
- **Earlier, quieter logging:** keep one `drone.log`, emit on protocol confirmation,
  then update at most once per minute per connection by default. Final summaries are emitted only for unreported activity.
- **MAVLink flight telemetry:** report coordinates, altitude, battery, groundspeed,
  heading, climb rate, armed status and flight mode, with source identities and
  observation timestamps. Missing or stale measurements are omitted.
- **Control and interference signals:** summarize MAVLink control requests and ACKs,
  including RC/manual/offboard inputs, and flag position/altitude discontinuities
  or multiple controller system IDs targeting one system. These are investigation
  signals, **not proof of takeover**; signature authentication is not implemented.
- **Cleaner output and more validation:** verbose diagnostics are optional;
  94 synthetic scenarios pass, alongside real-capture regressions. Capture sources
  are credited below and in the fixture documentation.

See the [changelog](CHANGELOG.md) for release details and
[v0.10.0 validation](validation/v0.10.0-results.md) for evidence and coverage limits.

## Overview

Zeek scripts that write manufacturer-neutral **`drone.log`** records for:

- **Legacy DJI Phantom Vision control/telemetry**, over configured TCP ports.
- **Tello SDK status and correlated commands**, over configured UDP ports.
- **Tello SDK H.264 video**, correlated with recent SDK telemetry.
- **Binary Tello control traffic**, with validated framing and replay/integrity alerts.
- **MAVLink 1 and 2**, over configured UDP ports, with message-specific CRC validation
  and heartbeat-based role information.

`likely_manufacturer` is **DJI** for the legacy detector and **unknown** for
MAVLink; Tello SDK uses **DJI/Ryze**. `autopilot_software` may identify ArduPilot or PX4; that is software,
not a hardware manufacturer. MAVLink also serves rovers, boats, cameras and
simulators. A protocol match does not prove that a physical aircraft is present,
airborne, or carrying out an attack.

## Video observations

A confirmed video flow produces a separate connection record **in the same
`drone.log`**, with these fields:

```json
"protocol": "tello-video",
"video_active": true,
"video_codec": "H264",
"drone_host": "192.168.10.1",
"controller_host": "192.168.10.4"
```

Addresses are illustrative. Its `uid` and `id` identify the video connection;
SDK telemetry rows retain their connection IDs; command summaries identify the
triggering connection and list contributing UIDs. The receiver is
reported using the existing `controller_host` field; this does not authenticate
that host or prove it is actively steering. Join by host pair and time when
reviewing related control and video records.

The default module `scripts/video.zeek` is **custom code in this repository**.
It initially covers raw Annex-B H.264 over UDP to port 11111, as observed in the
Tello SDK captures. Three valid SDK state messages must first establish the
source/receiver pair, with that evidence refreshed within 120 seconds by default.
Video payloads must then contain basic H.264 SPS/PPS header evidence, an IDR
slice, and three distinct slice-bearing packet prefixes within 10 seconds.
Parameter-set checks include the forbidden bit, supported profile, reserved bits
and level range. This is bounded structural recognition, not full bitstream
validation or cryptographic authentication. The port and `streamon` alone never
trigger it; unrelated H.264 cameras without the SDK context remain unclassified.

The script inspects at most the first 128 bytes per candidate datagram, with a
4 MiB inspection budget per connection per minute. `inspection_limited` indicates
that a budget was reached. It does not reassemble or decode video, save footage,
extract images, or log resolution. Both selected captures were independently
identified offline as H.264 Main profile, 960×720.

`video_active=true` means qualifying video was observed **at that record's time**.
It is not a persistent session status, and no `false`/stop row is emitted when
traffic ends. A missing video field means no supported video observation on that
row, not proof that video is absent. Video observations do not set `manipulation_detection` by
themselves; optional enrichment such as ARP may still add its own finding.

```zeek
redef DroneVideo::ports += { 11111/udp };
redef DroneVideo::evidence_age = 10secs;
redef DroneVideo::prefix_bytes = 128;
redef DroneVideo::max_inspected_bytes = 4194304;
```

Telemetry and video can reach different workers when cluster correlation is available. See [cluster requirements](#cluster-correlation). Encrypted/proprietary RF links,
analog FPV, RTP/RTSP, other codecs, Tello's different binary video transport,
fragmented parameter sets/start codes and unsupported ports are outside this
initial coverage. A drone may stream while stationary, record without streaming,
or send video that nobody watches. **This is evidence of transmitted video, not
proof of FPV piloting.** [Capture review](docs/video-review.md).

## Alert reference

The optional **`manipulation_detection`** field in `drone.log` is an array of human-readable
findings. It is omitted when no alert threshold is met; a record can contain
multiple alert descriptions. These are **behavioral investigation signals**,
not proof that a drone accepted a command or that a takeover/password crack succeeded.

MAVLink position, altitude and multiple-controller findings also use this field;
see [MAVLink anomaly alerts](#mavlink-anomaly-alerts) for their exact descriptions.

### Replay-like control traffic

**Description:** Repeated older, checksum-valid Tello joystick messages suggest
reuse of captured control traffic rather than newly generated input.

The binary parser first requires three distinct valid frames in the same direction,
with consistent length, header CRC8 and frame CRC16. For joystick messages (`0x0050`,
type `0x60`) sent toward a configured control port, the default threshold is
20 delayed repeat observations covering at least five distinct complete payloads,
representing at least 50% of eligible control frames since the preceding log entry.
An identical payload must have been last seen 2–120 seconds earlier. Immediate
retransmissions, sequence number zero, constant stick-axis values, repeated queries,
and responses alone do not trigger this alert.

### Rapid replay-like control traffic

**Description:** A burst of repeated, checksum-valid Tello joystick messages
can indicate rapid replay of control traffic. This complements the older-replay
rule above, whose minimum age is two seconds.

```json
"manipulation_detection": ["Rapid replay-like control traffic: bursts of repeated checksum-valid Tello joystick messages"],
"binary_rapid_replayed_frames": 25,
"binary_rapid_replayed_distinct": 25
```

The same-direction binary parser must first confirm three distinct frames with
valid length, CRC8 and CRC16. Only joystick command `0x0050`, type `0x60`, sent
toward a configured control port is eligible. A complete payload hash must recur
**at least 10 milliseconds and less than two seconds after its last observation**.
Within a rolling 10-second window, require at least **20 repeat observations**
covering **10 distinct complete payloads**. An isolated duplicate, one repeating
payload, sequence number zero, unchanged stick axes, invalid checksums, or generic
repeated response/query traffic is insufficient. Copies under 10 ms apart are
excluded; this does not eliminate every capture-duplication scenario.

The detector latches a qualifying burst until the next eligible `drone.log`
record, then clears the pending alert. The rolling evidence may span log intervals.
`binary_rapid_replayed_frames` and `binary_rapid_replayed_distinct` count qualifying
repeat observations/distinct payloads **since the preceding record**, so an alert
can appear alongside counters lower than the rolling-window threshold. Distinct
counts combine the two direction-local sets; they are not global unique packets.
New finding types bypass the routine minute gate; unreported activity is flushed on close.

```zeek
redef DroneTelloBinary::rapid_min_age = 10msec;
redef DroneTelloBinary::rapid_max_age = 2secs;
redef DroneTelloBinary::rapid_window = 10secs;
redef DroneTelloBinary::rapid_min_frames = 20;
redef DroneTelloBinary::rapid_min_distinct = 10;
redef DroneTelloBinary::rapid_max_entries = 256;
```

A separate bounded short-lived cache avoids interference from the older replay
cache. Each direction retains at most 256 recent payload hashes, 256 rolling
repeat observations, and 256 interval-distinct hashes by default. Expired payload
hashes are pruned at most once per second on eligible traffic. Bounds can omit
observations; `binary_tracking_limited` indicates that information was dropped.
Use positive thresholds with minimum age below maximum age and sufficient cache
capacity. Both rules remain per connection and worker, not across connections.

**Interpretation:** delayed mirror duplication, retransmitting/replaying capture
infrastructure, or sender behavior can imitate this pattern. Checksums validate
integrity, not authorization or freshness. No drone responses are present in the
six reviewed Replay files, so they cannot establish accepted commands or physical
execution. Replays with modified payloads, unseen originals, changed connections,
insufficient diversity or different timing can evade these thresholds.
[Capture evidence and validation](docs/replay-review.md).

### Malformed control traffic

**Description:** Repeated Tello joystick messages have inconsistent declared
lengths or fail the full-frame checksum within an already confirmed binary stream.

The default threshold is three malformed joystick frames since the preceding
record. A valid header CRC is required before interpreting command/length fields.
Malformed traffic by itself cannot establish Tello identity. Damaged captures or
faulty senders can also cause this condition; compare capture quality and other evidence.

Example when both conditions are met:

```json
"manipulation_detection": [
  "Replay-like control traffic: repeated older, checksum-valid Tello joystick messages",
  "Malformed control traffic: repeated Tello joystick length or checksum failures"
]
```

Binary records use `protocol=tello-binary` and `likely_manufacturer=DJI/Ryze`.
The fields `binary_control_frames`, `binary_replayed_frames`,
`binary_replayed_distinct`, and `binary_malformed_control_frames` describe the
interval since the preceding log entry, while directional message totals remain
cumulative. `binary_tracking_limited` warns that bounded fingerprint tracking
omitted information. CRC validation does not authenticate a sender. The parser
identifies binary traffic but does not yet decode its flight-state measurements.

### Wireless disconnect burst on a drone network

**Description:** Repeated unprotected, non-retry Wi-Fi disconnect frames target a
**drone access point the inventory tracks**: one whose beacon or probe-response
SSID matches `DroneInventory::drone_ssids`, or whose BSSID has a
`DroneInventory::drone_ouis` vendor prefix. This can indicate disruption of the
drone's link or an attempt to provoke WPA handshakes. Two findings, counted
separately:

> Wireless deauthentication burst: repeated disconnect frames on a drone Wi-Fi network

> Wireless disassociation burst: repeated disconnect frames on a drone Wi-Fi network

Disconnect bursts on any other network are general Wi-Fi activity and never
reach `drone.log`; the separate [wifi-telemetry](https://github.com/zeekallab/wifi-telemetry)
package reports them for all networks in `wifi_findings.log`.

This alert is **loaded by default**. It needs 802.11 frames: a radiotap capture
interface, or raw 802.11 in GRE 0x8200 (plain or in VXLAN). An
ordinary Ethernet/IP mirror has no wireless management frames, so it logs
nothing there. The raw packet handler has higher processing cost (turn it off
with `redef DroneRadio::enabled = F;`); live Corelight support/performance has
not been validated.

The default is 20 distinct frames of one type within a 10-second bucket, counted
only after the inventory has seen that AP's beacon or probe response; disconnects
that arrive before the AP is known are not counted. The frame's address 3 must be
the tracked BSSID. Retry-marked frames, duplicate frame identities (addresses
and sequence control) within the bucket, protected management frames and frames
marked bad-FCS by radiotap are excluded. Deauthentication and disassociation have
separate buckets, so ten of each don't combine. EAPOL key frames on the AP's
network are counted as supporting context, **never as proof of password
guessing**. Normal handshakes alone do not trigger an alert. Offline password
cracking cannot be inferred from these captures.

The finding is added to the AP's existing inventory record (`protocol: 802.11`):
the first occurrence is a prompt `manipulation` record, and later bursts ride the
minute-limited updates. Once any disconnect or EAPOL frame has been seen, records
include `wireless_deauth_frames`, `wireless_disassoc_frames`,
`wireless_eapol_key_frames` and `wireless_peak_burst`. These count **since the
network's previous record** (they restart after each record), so the final
record flushes only frames not yet reported. Records omit IP connection ID and UID
because no IP connection exists for these management frames. An SSID is a claim
and can be spoofed; MAC transmitter addresses can also be spoofed and do not
identify an attacker. Tracking is bounded; a sticky `wireless_tracking_limited`
flag means counts may be incomplete.

**Migration from `wifi.zeek` (removed in v0.16.0):**

| Before | Now |
|---|---|
| `DroneWiFi::minimum_deauth_frames` | `DroneInventory::minimum_disconnect_frames` (applies to each disconnect type) |
| `DroneWiFi::burst_interval` | `DroneInventory::burst_interval` |
| `DroneWiFi::max_recent_frames` | `DroneInventory::max_recent_frames` |
| `DroneWiFi::max_networks` | `DroneInventory::max_emitters` (all tracked drone emitters) |
| `DroneWiFi::watched_ssid` (Tello only) | `DroneInventory::drone_ssids` / `drone_ouis` (any drone network) |
| A second 802.11 record per Tello BSSID, evidence `observed-tello-named-ssid+deauthentication-burst` | The finding on that AP's inventory record (evidence `drone-ssid`, `drone-vendor-oui`, …) |
| Finding text "…on a Tello-named Wi-Fi network" | "…on a drone Wi-Fi network"; plus a disassociation finding |

```sh
# From a separate output directory (the package loads the Wi-Fi modules):
zeek -r /path/to/radiotap-capture.pcap /path/to/drone-detector/scripts LogAscii::use_json=T
```

### Control source-port churn

**Description:** Repeated validated Tello SDK commands arrive from many UDP source
ports belonging to the same controller/drone host pair. This can indicate scripted
control using changing sockets, including the pattern in the Unauth captures.
Legitimate per-command sockets, NAT or reconnection behavior can look the same;
this is **not proof of unauthorized access** or multiple physical controllers.

```json
"manipulation_detection": ["Control source-port churn: repeated Tello SDK commands from many source ports to the same drone"],
"sdk_summary_scope": "host-pair",
"sdk_command_count": 20,
"sdk_source_port_count": 21,
"sdk_related_uids": ["Cexample1", "Cexample2"]
```

The default threshold is **10 distinct command source ports within 60 seconds**,
with their retained last-observation times spanning at least 10 seconds. Only
supported, grammar-valid commands correlated with recent SDK telemetry for the
same ordered host pair count. Replies, generic UDP traffic and unconfirmed peers
do not establish churn. Source IP or destination IP changes form separate pairs.

SDK command summaries now aggregate across connections and emit at most once
per minute per host pair. The triggering connection's `uid` and `id.*` are retained
for navigation; **they do not identify every contributing command**. `drone_host`
and `controller_host` define the aggregation key. `sdk_related_uids` lists up to
32 contributing command/response connection UIDs since the preceding summary.
The summary omits `orig_messages`/`resp_messages` because connection-relative
direction totals would be misleading across these flows.

`sdk_command_count` and `control_activity` describe commands since the last
summary. `sdk_source_port_count` is the **peak rolling distinct-port count observed
while processing commands since the last summary**, not an interval-only count;
its 60-second history can overlap an earlier summary. Maneuver and churn findings
are retained until the next eligible summary and then cleared, while bounded
rolling histories remain. Unreported commands/findings are flushed when the last
contributing connection closes. Cached pair history can survive a quiet gap until
its correlation timeout, so reconnects can retain the routine gate and reported types.

Recognized replies from the drone can return to an earlier port and still count
in the same pair summary, provided there was a validated command within 120
seconds and SDK peer evidence is fresh. Generic replies alone cannot establish
identity. Numeric battery replies and unsupported text are not counted in the
three existing response categories. Counts are observations, not uniquely matched
outcomes or proof of command execution.

```zeek
redef DroneTello::churn_min_ports = 10;
redef DroneTello::churn_window = 60secs;
redef DroneTello::churn_min_span = 10secs;
redef DroneTello::max_control_pairs = 1024;
redef DroneTello::max_source_ports = 128;
redef DroneTello::max_related_uids = 32;
```

State is bounded to 1,024 command pairs, 128 source ports per pair, 32 UIDs per
summary, 64 distinct activity strings, and 128 maneuver samples per axis. Idle
pair state expires after 120 seconds by default. `activity_limited` warns of
omissions. Pair-table saturation also raises that flag on SDK records for the
next correlation interval as a worker-wide warning, not attribution to that pair.

Telemetry, binary Tello and video rows keep their own connection-based limits;
this change is **not a single global row per drone per minute**. Evidence split
across workers, NAT that merges controllers, spoofed addresses, and loss of
telemetry remain limitations. [Unauth capture findings](docs/unauth-review.md).

### Repetitive maneuver commands

**Description:** Sustained opposing movement or rotation requests can indicate
scripted control, including command injection. Authorized automation or deliberate
pilot maneuvers can produce exactly the same pattern. The alert describes the
requests; it does not establish unauthorized access or actual aircraft motion.

```json
"manipulation_detection": ["Repetitive maneuver commands: repeated opposing Tello SDK movement or rotation requests"],
"sdk_repetitive_axes": ["forward-back", "yaw"]
```

The default package evaluates grammar-valid SDK commands only after three valid
SDK state messages establish a recent drone/controller pair. Within a rolling
60-second window on one ordered drone/controller host pair and axis, it requires at least 10 sampled
commands, eight direction changes, four commands in each direction, and a span
of at least 10 seconds. Commands less than 250 milliseconds apart on the same
axis are excluded from pattern sampling. Axes are `forward-back`, `left-right`,
`up-down`, and `yaw` (`cw`/`ccw`). Command magnitudes may differ.

Findings are retained until the next eligible record, then cleared. The rolling
command history remains available for ongoing-pattern detection. This preserves
the routine minute limit, with prompt new findings and a pending-activity final flush. `control_activity`
already summarizes exact observed requests. `sdk_repetitive_axes` identifies
which pattern met the threshold since the previous emitted record.

On SDK host-pair summaries, `sdk_ok_responses`, `sdk_error_responses`, and
`sdk_unknown_command_responses` count recognized replies since the last emitted
record. The fields are omitted when no reply was counted. Reply-only traffic
cannot establish identity. These are observed response counts, not uniquely
matched command outcomes: UDP duplication/loss and absent SDK transaction IDs
prevent reliable request-to-response attribution. They do not independently
raise an alert or prove physical execution.

```zeek
redef DroneTello::maneuver_window = 60secs;
redef DroneTello::maneuver_min_commands = 10;
redef DroneTello::maneuver_min_reversals = 8;
redef DroneTello::maneuver_min_each_direction = 4;
redef DroneTello::maneuver_min_span = 10secs;
redef DroneTello::maneuver_max_samples = 128;
```

Keep thresholds positive and sample capacity large enough for them. History is
bounded to 128 samples per axis per host pair by default; `activity_limited`
warns of omitted command information. Comparisons span UDP connections within
the pair, but do not span workers. Encrypted traffic, command-only captures without recent SDK state,
single dangerous commands, `rc` streaming, and other unsupported command forms
are outside this rule. Recent telemetry identifies a peer pair, not a trusted or
authenticated controller. [Review and validation](docs/injection-review.md).

### ARP interception pattern

**Description:** One MAC repeatedly claims both endpoints of an already-confirmed
IPv4 drone flow. This is consistent with ARP poisoning used for interception;
legitimate proxy ARP can produce the same pattern. It does not prove unauthorized
access, modified commands, or a successful takeover.

Loaded by default. For endpoints A and B, the same unicast MAC
must advertise A to B and B to A through ARP replies. Each direction requires
three sampled replies within the last 60 seconds, spanning at least two seconds.
The module retains at most one sample per second per claim and requires the
Ethernet source to match the advertised sender MAC. It does not infer drone
identity from ports, addresses, MAC vendors or ARP alone.

```json
"manipulation_detection": ["ARP interception pattern: one MAC repeatedly claims both endpoints of a confirmed drone flow"],
"arp_claimant_macs": ["c8:78:7d:96:67:d7"],
"arp_claimed_ips": ["192.168.0.102", "192.168.0.104"]
```

The example addresses come from the research captures; they are not hardcoded.
This appends evidence to drone records. A new ARP finding may prompt a row on
the next validated drone packet; ARP alone does not cause a new row.

```sh
# From a separate output directory (the package loads arp.zeek):
zeek -r /path/to/single-lan-capture.pcap /path/to/drone-detector/scripts LogAscii::use_json=T
```

```zeek
# Use the real MAC of a known legitimate proxy:
redef DroneARP::ignored_macs += { "02:00:00:00:00:01" };
redef DroneARP::minimum_claims = 3;
redef DroneARP::evidence_window = 60secs;
redef DroneARP::minimum_span = 2secs;
```

**Visibility:** requires both ARP and drone traffic from **one IPv4 broadcast
domain on the same worker**. State is not VLAN/interface-scoped; do not enable
across merged networks with overlapping addresses. A routed mirror may omit ARP,
and cluster distribution may split the required evidence. This module is disabled
by default; live Corelight deployment/performance is unvalidated.

Tracking defaults to 4,096 directed IP pairs, four MACs per pair and 128 time
samples per claim. `arp_tracking_limited` is a worker-wide warning of recently
omitted evidence, not proof that this flow exhausted the bound. Keep thresholds
positive and within the sample capacity; a window longer than two minutes exceeds
the idle-pair lifetime. A known proxy can be excluded with `ignored_macs`.
One-sided poisoning, IPv6 neighbor discovery and payload-only manipulation are
not covered. [Capture findings and limitations](docs/mitm-review.md).

### Thresholds and limits

```zeek
redef DroneTelloBinary::replay_min_age = 2secs;
redef DroneTelloBinary::replay_max_age = 120secs;
redef DroneTelloBinary::replay_min_frames = 20;
redef DroneTelloBinary::replay_min_distinct = 5;
redef DroneTelloBinary::replay_min_fraction = 0.5;
redef DroneTelloBinary::malformed_min_frames = 3;
redef DroneTelloBinary::max_fingerprints = 2048;
# Disconnect bursts against drone networks:
redef DroneInventory::minimum_disconnect_frames = 20;
redef DroneInventory::burst_interval = 10secs;
```

All limits/intervals must be positive; fraction must be between 0 and 1. These
are configurable starting points, not a universal attack classifier. Binary
inspection is bounded at 1 MiB per connection before confirmation, renewing every
60 seconds on confirmed traffic. Fingerprints are bounded separately per direction
and expired during logging. A single fixed payload repeated rapidly can evade the
multi-payload delayed-repeat rule. Stateful comparisons are per connection/worker,
not cross-connection controller authentication. Altered payloads with recomputed
checksums may pass validation. Packet loss/capture damage can affect evidence.

See the logging policy above: new findings and final summaries are exceptions
to the routine minute limit.

[Validation results](validation/v0.5.0-results.md) describe positive captures,
normal comparisons and coverage limits. [Wireless capture findings](docs/password-cracking-review.md)
explain what is observable in the password-cracking folder.

## Credit for the real MAVLink capture

**Thank you to [kresoin](https://github.com/kresoin) for sharing the PCAP used to
validate MAVLink support. The capture belongs to their research contribution;
it was not created by this project.**

- Original project: [kresoin/drone-digital-forensics-lab](https://github.com/kresoin/drone-digital-forensics-lab)
- [Original `traffic.pcap` download](https://github.com/kresoin/drone-digital-forensics-lab/releases/download/flightlog/traffic.pcap)
- [Related article by Inda Kreso](https://www.linkedin.com/pulse/drone-digital-forensics-network-traffic-analysis-damn-inda-kreso-phd-4sqof/)
- [Capture provenance, hash and test instructions](tests/fixtures/README.md)

The 286 MB capture is kept locally in `tests/fixtures/traffic.pcap` and excluded
from Git. This repository links to the author's release rather than republishing
it. The included download helper verifies the published SHA-256.

## Installation

Requires **Zeek 9.0 or later**; validated on 9.0.1. Python 3 is needed for tests,
not for live detection. No pymavlink installation is required on the sensor.

```sh
git clone https://github.com/zeekallab/drone-detector.git
cd drone-detector
```

With the Zeek package manager:

```sh
zkg install https://github.com/zeekallab/drone-detector
```

Ensure your site configuration loads installed packages (`@load packages`).
Alternatively, load the local `scripts` directory directly. For Corelight,
create a zkg bundle on a packaging host and use the sensor package workflow;
check its embedded Zeek version first. This update has not been deployed or
load-tested on a Corelight sensor.

## Replay a capture

From the repository root:

```sh
mkdir -p replay
cd replay
zeek -r /absolute/path/to/capture.pcap ../scripts LogAscii::use_json=T
```

To test the original MAVLink capture shared by kresoin:

```sh
# Run from the repository root; downloads about 286 MB using curl.
python3 tests/fetch_fixture.py
python3 tests/test_author_capture.py
```

To inspect that fixture's logs yourself:

```sh
mkdir -p replay
cd replay
zeek -C -r ../tests/fixtures/traffic.pcap ../scripts LogAscii::use_json=T
```

**Why `-C` here?** This Linux host capture contains partial transport checksums
from checksum offload. Zeek otherwise rejects much of the traffic. `-C` is used
only for this offline fixture; the detector still validates MAVLink's application
CRC and CRC_EXTRA. Do not routinely disable checksums on live sensors. Synthetic
PCAPs have valid transport checksums and are tested without `-C`.

## Output and interpretation

A **detection** record is written on the first delivered chunk/datagram that
satisfies the existing protocol criteria. A confirmed connection then emits an
**update** only when another valid message arrives at least `log_interval`
(default **60 seconds**) after its previous routine record. New finding types can produce a prompt
**manipulation** record. A **final** record flushes unreported activity on close
or timeout. There is no timer-driven empty update or unconditional end duplicate. `ts` is the emission/observation time, not connection
start; `event_type` is `detection`, `update`, `manipulation`, or `final`. `uid` links records to `conn.log`.
The conn fields `drone_protocol`, `drone_likely_manufacturer` and `drone_evidence`
are still populated when the connection is removed.

SDK command/response summaries additionally use a **per-host-pair** limit;
telemetry and other protocol records remain separate. Otherwise the limit is
**per connection**, not globally per drone: forwarded copies or a
new connection can produce additional entries. A single connection may relay
several vehicles; their measurements remain separated by system/component ID.
An initial record can lack position/battery if those messages have not arrived.
Exporter buffering or downstream ingestion can add latency after log generation.
Minute snapshots can miss short movements or mode transitions between updates.
Directional message counters are cumulative observations **as of that snapshot**,
not final session totals or unique actions. SDK command/response summary counts
are interval observations instead. They include forwarded/duplicate packets.

### Default fields

| Fields | Meaning |
|---|---|
| `ts`, `event_type`, `uid`, `id.*` | Observation/flush time, record type and connection identity |
| `likely_manufacturer`, `protocol`, `evidence` | Detection and manufacturer evidence; MAVLink remains manufacturer unknown |
| `orig_messages`, `resp_messages` | Cumulative validated observations by direction; omitted from SDK host-pair summaries |
| `sdk_summary_scope`, `sdk_command_count`, `sdk_source_port_count`, `sdk_related_uids` | SDK host-pair summary scope, interval command count, peak rolling source-port count and bounded contributing UIDs |
| `mavlink_versions`, `vehicle_types`, `autopilot_software` | Observed versions/roles/software; non-autopilot heartbeats do not add `not-an-autopilot` |
| `simulation_observed` | A valid SIMSTATE or SIM_STATE message was observed; absence does not prove a physical aircraft |
| `signing_observed`, `signature_validation` | Signature trailer presence; authentication is **not performed** |
| `inspection_limited`, `metadata_limited`, `telemetry_limited`, `activity_limited` | Sticky indicators that inspection or bounded storage omitted information |
| `flight_telemetry` | JSON array encoded as a string; simplified MAVLink flight snapshots or protocol-specific Tello SDK measurements |

Zeek's native log writers cannot store a vector of records. `flight_telemetry`
is therefore a **JSON string**, not a native nested JSON array in the raw log.
Decode it once (e.g. Splunk `spath`) to access numeric measurements. Splunk may
still render it on one line; whitespace is controlled by the viewer.

Example decoded MAVLink value:

```json
[
  {
    "gps": {"latitude": 37.241861, "longitude": -115.7969173},
    "altitude": 139.7,
    "motion": {"groundspeed_m_s": 0.03, "heading_deg": 0, "climb_m_s": -0.01},
    "battery_status": [{"battery_id": 0, "remaining_pct": 100}],
    "mode": "GUIDED"
  }
]
```

| Field | Measurements / semantics |
|---|---|
| `gps` | Latitude and longitude in degrees, preserving original coordinate precision |
| `altitude` | Meters above reported mean sea level, **not** height above home or ground |
| `motion` | VFR_HUD ground speed in m/s, heading in degrees clockwise from north (0 north, 90 east), climb in m/s (positive ascending, negative descending). Heading is facing direction, not necessarily direction of travel. |
| `battery_status` | Battery-specific `remaining_pct` and `battery_id`; use aggregate percentage without an ID only when no fresh individual battery readings exist |
| `mode` | Decoded flight mode, e.g. GUIDED, AUTO, LOITER or RTL, where recognized |

Motion speeds round to two decimals. A nonzero magnitude below 0.01 displays as
0.01 with its original sign; exact zero remains zero. This can exaggerate tiny
measurement noise. Numeric JSON does not guarantee trailing zeros. Coordinates,
altitude and heading are not subject to this minimum. Detection uses unrounded
internal values, not these displayed speeds.

One snapshot object is retained per source; `system_id` and `component_id` are
included only when multiple objects appear, preventing mixed-source readings.
Observation timestamps and message sources remain internal. The displayed armed
state, home-relative height and numeric custom mode are removed; unknown mode
names still use the `custom-mode-N` fallback. Vehicle/autopilot descriptions
remain available in the record's existing top-level fields.

`telemetry_limited` is emitted only when true: it means bounded storage omitted
information (16 sources per connection or 8 battery entries per source by default).
It stays true for that connection once triggered; it is not a flight or attack state.

Unavailable measurements are omitted. Values older than `telemetry_max_age`
(default **120 seconds**) are omitted instead of silently appearing current.
A fresh GLOBAL_POSITION_INT estimate takes precedence over GPS_RAW_INT; GPS
fallback requires a reported 3-D or better fix. Zero coordinates and 0% charge
are valid values. Unknown battery percentage (-1), invalid coordinates, and
NaN/infinite VFR HUD floats are not emitted as valid measurements.

Mode labels such as GUIDED, AUTO, RTL and LAND are mapped only for recognized
ArduPilot copter vehicle types. Other stacks/types retain `custom-mode-N`; mode
numbers are not universal. Mode alone does not establish that a vehicle is moving.
No firmware identity, signature, position or battery measurement is authenticated.
The script does not infer takeoff/landing, proximity or confirmed malicious activity.
Legacy DJI still provides protocol evidence only, not these MAVLink measurements.

### Control activity and possible interference

`control_activity` is a JSON-encoded array of requests/responses observed **since
the previous log entry for this connection (MAVLink) or host pair (SDK)**. Identical selected requests are grouped
with observation counts and first/last timestamps. Source IP, source system/component,
and target system/component are retained. It includes:

- COMMAND_LONG/INT, including arm/disarm intent, takeoff, land, RTL, mission start,
  mode/home changes, flight termination and reboot/shutdown requests.
- SET_MODE, PARAM_SET (parameter name, type and exact new value bits), MISSION_COUNT,
  MISSION_ITEM/INT and MISSION_CLEAR_ALL.
- RC_CHANNELS_OVERRIDE, MANUAL_CONTROL, SET_ATTITUDE_TARGET and local/global position
  setpoint requests. Their presence alone does not prove pilot control was overridden.
- COMMAND_ACK with numeric result (`0` = accepted). ACKs are observed separately;
  this is not transaction correlation or proof that the requested action occurred.

These are normal protocol functions as well as potential interference mechanisms.
Counts include duplicate/forwarded observations. Request parameters beyond those
listed are not decoded; changed mission items or setpoints can share a summary
bucket. This is a bounded activity summary, not a full command audit trail.

### MAVLink anomaly alerts

These heuristic signals appear in the shared `manipulation_detection` array, using these exact
strings. They are not a takeover verdict. The separate `anomaly_indicators`
output field was removed in v0.11.0; no replacement log field is added.

| Alert text | Trigger / interpretation |
|---|---|
| `mavlink anomaly indicator - position discontinuity` | Same source and position message type moves >=100 m with implied horizontal speed >100 m/s |
| `mavlink anomaly indicator - Altitude discontinuity` | Same source and position message type changes altitude >=20 m with implied vertical speed >30 m/s |
| `mavlink anomaly indicator - Multiple control system IDs` | More than one source MAVLink system ID sends selected requests to the same non-broadcast target within 120 seconds, on this connection |

Position comparisons use successive observations 0.1–30 seconds apart, not just
logged minute snapshots. Duplicate/tiny intervals, long gaps and changes between
GPS and fused position sources are excluded. Findings accumulate until the next
eligible record and clear after emission. Repeated findings of the same kind
produce one description per record. Different components of one controller system
do not alone trigger the multiple-controller signal. Per-indicator counters,
thresholds and source identities are no longer exported as a separate JSON field.

Thresholds are starting points, **not calibrated attack classifiers**. Legitimate
GPS/estimator resets, simulation changes, fast aircraft or multiple ground stations
can trigger them. Smooth spoofing, spoofing an existing controller ID, replay
without a discontinuity and encrypted/unobserved links can evade them. Detection
requires a protocol-confirmed connection; an isolated one-way command flow without
a valid heartbeat may not qualify. No cryptographic signature/replay validation,
or containment is added by the MAVLink module. Finding delivery uses the shared logging policy.

New finding types can be reported promptly; pending activity is flushed when
the connection closes. State and comparisons remain local to each connection/worker.

Optional network policy: when **both** `protected_drone_nets` and
`trusted_controller_nets` are configured, requests sent toward a protected IP
receive `unexpected_source=true/false`. This compares observed IP addresses, not
cryptographically authenticated identities. It is disabled by default; configure
for actual routing/NAT/relay topology before interpreting it as a policy signal.
`activity_limited` is a sticky flag that a bounded activity/history table overflowed.

```zeek
redef DroneMAVLink::detect_telemetry_anomalies = T;
redef DroneMAVLink::max_position_speed_m_s = 100.0;
redef DroneMAVLink::min_position_jump_m = 100.0;
redef DroneMAVLink::max_altitude_speed_m_s = 30.0;
redef DroneMAVLink::min_altitude_jump_m = 20.0;
redef DroneMAVLink::controller_history_interval = 120secs;
redef DroneMAVLink::max_activity_values = 64;
# No trusted-controller list is required for the other signals.
```

To examine signals in Splunk:

```spl
index=zee-corelight _path=drone manipulation_detection=*
| table _time uid protocol manipulation_detection
```

For MAVLink findings only, filter `manipulation_detection="mavlink anomaly indicator - *"`.
Control request details remain in `control_activity`; correlate with the
controller/operator and flight context before concluding interference.

### Optional diagnostic fields

Set `redef DroneDetector::include_diagnostics = T;` to restore the verbose fields:
`matched_responses`, `commands`, `checksum_failures`, `skipped_bytes`, `gaps`,
`system_ids`, `component_ids`, `heartbeat_identities`, `message_types`,
`signed_messages`, `unsigned_messages`, `reported_modes`, `requested_modes`,
`mission_item_counts`, `parameter_ids`, `parameter_updates`,
`zero_component_messages`, `command_acks`, `unknown_message_ids`, `malformed_frames`.

These include raw mode histories, empty sets and protocol troubleshooting counts.
They are useful for analysis, but hidden by default to keep the operational log
focused on activity. `matched_responses` and TCP `gaps` are legacy-DJI metrics;
MAVLink's zero values do not measure sequence loss or transaction matching.
Parameter values remain raw bits/type, because encoding conventions vary.

### Splunk example

```spl
index=zee-corelight _path=drone protocol=mavlink
| spath input=flight_telemetry path={} output=vehicle
| mvexpand vehicle
| spath input=vehicle
| table _time uid system_id component_id gps.latitude gps.longitude altitude motion.groundspeed_m_s motion.heading_deg motion.climb_m_s mode
```

Use the log-path field your ingestion actually exposes (`path` versus `_path`).
For battery details, expand `battery_status{}` within the selected vehicle. Proximity
calculations need your reference coordinates and should use observation freshness.
This detects traffic visible to the monitored network, not nearby drones on
unobserved radio links.

## Detection rules

### Legacy DJI

Default destination port: `2001/tcp`. TCP reassembly handles segmentation and
coalescing. At least three consecutive valid messages in either direction must
have `55 BB` magic, a consistent length, a recognized legacy address/flag byte,
and a valid XOR checksum. Matching sequence/command/component responses add
evidence. Ports, IP addresses, vendor MACs and video do not establish identity.

### MAVLink

Default candidate ports: `14550/udp` and `14540/udp`, on **either endpoint**.
Messages must pass MAVLink 1/2 framing and message-specific CRC_EXTRA/CRC checks.
Confirmation requires at least three distinct CRC-valid frames and a valid
HEARTBEAT. Merely matching FE/FD or a port is insufficient. Multiple messages
in one UDP datagram, MAVLink 2 trailing-zero truncation, and signed-message
trailers are supported. Messages are not assembled across separate UDP datagrams.

CRC metadata includes 301 message IDs from the ardupilotmega dialect, generated
with pymavlink 2.4.50. Unknown IDs are skipped and cannot confirm detection. A
private dialect reusing IDs with different CRC_EXTRA values is not supported.
Some GCS commands in the real fixture use source component ID 0 contrary to the
usual specification; they are retained and counted instead of silently losing
valid mission/configuration evidence. Signed trailers are recognized, not
cryptographically verified. Neither CRCs nor heartbeat claims authenticate devices.

### Tello SDK

Added in v0.4.0. Candidate ports are UDP/8890 for state and UDP/8889 for commands.
Confirmation requires three consecutive state datagrams with the expected 16
numeric SDK fields, delimiter structure and sanity checks. Repeated identical
valid state messages count because a stationary drone can emit identical state.
Ports, MAC addresses, video or generic `ok` responses never establish identity.

After state confirmation, recognized SDK commands on the same observed drone/
controller IP pair can identify the command connection. Pair knowledge expires
(default 120 seconds) and is bounded (default 1,024 pairs per worker). Confirmed
pair evidence is shared by the default cluster module; command summaries and
behavioral histories remain worker-local. See [cluster correlation](#cluster-correlation). Command
traffic before state confirmation, or without recent state, is not classified.

Tello writes `protocol=tello-sdk`, `likely_manufacturer=DJI/Ryze`, `drone_host`,
and `controller_host` in the same rate-limited `drone.log`. Its `flight_telemetry`
JSON array contains only `height_cm`, `tof_distance_cm`, and
`battery_status: [{"remaining_pct": 92}]` (example percentage). Height and
sensor distance retain their SDK centimeter values, and battery retains its
percentage. No unit conversion, rounding, calculated motion, or battery ID is added.
Height is not presented as sea-level altitude, and sensor distance is not a
guaranteed ground-clearance measurement.

The repeated host IP, observation timestamp, source label, barometer, attitude,
axis velocities and motor time are omitted from the displayed telemetry. The
parser still validates the state message structure; its internal timestamp still
controls freshness. GPS, sea-level altitude and a flight mode are not supplied
by this SDK state message and are not fabricated. MAVLink output is unchanged.

`control_activity` groups recognized command text with source/destination IP,
first/last observation time and counts. Supported commands include SDK entry,
takeoff/land, emergency/stop, video on/off, selected queries, directional movement,
rotation, flips, speed and RC commands. Argument ranges are checked. This is not
a complete SDK command decoder: go/curve/jump, Wi-Fi credentials and mission-pad
commands are not logged. Generic responses do not trigger classification and
are not currently summarized. A normal command may be used maliciously, but
its presence is **not** a takeover verdict. MAVLink-specific anomaly indicators
are not applied to these different Tello measurements.

Binary Tello traffic is handled separately by `tello-binary.zeek` starting in
v0.5.0. The `cc` prefix alone is insufficient: framing and both checksums are validated. Neither SDK text nor learned host pairs are
authenticated; spoofed status can imitate this protocol.

Reference: [Ryze Tello SDK 2.0 User Guide](https://dl-cdn.ryzerobotics.com/downloads/Tello/Tello%20SDK%202.0%20User%20Guide.pdf).
Validation: [v0.4.0 results](validation/v0.4.0-results.md).

## Configuration

Place redefinitions after the package load:

```zeek
redef DroneDetector::ports += { 12345/tcp }; # additional legacy-DJI candidate
redef DroneMAVLink::ports += { 14551/udp };  # additional MAVLink candidate

# Defaults:
redef DroneTello::minimum_state_messages = 3;
redef DroneTello::max_inspected_bytes = 1048576;
redef DroneTello::max_known_pairs = 1024;
redef DroneTello::correlation_age = 120secs;
redef DroneDetector::log_interval = 60secs;
redef DroneDetector::include_diagnostics = F;
redef DroneMAVLink::telemetry_max_age = 120secs;
redef DroneMAVLink::max_telemetry_sources = 16;
redef DroneMAVLink::inspection_interval = 60secs;
redef DroneDetector::minimum_consecutive_messages = 3;
redef DroneDetector::max_inspected_bytes = 1048576;
redef DroneDetector::max_pending_requests = 256;
redef DroneMAVLink::minimum_evidence_messages = 3;
redef DroneMAVLink::max_inspected_bytes = 1048576;
redef DroneMAVLink::max_metadata_values = 64;
```

Use positive limits/intervals. Setting `log_interval=0secs` disables rate limiting
(for tests only). Each detector allows at most 1 MiB of inspection before
confirmation. Once confirmed, that allowance renews on traffic every 60 seconds
(configurable `DroneMAVLink::inspection_interval` for MAVLink). This supports
long-lived telemetry without unlimited per-window inspection. MAVLink skips a
whole datagram if it would exceed the allowance. Exhaustion is reflected by the
sticky `inspection_limited` flag in the next emitted snapshot; if no further valid
messages are inspected there is no additional record just to announce that flag.

Metadata sets are bounded independently, as are telemetry source identities
(default 16) and battery readings (8 per source). Expired telemetry is removed
before reusing source capacity. Candidate ports limit delivered payloads; there
is no all-traffic packet handler or arbitrary-port discovery.

## Tests and verified results

```sh
python3 tests/run_tests.py
```

Runs 12 legacy-DJI synthetic scenarios and 28 MAVLink parser scenarios, plus 21 telemetry/live-logging and 13 control/anomaly regressions (74 pre-Tello synthetic scenarios, plus the Tello suite). If the credited
fixture is present, it also runs its real-capture regression; otherwise it prints
an explicit skip. Download it first for the complete suite. An optional original
DJI capture can be supplied with `DJI_CAPTURE=/path/to/djiuav.pcap.gz`. Override the
Zeek executable with `ZEEK=/path/to/zeek` if needed.

Verified on Zeek 9.0.1; [v0.3.0 results and raw example](validation/v0.3.0-results.md):

- Original DJI capture: one connection; parser regression verifies 2,769 validated
  messages and 1,220 matched responses with rate limiting disabled. Normal logging
  now emits detection/update snapshots instead of a final summary.
- Capture shared by kresoin: two MAVLink connections and **four default log entries**
  (detection + update for each), with real position, altitude, battery, motion and
  GUIDED/RTL mode observations. Diagnostics-on replay also verifies mission, command,
  parameter and ACK evidence. The previous 34,234-observation total remains a capture
  baseline; rate-limited snapshots are not final session totals.
- Synthetic tests include bad CRCs/CRC_EXTRA, incomplete messages, unknown IDs,
  unsupported flags, repeated identical evidence, signed framing, v1/v2, IPv6,
  either-endpoint ports, truncated fields, component-zero messages, metadata/budget
  limits, and FE-prefixed simulator data as a negative case.

The first motor-speed packet in the simulator fixture starts FE, but contains
16 float values rather than MAVLink. It must not trigger a drone match.

## Additional research captures

[Dataset research notes](docs/dataset-research.md) cover the Kaggle flight-log
CSV/JSON dataset and UVic ISOT Tello PCAPs, with attribution and limitations.
The UVic SDK injection fixture is now a positive Tello test; three binary
Tello fixtures now verify binary protocol identification. Expanded ISOT tests
cover six manipulation captures, three normal flights and two wireless captures. The Kaggle files are not PCAPs and are not used to claim
network detector accuracy or calibrate the heuristic thresholds.

## Limits and next steps

No coverage claim is made for all DJI models, DUML, Remote ID, encrypted radio
links, every MAVLink dialect, or arbitrary ports. MAVLink TCP is not implemented.
Production load and false-positive rates on a broad unrelated-traffic corpus
remain unmeasured. The validation is offline; the code was not installed on a
sensor. ArduPilot/Gazebo simulation traffic is not proof of a real aircraft.

Future manufacturers/protocols can share `drone.log` while retaining separate
parsers, identity evidence and regression captures.

## Protocol references and maintainer tooling

- [MAVLink serialization and CRC_EXTRA](https://mavlink.io/en/guide/serialization.html)
- [MAVLink heartbeat roles](https://mavlink.io/en/services/heartbeat.html)
- [pymavlink](https://github.com/ArduPilot/pymavlink) and its XML-derived ardupilotmega metadata
- [Wireshark legacy DJI dissector](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-dji-uav.c)
- [Phantom Vision protocol research](https://github.com/noahwilliamsson/dji-phantom-vision/blob/master/dji-phantom.c)

To regenerate the checked-in CRC/name/length facts, install `pymavlink==2.4.50`
in a separate development environment and run `tools/generate_mavlink_metadata.py`.
The detection scripts are independently implemented; pymavlink is a metadata
source and validation reference, not a runtime sensor dependency.
