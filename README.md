# Drone detector

A Zeek package that identifies supported drone protocols and writes observations
and suspicious activity to one manufacturer-neutral **`drone.log`**.

Supports legacy DJI Phantom Vision, Tello SDK/binary control, and MAVLink 1/2.
Logs when a protocol is confirmed, routine updates at most once per minute,
new manipulation findings promptly, and a final summary if activity remains
unreported. Flight changes alone do not generate extra records. Traffic can
come from simulators or replays; detection does not prove a drone is airborne.

## Latest changes — v0.18.0

**Remote ID names the manufacturer:** serial-number Remote IDs now fill
`likely_manufacturer` and `remoteid_manufacturer` from the ANSI/CTA-2063 code
(first 4 characters: `1581` DJI, `1748` Autel, `1668` Skydio, `1588` Parrot, …).
Optionally point `DroneManufacturer::model_file` at the FAA accepted-serials list
(built with `tools/faa_to_zeek.py`) to add `remoteid_model`; Zeek re-reads the file
when it changes. See [Remote ID manufacturer and model](#remote-id-manufacturer-and-model).

### Earlier changes — v0.17.0

**Wireless records link to `conn.log`:** 802.11 inventory and Remote ID records
now carry `wireless_related_uids`, the `uid`s of flows Zeek decapsulated from the
wireless feed (GRE 0x8200 → unencrypted 802.11 → IP) to or from the same drone
MAC. Encrypted networks (most DJI links) and management-only traffic such as
Remote ID beacons have no IP flows, so the field is absent there. See the
[changelog](CHANGELOG.md).

### Earlier changes — v0.16.0

**Wi-Fi is drone-only:** `wifi.zeek` is removed. Deauthentication and
disassociation bursts are detected against any tracked drone network and reported
on that network's inventory record; general Wi-Fi activity belongs to the separate
[wifi-telemetry](https://github.com/zeekallab/wifi-telemetry) package. Prefix
`drone_ssids` patterns (DJI, Mavic, Anafi, Skydio, …) now match. Settings moved
from `DroneWiFi::` to `DroneInventory::`. See the [changelog](CHANGELOG.md).

### Earlier changes — v0.14.0

**Findings no longer wait for the next minute:** each new finding type can
produce a prompt record, and pending activity is summarized on flow close or
timeout. Repeated findings remain rate-limited. The `alert` field is renamed
**`manipulation_detection`**; `event_type`, `evidence`, and `protocol` keep their
names. See [logging details](EXTENDED_README.md#logging-and-finding-delivery--v0140).

Video identity sharing across cluster workers from v0.13.0 remains enabled.

### Earlier changes — v0.12.2

`sdk_related_uids` now appears only when it adds a connection ID beyond the
record's `uid`. Single-connection summaries omit the redundant field; summaries
spanning connections retain their contributing IDs.

### Compact Tello telemetry (v0.12.1)

Tello `flight_telemetry` now contains only height, time-of-flight distance, and
battery percentage, preserving original units without conversions:

```json
[{"height_cm":70,"tof_distance_cm":103,"battery_status":[{"remaining_pct":92}]}]
```

The repeated host IP, timestamp and other SDK measurements are omitted from this
field. MAVLink telemetry and existing detections are unchanged.
[Full change history](CHANGELOG.md).

## What it reports

| Category | Information |
|---|---|
| Drone activity | Protocol, likely manufacturer, and available flight telemetry |
| Video | Corroborated Tello SDK H.264 stream presence |
| Control alerts | Older/rapid replay-like controls, malformed controls, repetitive opposing maneuvers, and source-port churn |
| MAVLink alerts | Position discontinuity, altitude discontinuity, and multiple control system IDs |
| ARP (enabled by default) | ARP interception patterns on a drone flow |
| Wi-Fi (enabled by default) | Drone access-point inventory, Remote ID (ASTM F3411) over Wi-Fi beacon/NAN, deauthentication/disassociation bursts against drone networks |

Alerts are investigation signals, not proof of malicious intent or successful
commands. [Definitions and limits](EXTENDED_README.md#alert-reference).

Example decoded MAVLink `flight_telemetry`:

```json
[{
  "gps": {"latitude": 37.241861, "longitude": -115.7969173},
  "altitude": 139.7,
  "motion": {"groundspeed_m_s": 0.03, "heading_deg": 0, "climb_m_s": -0.01},
  "battery_status": [{"battery_id": 0, "remaining_pct": 100}],
  "mode": "GUIDED"
}]
```

Altitude is meters above mean sea level. Speeds are meters/second; heading is
clockwise from north. Mode describes reported flight-control behavior, not proof
of motion. The field is a JSON-encoded string in the raw log; Tello SDK has its
own measurements. [Schema and Splunk examples](EXTENDED_README.md#output-and-interpretation).

## Install and try it

Requires **Zeek 9.0+**. Install using the Zeek package manager:

```sh
zkg install https://github.com/zeekallab/drone-detector
```

Load installed packages with `@load packages`. For a local checkout, replay a
capture from a separate output directory:

```sh
zeek -C -r /path/to/capture.pcap /path/to/drone-detector/scripts LogAscii::use_json=T
```

For Corelight, rebuild your custom bundle from the updated package using your
normal package workflow. Check the sensor's embedded Zeek version; live sensor
compatibility/performance has not been validated. [Installation details](EXTENDED_README.md#installation).

## ARP alert and wireless input

**ARP** loads by default. It only handles `arp_reply` events, so it is cheap. It
fires only when one IPv4 broadcast domain's ARP and the drone traffic reach the
same worker; avoid merged networks with overlapping addresses.
[Requirements and tuning](EXTENDED_README.md#arp-and-wi-fi-alerts-enabled-by-default).

**Wireless input** is part of the default package. It reads 802.11 frames from
either source, with no extra load line:

- a monitor-mode (radiotap) capture interface, if Zeek runs on the capture box;
- raw 802.11 forwarded inside **GRE protocol 0x8200**, sent to the sensor or a mirrored
  address, or the same GRE packet wrapped in **VXLAN (UDP 4789)** to cross NAT and
  clouds that drop GRE (Azure). Any destination is accepted by default; restrict with
  `DroneRadio::gre_decoys`. An optional GRE key carries channel MHz (high 16 bits)
  and signal dBm (low 16 bits, two's complement).

Sensors that never see wireless frames can turn it off, which disables its
per-packet `raw_packet` handler:

```zeek
redef DroneRadio::enabled = F;
```

It adds:

- **Drone access-point inventory** (`protocol: 802.11`): beacons and probe
  responses whose SSID matches `DroneInventory::drone_ssids` or whose OUI is in
  `DroneInventory::drone_ouis`, plus drone-vendor stations sending probe
  requests. Each entry tracks channel, signal strength (min/max/last), whether
  the network is encrypted, associated stations, and uplink/downlink frame and
  byte counts. `wireless_video_suspected` flags sustained downlink volume
  consistent with a live video stream, even when the network is encrypted.
- **Remote ID** (`protocol: remote-id`): Open Drone ID messages over Wi-Fi beacon
  (vendor IE `FA:0B:BC` type `0x0D`) and Wi-Fi NAN. Logs the UAS ID, drone
  position, altitude, height, speed, heading, status, operator location,
  operator ID and self-description, plus manufacturer (and model, with the FAA
  file) from the serial number.
- **Disconnect bursts against drone networks:** 20 distinct, unprotected,
  non-retry deauthentication (or, separately, disassociation) frames within 10
  seconds against a tracked drone access point add a `manipulation_detection`
  finding to that AP's record. EAPOL key frames are counted as context.
  Disconnects on other networks are not drone activity and aren't logged here;
  load [wifi-telemetry](https://github.com/zeekallab/wifi-telemetry) for general
  Wi-Fi networks, devices and disconnect findings.

Zeek's built-in 802.11 analyzer also turns unencrypted data frames, for example
Tello's default open network, into IP, so the Tello SDK, binary and video
detectors work on monitor captures and on the GRE feed too. Those flows appear in
`conn.log` with `tunnel_parents` set, and their `uid`s are listed in the wireless
record's **`wireless_related_uids`** when the drone's MAC (the AP's BSSID, or the
Remote ID transmitter) is their 802.11 source or destination. Only flows inside
GRE (plain or inside VXLAN) to an accepted destination (any, unless `gre_decoys` restricts it) are linked; up to `DroneRadio::max_related_uids`
(16) per MAC, kept for `DroneRadio::flow_mac_timeout` (15 min) after the last new
flow. A record that gains a new related flow is logged again (minute-limited, or
in the final summary).

Limits: a Wi-Fi card only sees Wi-Fi. DJI OcuSync/O3/O4 links are not Wi-Fi and
need an SDR. Remote ID sent only over Bluetooth LE is not visible. One radio
sees one channel at a time, so use channel hopping or one radio per band.
The wireless input uses `raw_packet`, which runs for every packet; on busy
wired sensors with no wireless feed, set `DroneRadio::enabled = F`. The Remote ID and inventory decoders are new and
have not yet been validated against live broadcasters.

## Remote ID manufacturer and model

For `remoteid_id_type: serial-number`, the serial (ANSI/CTA-2063-A: 4-character
manufacturer code, 1 length character, then the manufacturer's serial) is matched
in this order:

1. **FAA file** (optional): exact serials and serial ranges with make and model.
   `remoteid_identity_source: faa-list`.
2. **Built-in codes** (`DroneManufacturer::manufacturer_codes`): DJI `1581`, Autel
   Robotics `1748`, Skydio `1668`, Dronetag add-on `1596`, Parrot `1588`, AgEagle
   (senseFly) `1587`, Wingtra `1744`, Percepto `1701`, Wing Aviation `1633`.
   `remoteid_identity_source: manufacturer-code`. Extend with
   `redef DroneManufacturer::manufacturer_codes += { ["1234"] = "Example" };`.

A match sets `likely_manufacturer`, `remoteid_manufacturer` and, from the file only,
`remoteid_model`. Other ID types (CAA registration, UTM UUID, session ID) carry no
manufacturer code and stay `unknown`.

To use the FAA file, convert the FAA Remote ID serial CSVs (the
[faa-rid-lookup](https://github.com/jlrjr/faa-rid-lookup) export layout) and point
the sensor at the result:

```sh
python3 tools/faa_to_zeek.py --ranges serial_ranges.csv --exact exact_serials.csv -o remoteid-serials.tsv
```

```zeek
redef DroneManufacturer::model_file = "/path/to/remoteid-serials.tsv";
```

Only `accepted`, non-deleted rows are kept. The file is loaded with
`Input::add_table` in `REREAD` mode, so replacing it (the converter writes
atomically) updates matching without a restart; `reporter.log` shows
`drone-detector: loaded N Remote ID serials ...` after each read. The list is a
third-party snapshot of FAA data; refresh it periodically.

## Documentation and credits

- [Extended README](EXTENDED_README.md): configuration, alert thresholds, schemas,
  capture findings, limitations, protocol references and test instructions.
- [Validation results](validation/): automated checks and capture evidence.
- Research captures are credited to [kresoin](https://github.com/kresoin) and
  [University of Victoria ISOT](https://onlineacademiccommunity.uvic.ca/isot/2024/12/05/drone-datasets/).
  See the extended documentation and fixture manifests for attribution.
