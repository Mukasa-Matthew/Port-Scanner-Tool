# Usage Guide

A complete reference for running `portscanner` and interpreting its output.

Only scan systems you own or have explicit permission to test. The scanner
refuses to run without `--i-have-permission`.

---

## Table of contents

1. [First-time setup](#1-first-time-setup)
2. [Quick examples](#2-quick-examples)
3. [Command reference](#3-command-reference)
4. [Host discovery](#3a-host-discovery)
5. [Output formats](#4-output-formats)
6. [Recipes](#5-recipes)
7. [Watching scans live](#6-watching-scans-live)
8. [Performance tuning](#7-performance-tuning)
9. [Troubleshooting](#8-troubleshooting)
10. [Safety and ethics](#9-safety-and-ethics)

---

## 1. First-time setup

You only need to do this once.

### 1.1 Install system prerequisites (Debian/Ubuntu)

```bash
sudo apt install python3-venv python3-pip
```

### 1.2 Create a virtual environment and install

```bash
git clone https://github.com/Mukasa-Matthew/Port-Scanner-Tool.git
cd Port-Scanner-Tool
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

After this you have a working `portscanner` command on your `PATH`
(inside the venv).

### 1.3 Verify the install

```bash
portscanner --version
```

Expected:

```text
portscanner 0.1.0
```

### 1.4 Returning to the project later

Every new terminal session needs the venv activated:

```bash
cd Port-Scanner-Tool
source .venv/bin/activate
```

You can deactivate with:

```bash
deactivate
```

---

## 2. Quick examples

The fastest way to see results. All examples assume the venv is active.

### Scan your own machine

```bash
portscanner 127.0.0.1 -p 1-1024 --i-have-permission
```

### Discover live devices on a network (no port scan)

```bash
portscanner 192.168.1.0/24 --discover-only --i-have-permission
```

### Scan a single port across your home network

```bash
portscanner 192.168.1.0/24 -p 22 --i-have-permission
```

### Scan multiple common ports on a single host

```bash
portscanner 192.168.1.1 -p 22,53,80,443,8080 --i-have-permission
```

### Save a full report

```bash
portscanner 192.168.1.0/24 -p 22,80,443 --json report.json --i-have-permission
```

### Stream open ports to a file as they are discovered

```bash
portscanner 192.168.1.0/24 -p 1-1024 --stream scan.jsonl --i-have-permission
```

### Show help and version

```bash
portscanner --help
portscanner --version
```

### Run via the module instead of the script

Useful if you want to be explicit about which Python is running:

```bash
python -m portscanner 127.0.0.1 -p 80 --i-have-permission
```

---

## 3. Command reference

```text
portscanner [OPTIONS] TARGET -p PORTS --i-have-permission
```

### Positional argument

| Argument | Type | Description |
|---|---|---|
| `target` | `string` | Hostname, IP, or CIDR (e.g. `127.0.0.1`, `scanme.nmap.org`, `192.168.1.0/24`) |

### Required flag

| Flag | Description |
|---|---|
| `--i-have-permission` | Required confirmation that the target is authorized |

### Options

| Flag | Default | Description |
|---|---|---|
| `-p`, `--ports` | (required) | Ports to scan (e.g. `22,80,443` or `1-1024` or `22,80-90,443`). Optional with `--discover-only`. |
| `-t`, `--threads` | `100` | Number of worker threads for the port scan |
| `--timeout` | `1.0` | Per-port connection timeout in seconds |
| `--no-banner` | off | Disable banner grabbing (banner grabbing is on by default) |
| `--json PATH` | — | Write the final consolidated report to a JSON file |
| `--stream PATH` | — | Stream each open port to a JSONL file in real time |
| `--max-hosts` | `256` | Safety limit for CIDR expansion |
| `--version` | — | Print version and exit |
| `-h`, `--help` | — | Print help and exit |

### Host discovery options

These control the device-discovery phase that runs automatically before
port scanning on CIDR targets.

| Flag | Default | Description |
|---|---|---|
| `--no-discover` | off | Skip discovery; port-scan every IP in the range |
| `--discover-only` | off | List live devices and exit without port scanning |
| `--discover-timeout` | `0.4` | Per-probe timeout (seconds) during discovery |
| `--discover-threads` | `200` | Worker threads used during discovery |
| `--no-vendor` | off | Skip MAC vendor lookup |
| `--update-oui` | off | Force a re-download of the IEEE OUI registry |
| `--no-mdns` | off | Skip mDNS / Bonjour hostname queries |
| `--mdns-timeout` | `0.6` | Per-host mDNS query timeout in seconds |

### Port specification

Ports accept a flexible mini-language:

| Spec | Meaning |
|---|---|
| `80` | Just port 80 |
| `22,80,443` | Three specific ports |
| `1-1024` | All ports in the range |
| `22,80-90,443` | Combination of singles and ranges |

Whitespace is ignored. Duplicates are de-duplicated and the result is
sorted. Invalid ranges (`100-50`) or ports outside `1..65535` are rejected.

### Target specification

| Spec | Meaning |
|---|---|
| `127.0.0.1` | Single IPv4 |
| `scanme.nmap.org` | Hostname (resolved at scan time) |
| `192.168.1.0/24` | CIDR network |
| `10.0.0.0/29` | CIDR network with explicit mask |

CIDR scans default to a 256-host safety limit so a typo cannot launch a
huge scan. Raise it explicitly with `--max-hosts`:

```bash
portscanner 10.0.0.0/22 -p 22 --max-hosts 1024 --i-have-permission
```

---

## 3a. Host discovery

When you scan a CIDR target like `192.168.1.0/24`, the scanner runs a
**discovery phase first** to find which IPs are actually alive. Only the
live hosts are then port-scanned. This is faster (most subnets are
mostly empty) and gives you device-level context, not just open-port
context.

### How it works

For every IP in the range:

1. **Liveness probe.** Try a TCP connect to a small set of common probe
   ports (`22, 80, 443, 445, 3389`) until one of them either accepts
   or actively refuses the connection. Either response proves the host
   is up.
2. **Reverse-DNS lookup** for the live IP.
3. **MAC address** read from the kernel's ARP cache
   (`/proc/net/arp` on Linux). Because the TCP probe in step 1 already
   forced the kernel to ARP-resolve the host on the LAN, the MAC is
   normally present immediately.
4. **Vendor lookup** using the live IEEE OUI registry. The first time
   you scan, the scanner downloads
   `https://standards-oui.ieee.org/oui/oui.csv` (~4 MB) and caches it
   under `~/.cache/portscanner/oui.csv`. Subsequent scans reuse the
   cache for up to 30 days.
5. **mDNS / Bonjour reverse-PTR query** sent directly to the device on
   UDP port 5353. Many devices (especially phones, tablets, smart TVs,
   printers) respond with their own self-advertised hostname like
   `<owner>-iPhone.local`, `<owner>-MacBook.local`, or
   `Android_<id>.local`. This is the only reliable way to identify
   devices that use randomized Wi-Fi MACs for privacy.
6. **Randomized-MAC detection.** If the MAC's first byte has the
   locally-administered bit set (`0x02`) and the OUI registry has no
   match, the vendor column shows `Randomized MAC (private)` so the
   table stays honest instead of going blank.

Result: a per-device row showing IP, name (mDNS preferred over
reverse-DNS), vendor, MAC, the probe port that answered, and the
latency.

### Example output

The following output is illustrative. MACs and vendor names are
synthetic placeholders; your scan will show whatever is actually on
your authorized network.

```text
$ portscanner 192.168.1.0/24 --discover-only --i-have-permission
Discovering live devices on 192.168.1.0/24 (254 host(s))...
DEVICE 192.168.1.1  [router.lan]   (Example Router Co.)   mac=aa:bb:cc:00:00:01 via tcp/80
DEVICE 192.168.1.10 [printer.lan]  (HP Inc.)              mac=aa:bb:cc:11:11:11 via tcp/9100
DEVICE 192.168.1.42 [laptop.local] (Apple, Inc.)          mac=aa:bb:cc:22:22:22 via tcp/22
DEVICE 192.168.1.55                (Randomized MAC (private)) mac=e2:00:00:00:00:01 via tcp/80
  Discovering 254/254 0:00:04

                                 Live Devices (4 found)
┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ IP           ┃ Name         ┃ Vendor                ┃ MAC               ┃ Latency   ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ 192.168.1.1  │ router.lan   │ Example Router Co.    │ aa:bb:cc:00:00:01 │  12.40 ms │
│ 192.168.1.10 │ printer.lan  │ HP Inc.               │ aa:bb:cc:11:11:11 │  18.90 ms │
│ 192.168.1.42 │ laptop.local │ Apple, Inc.           │ aa:bb:cc:22:22:22 │   3.21 ms │
│ 192.168.1.55 │ -            │ Randomized MAC ...    │ e2:00:00:00:00:01 │ 145.30 ms │
└──────────────┴──────────────┴───────────────────────┴───────────────────┴───────────┘
```

The Vendor column comes from the live IEEE OUI registry. The first time
you run discovery, you will see a one-time download message:

```text
Fetching IEEE OUI registry for MAC vendor lookup
(cached at /home/USER/.cache/portscanner/oui.csv)...
```

After that, subsequent scans reuse the cache for 30 days.

### Behavior summary

| Target | Default behavior |
|---|---|
| Single host (`127.0.0.1`, `scanme.nmap.org`) | Discovery is skipped; the host IS the target |
| CIDR (`192.168.1.0/24`) | Discovery runs first; port scan runs only on live hosts |

### Variants

Discover and port scan in one go (the default for CIDR):

```bash
portscanner 192.168.1.0/24 -p 22,80,443 --i-have-permission
```

Only enumerate devices, do not port scan:

```bash
portscanner 192.168.1.0/24 --discover-only --i-have-permission
```

Force port scanning every IP in the range (old behavior):

```bash
portscanner 192.168.1.0/24 -p 22,80,443 --no-discover --i-have-permission
```

Tune discovery for a slow or large network:

```bash
portscanner 10.0.0.0/22 -p 22,80,443 \
    --discover-timeout 0.8 \
    --discover-threads 400 \
    --max-hosts 1024 \
    --i-have-permission
```

### Why a MAC may be missing

The user's own machine often shows `-` in the MAC column. That's
because the kernel never ARP-resolves its own IP - traffic to itself
goes through the loopback path. This is normal.

On non-Linux systems (macOS, Windows) `/proc/net/arp` does not exist, so
the MAC column will be `-` for every device. The rest of the discovery
phase still works.

### Why a vendor may be missing

Modern phones (iPhones, Pixels, recent Samsungs) **randomize their MAC
address per network** for privacy. A randomized MAC has the second-
least-significant bit of the first byte set, e.g. `e2:..`, `a6:..`,
`f6:..`, `02:..`. Since those MACs are not in the IEEE OUI registry,
no manufacturer can be looked up.

The scanner detects this case and shows `Randomized MAC (private)` in
the vendor column so the table stays honest about what was observed.

### Identifying randomized-MAC devices via mDNS

The most reliable way to put a real name on a randomized-MAC device is
**mDNS / Bonjour**: each live host is sent a small DNS PTR query on UDP
port 5353 asking "what is your `.local` hostname?". Many devices answer
even when their MAC is randomized.

Illustrative output (a phone with a randomized MAC self-identifying via
mDNS — values are placeholders):

```text
DEVICE 192.168.1.5 [phone.local] (Randomized MAC (private)) mac=e2:00:00:00:00:01 via tcp/80
```

Names you commonly see in the `Name` column come from:

| Device type | Typical name | Source |
|---|---|---|
| iPhone / iPad with random MAC | `<owner>-iPhone.local` | mDNS |
| MacBook | `<owner>-MacBook.local` | mDNS |
| Modern Android | `Android_<id>.local` | mDNS |
| Chromecast / Google Home | `living-room-tv.local` | mDNS |
| Network printer | `HP-LaserJet-<n>.local` | mDNS |
| Router (with hostname configured) | `router.lan`, `home.arpa` | reverse-DNS |

A blank `Name` column simply means the device did not answer mDNS and
has no reverse-DNS record. Older Android phones, IoT gadgets with a
strict firewall, and some routers fall into this group.

To skip mDNS (faster, smaller scan footprint):

```bash
portscanner 192.168.1.0/24 --discover-only --no-mdns --i-have-permission
```

To give devices more time to answer (useful on a busy or slow Wi-Fi):

```bash
portscanner 192.168.1.0/24 --discover-only --mdns-timeout 1.5 --i-have-permission
```

### Refreshing the OUI registry

The IEEE OUI registry is refreshed automatically every 30 days. To force
an immediate refresh:

```bash
portscanner 192.168.1.0/24 --discover-only --update-oui --i-have-permission
```

To skip vendor lookup entirely:

```bash
portscanner 192.168.1.0/24 --discover-only --no-vendor --i-have-permission
```

---

## 4. Output formats

`portscanner` produces three independent outputs. Each is opt-in (except
the terminal, which is always shown).

### 4.1 Terminal table

Always printed. Includes detected protocol, product, version, risk level,
and a truncated live banner.

```text
OPEN 192.168.1.10:80 http: nginx 1.27.5 (low)
OPEN 192.168.1.20:22 ssh: OpenSSH 9.0p1 (low)

               Open TCP Ports (live banner-based identification)
┏━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━┳…
┃ Host         ┃ Port ┃ Service ┃ Detected            ┃ Version ┃ Risk ┃
┡━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━╇…
│ 192.168.1.10 │   80 │ http    │ http: nginx         │ 1.27.5  │ low  │…
│ 192.168.1.20 │   22 │ ssh     │ ssh: OpenSSH        │ 9.0p1   │ low  │…
└──────────────┴──────┴─────────┴─────────────────────┴─────────┴──────┴…
```

Risk levels are color-coded when `rich` is installed:

| Level | Color | Meaning |
|---|---|---|
| `high` | red | Plain-text auth, exposed databases, anonymous FTP, etc. |
| `medium` | yellow | SMB, RDP, and other moderate exposure |
| `low` | green | SSH, HTTP without TLS |
| `info` | cyan | Encrypted or benign service |

### 4.2 JSON report (`--json`)

A single consolidated file written when the scan finishes. Good for
archiving or feeding into other tools.

```bash
portscanner 127.0.0.1 -p 1-1024 --json report.json --i-have-permission
```

Structure:

```json
{
  "scanner": "portscanner",
  "scan_type": "tcp_connect",
  "generated_at": "2026-06-02T22:54:48+0300",
  "open_ports": [
    { "host": "127.0.0.1", "port": 80, "state": "open",
      "service": "http", "protocol": "http", "product": "nginx",
      "version": "1.27.5", "risk": "low", "risk_reasons": ["HTTP without TLS"],
      "latency_ms": 1.27, "banner": "HTTP/1.1 200 OK..." }
  ],
  "all_results": [ ... every probe, open or closed ... ]
}
```

### 4.3 JSONL stream (`--stream`)

One JSON object per line, written line-by-line as discoveries happen.
Designed for `tail -f` and for piping into other tools.

```bash
portscanner 127.0.0.1 -p 1-1024 --stream live.jsonl --i-have-permission
```

A sample stream file looks like:

```json
{"event": "scan_start", "generated_at": "...", "hosts": 1, "ports": 1024, "total_probes": 1024}
{"host": "127.0.0.1", "port": 80, "state": "open", "service": "http", "protocol": "http", ...}
{"host": "127.0.0.1", "port": 631, "state": "open", "service": "ipp", "protocol": "http", ...}
{"event": "scan_end", "generated_at": "...", "open_ports_found": 2, "total_results": 1024}
```

You can use both flags at once:

```bash
portscanner 192.168.1.0/24 -p 1-1024 \
    --stream scan.jsonl \
    --json report.json \
    --i-have-permission
```

---

## 5. Recipes

### 5.1 What is listening on my own machine?

```bash
portscanner 127.0.0.1 -p 1-1024 --i-have-permission
```

### 5.2 What is on my home network right now?

```bash
portscanner 192.168.1.0/24 -p 22,53,80,443,8080,8443 --i-have-permission
```

Common service ports together: SSH, DNS, HTTP, HTTPS, HTTP-alt, HTTPS-alt.

### 5.3 Scan segmented networks one segment at a time

`portscanner` intentionally scans **one target or subnet per run**. For a
segmented network, run the same command once per authorized segment. This
keeps each scan explicit, easy to audit, and easier to name in reports.

Example segments:

```text
192.168.1.0/24    # main LAN
192.168.10.0/24   # guest Wi-Fi
10.0.5.0/24       # lab network
172.16.20.0/24    # server VLAN
```

Run one scan per segment:

```bash
portscanner 192.168.1.0/24 -p 22,80,443 --json main-lan.json --i-have-permission
portscanner 192.168.10.0/24 -p 22,80,443 --json guest-wifi.json --i-have-permission
portscanner 10.0.5.0/24 -p 22,80,443 --json lab-network.json --i-have-permission
portscanner 172.16.20.0/24 -p 22,80,443 --json server-vlan.json --i-have-permission
```

If you want live files too, add `--stream` to each run:

```bash
portscanner 192.168.1.0/24 -p 22,80,443 \
    --json main-lan.json \
    --stream main-lan.jsonl \
    --i-have-permission
```

Use names that describe the segment (`main-lan`, `guest-wifi`,
`server-vlan`) instead of generic names like `report.json`. That makes the
results easier to compare later.

### 5.4 Quick service inventory of a single device

```bash
portscanner 192.168.1.1 -p 1-1024 --i-have-permission
```

### 5.5 Audit for risky services on the LAN

```bash
portscanner 192.168.1.0/24 -p 21,23,25,80,110,143,445,3306,3389,5900,6379 \
    --i-have-permission
```

The table will mark anything risky as `high`, e.g. `telnet`, `ftp`,
`mysql`, `redis`, or `vnc`.

### 5.6 Save a snapshot for later comparison

```bash
mkdir -p scans
portscanner 192.168.1.0/24 -p 22,80,443 \
    --json "scans/$(date +%F_%H-%M-%S).json" \
    --i-have-permission
```

You can diff two snapshots with standard tools today, e.g.:

```bash
diff -u scans/old.json scans/new.json | less
```

(A first-class `portscanner diff` command is on the roadmap.)

### 5.7 Scan a CTF or lab box

```bash
portscanner 10.10.10.5 -p 1-65535 --timeout 0.5 --threads 500 \
    --i-have-permission
```

### 5.8 Scan a known safe public test server

```bash
portscanner scanme.nmap.org -p 22,80,443 --i-have-permission
```

`scanme.nmap.org` is hosted by the Nmap project specifically for testing
scanners.

---

## 6. Watching scans live

You can literally watch results stream into a file in real time.

### Terminal 1: start the scan

```bash
portscanner 192.168.1.0/24 -p 1-1024 \
    --stream live.jsonl \
    --i-have-permission
```

### Terminal 2: follow the stream

```bash
tail -f live.jsonl
```

Each `{"host":..., "port":..., "state":"open", ...}` line appears in
Terminal 2 the moment that port is discovered in Terminal 1.

Quick way to pretty-print only the open ports as they arrive:

```bash
tail -f live.jsonl | grep '"state": "open"' | python -m json.tool
```

---

## 7. Performance tuning

`portscanner` is CPU- and I/O-light, but on big subnets a couple of flags
matter.

### Threads (`-t`, `--threads`)

| Use case | Recommendation |
|---|---|
| Single host, small port list | `-t 100` (default) |
| `/24` subnet, common ports | `-t 200` |
| Large port range or wider subnet | `-t 500` |
| Slow / lossy WAN target | lower to `-t 50` to avoid drops |

Threads are cheap (one socket each) but the network stack and your
upstream switch have limits. Crank only if you measure better throughput.

### Timeout (`--timeout`)

The per-port timeout in seconds. Lower = faster scan, more false
negatives.

| Use case | Recommendation |
|---|---|
| Localhost | `0.3` |
| LAN | `0.4 – 0.7` |
| WAN / VPN | `1.0 – 2.0` |

### CIDR safety (`--max-hosts`)

Stops typos from launching scans against huge networks. Default 256.

```bash
portscanner 10.0.0.0/20 -p 22 --max-hosts 4096 --i-have-permission
```

---

## 8. Troubleshooting

### "command not found: portscanner"

The virtual environment is not active. Run:

```bash
source .venv/bin/activate
```

### "No module named pip" / "No module named ensurepip"

Python is missing its bundled installer. Install it via your system
package manager:

```bash
sudo apt install python3-venv python3-pip
```

### "Authorization confirmation required"

You forgot `--i-have-permission`. This is intentional — the flag is
required so the tool cannot be used accidentally against unauthorized
targets.

### "CIDR target expands to N hosts, which is above the safety limit"

Your CIDR resolves to more hosts than the default safety limit (256).
Either narrow the scope or raise the limit:

```bash
portscanner 10.0.0.0/22 -p 22 --max-hosts 1024 --i-have-permission
```

### Banner column is empty for an open port

The service did not send any bytes on connection and did not respond
to our HTTP HEAD probe either. Try a larger timeout (`--timeout 2`) or
accept that some protocols are silent.

### "Detected" column is empty but port is open

We have no pattern for that protocol yet. The raw banner is still
captured in the `banner` field — open an issue or add a pattern in
`src/portscanner/identify.py`.

### Scan is unusually slow on the LAN

Try lowering the timeout and raising threads:

```bash
portscanner 192.168.1.0/24 -p 1-1024 --timeout 0.4 --threads 300 \
    --i-have-permission
```

---

## 9. Safety and ethics

- **Only scan what you own or have written permission to test.**
- Port scanning others' systems can be illegal in your country.
- Even within authorized networks, scanning can trigger IDS/IPS alerts,
  rate-limit your IP, or cause noisy logs. Coordinate with the network
  owner.
- Safe practice targets: `127.0.0.1`, your own LAN, local VMs,
  TryHackMe / Hack The Box machines, and `scanme.nmap.org`.

The `--i-have-permission` flag is your written confirmation that you
have authorization. Don't lie to it.
