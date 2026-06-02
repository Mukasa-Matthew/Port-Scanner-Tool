# portscanner

A TCP connect port scanner with live banner-based service identification,
host discovery, MAC vendor lookup, mDNS hostname resolution, and
real-time streaming output. Written in Python.

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

---

## What it does

- **Host discovery** on CIDR networks: probes each IP, lists live
  devices with MAC address, hostname, manufacturer (live IEEE OUI
  lookup), and which port answered first. Then port-scans only the
  live hosts.
- **User-given device names via mDNS / Bonjour**: a small,
  dependency-free DNS-over-UDP query pulls names like
  `<owner>-iPhone.local` or `Android_<id>.local` straight from the
  device — even when its Wi-Fi MAC is randomized for privacy.
- **Randomized-MAC detection**: when a phone uses a private MAC, the
  vendor column reports `Randomized MAC (private)` instead of going
  blank.
- **TCP connect scan** on any host, hostname, or CIDR network.
- **Live banner grabbing** on every open port; sends a polite HTTP
  `HEAD` probe only when the service stays silent.
- **Real protocol identification** from the bytes the target actually
  sends back: SSH, HTTP, FTP, SMTP, POP3, IMAP, MySQL, VNC, Redis,
  VMware Authentication Daemon, and more.
- **Risk classification** (`high` / `medium` / `low` / `info`) with
  human-readable reasons, derived from the detected protocol and banner
  content.
- **Real-time streaming** to a JSON-Lines file, plus an optional final
  consolidated JSON report.
- **No mocked or hardcoded data anywhere.** Service names come from the
  OS service database; identification patterns describe how the
  protocols actually speak on the wire; MAC addresses come from the
  kernel's ARP cache; hostnames come from real reverse-DNS and live
  mDNS queries; vendor names come from the live IEEE OUI registry.

## Live demo

```bash
$ portscanner 127.0.0.1 -p 1-1024 --i-have-permission
Authorized TCP connect scan: 1 host(s), 1024 port(s)
OPEN 127.0.0.1:902 vmware-authd: VMware Authentication Daemon 1.10 (info)
OPEN 127.0.0.1:631 http: CUPS 2.4 (low)
OPEN 127.0.0.1:80  http: nginx 1.27.5 (low)
  Scanning 1024/1024 0:00:00

               Open TCP Ports (live banner-based identification)
┏━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━┓
┃ Host      ┃ Port ┃ Service ┃ Detected            ┃ Version ┃ Risk ┃
┡━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━┩
│ 127.0.0.1 │   80 │ http    │ http: nginx         │ 1.27.5  │ low  │
│ 127.0.0.1 │  631 │ ipp     │ http: CUPS          │ 2.4     │ low  │
│ 127.0.0.1 │  902 │ unknown │ vmware-authd:VMware │ 1.10    │ info │
└───────────┴──────┴─────────┴─────────────────────┴─────────┴──────┘
Scan complete in 0.52s. Open ports found: 3
```

---

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Mukasa-Matthew/Port-Scanner-Tool.git
cd Port-Scanner-Tool
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

After this you have a `portscanner` command on your `PATH` (inside the
venv).

If your system lacks `pip` / `venv`:

```bash
sudo apt install python3-venv python3-pip
```

Verify:

```bash
portscanner --version
# portscanner 0.1.0
```

## Usage

The shortest useful command:

```bash
portscanner 127.0.0.1 -p 1-1024 --i-have-permission
```

Common variations:

```bash
portscanner 192.168.1.0/24 -p 22,80,443 --i-have-permission
portscanner 192.168.1.0/24 -p 1-1024 --stream live.jsonl --i-have-permission
portscanner 192.168.1.0/24 -p 22,80,443 --json report.json --i-have-permission
```

List live devices on a network without port scanning:

```bash
portscanner 192.168.1.0/24 --discover-only --i-have-permission
```

For the complete command reference, examples, and recipes, see
**[USAGE.md](USAGE.md)**.

### Authorization

`--i-have-permission` is required on every scan. The tool refuses to run
without it. This is intentional: it makes accidental scans against
unauthorized targets harder to produce by mistake.

---

## How it works

```
       ┌────────────────────────────────────────────────┐
       │             portscanner CLI (cli.py)           │
       └─────────────────────┬──────────────────────────┘
                             │
                             ▼
       ┌────────────────────────────────────────────────┐
       │       Target / port parsing (targets.py)       │
       └─────────────────────┬──────────────────────────┘
                             │
                             ▼
       ┌────────────────────────────────────────────────┐
       │   Host discovery (discovery.py)                │
       │   - TCP liveness probes                        │
       │   - ARP table read   (/proc/net/arp)           │
       │   - Reverse DNS      (socket.gethostbyaddr)    │
       │   - mDNS PTR query   (mdns.py)                 │
       │   - Vendor lookup    (oui.py)                  │
       └─────────────────────┬──────────────────────────┘
                             │
                             ▼
       ┌────────────────────────────────────────────────┐
       │      Thread-pooled TCP scan (scanner.py)       │
       │   - socket.create_connection                   │
       │   - banner grab (banners.py) on open ports     │
       └─────────────────────┬──────────────────────────┘
                             │
                             ▼
       ┌────────────────────────────────────────────────┐
       │   Main-thread enrichment (scanner.py)          │
       │   - OS service name   (services.py)            │
       │   - Protocol parsing  (identify.py)            │
       │   - Risk scoring      (risk.py)                │
       └─────────────────────┬──────────────────────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
       ┌────────────┐  ┌──────────┐  ┌────────────┐
       │ Terminal   │  │ --stream │  │ --json     │
       │ (reporter) │  │ JSONL    │  │ final JSON │
       └────────────┘  └──────────┘  └────────────┘
```

## Project layout

```
.
├── pyproject.toml
├── LICENSE
├── CHANGELOG.md
├── README.md
├── USAGE.md
├── .gitignore
└── src/
    └── portscanner/
        ├── __init__.py
        ├── __main__.py
        ├── cli.py          # argparse + main()
        ├── scanner.py      # scan engine, thread pool, streaming
        ├── banners.py      # banner grabbing
        ├── identify.py     # protocol / product / version parsing
        ├── risk.py         # risk classification
        ├── services.py     # safe getservbyport
        ├── targets.py      # port / CIDR parsing
        ├── discovery.py    # host discovery + randomized-MAC detection
        ├── mdns.py         # pure-Python mDNS PTR query
        ├── oui.py          # IEEE OUI registry cache + vendor lookup
        ├── reporter.py     # terminal table + JSON output
        └── models.py       # ScanResult dataclass
```

## Roadmap

| Version | Feature |
|---|---|
| 0.1 (done) | TCP connect scan, banner-based identification, risk classification, JSONL streaming, JSON report, installable CLI |
| 0.2 (done) | Host discovery: ARP-based MAC, reverse-DNS hostname, live device table |
| 0.3 (done) | MAC vendor lookup via live IEEE OUI registry (cached for 30 days) |
| 0.4 (done) | mDNS / Bonjour query for user-given device names + randomized-MAC labelling |
| 0.5 | mDNS service enumeration to fingerprint Apple devices behind randomized MACs |
| 0.6 | Authentication-weakness fingerprinter (PPTP/MS-CHAPv2, SMBv1, weak TLS ciphers) |
| 0.7 | Scan history + diff mode (SQLite) |
| 0.8 | CVE lookup from detected product/version |

## Safety and ethics

Only scan systems you own or have explicit permission to test.
Unauthorized scanning is illegal in many jurisdictions and may trigger
intrusion-detection systems on networks you do not control.

Safe practice targets:

- `127.0.0.1` and your own LAN
- Local virtual machines (e.g. Metasploitable, DVWA)
- CTF platforms (TryHackMe, Hack The Box)
- `scanme.nmap.org` — the Nmap project's official scan-me-please server

## License

Distributed under the [MIT License](LICENSE).
