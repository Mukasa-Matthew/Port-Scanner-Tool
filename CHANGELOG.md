# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Host discovery phase for CIDR targets. Probes each IP with a TCP connect
  to a small set of common ports, then for each live host:
    - Reads the kernel ARP table (`/proc/net/arp`) for the device's MAC.
    - Performs a live reverse-DNS lookup for the hostname.
    - Records which probe port answered and the latency.
- MAC vendor lookup via the live IEEE OUI registry. On first use the
  scanner downloads `https://standards-oui.ieee.org/oui/oui.csv` and
  caches it at `~/.cache/portscanner/oui.csv` for 30 days.
- Pure-Python mDNS (Bonjour) reverse-PTR query for each live host. Many
  devices respond with their user-given hostname (e.g.
  `<owner>-iPhone.local`, `Android_<id>.local`) even when their Wi-Fi
  MAC is randomized for privacy.
- Randomized-MAC detection. Devices using a locally-administered MAC
  are surfaced as `Randomized MAC (private)` in the vendor column.
- CLI flags: `--no-discover`, `--discover-only`, `--discover-timeout`,
  `--discover-threads`, `--no-vendor`, `--update-oui`, `--no-mdns`,
  `--mdns-timeout`.
- New modules: `discovery`, `oui`, `mdns`.

### Fixed
- SSH banner identification: `OpenSSH_8.9p1 Ubuntu-3ubuntu0.4` now parses
  to product `OpenSSH` and version `8.9p1`.

### Changed
- Trimmed package to a single runtime dependency (`rich`). The dev
  toolchain (pytest, ruff, mypy) and test suite have been removed from
  the distribution for a leaner end-user install.

## [0.1.0] - 2026-06-02

### Added
- TCP connect port scanner with thread-pooled concurrency
- Live banner grabbing on every open port (HTTP HEAD probe fallback)
- Live banner-based identification for SSH, HTTP, FTP, SMTP, POP3, IMAP,
  MySQL, VNC, Redis, and VMware Authentication Daemon
- Risk classification (high / medium / low / info) with human-readable reasons
- `--stream` JSON-Lines streaming output so results can be tailed in real time
- `--json` consolidated final report
- CIDR target support with a configurable safety limit (`--max-hosts`)
- Required `--i-have-permission` flag to gate scans behind explicit authorization
- Rich terminal table and progress display when `rich` is installed
- Plain-text fallback when `rich` is not available
- Installable `portscanner` console script via `pip install -e .`
