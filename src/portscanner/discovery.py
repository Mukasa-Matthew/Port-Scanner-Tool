"""Host discovery: find live devices on a network before port scanning."""

from __future__ import annotations

import concurrent.futures
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from .mdns import DEFAULT_TIMEOUT as MDNS_DEFAULT_TIMEOUT
from .mdns import query_mdns_hostname

DEFAULT_PROBE_PORTS = (22, 80, 443, 445, 3389)
DEFAULT_PROBE_TIMEOUT = 0.4
DEFAULT_DISCOVERY_THREADS = 200
DEFAULT_MDNS_TIMEOUT = 0.6
ARP_TABLE_PATH = Path("/proc/net/arp")

MAC_PATTERN = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.IGNORECASE)
NULL_MAC = "00:00:00:00:00:00"
RANDOMIZED_VENDOR_LABEL = "Randomized MAC (private)"


@dataclass(frozen=True)
class Device:
    ip: str
    mac: str | None = None
    hostname: str | None = None
    mdns_name: str | None = None
    vendor: str | None = None
    is_randomized_mac: bool = False
    responded_port: int | None = None
    latency_ms: float | None = None

    @property
    def label(self) -> str:
        return self.mdns_name or self.hostname or self.vendor or self.ip

    @property
    def display_vendor(self) -> str | None:
        if self.vendor:
            return self.vendor
        if self.is_randomized_mac:
            return RANDOMIZED_VENDOR_LABEL
        return None


def is_randomized_mac(mac: str | None) -> bool:
    """True if the MAC's locally-administered bit (0x02) is set."""
    if not mac:
        return False

    try:
        first_byte = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return False

    return bool(first_byte & 0x02)


def probe_host(
    host: str,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    probe_ports: Iterable[int] = DEFAULT_PROBE_PORTS,
) -> tuple[bool, int | None, float | None]:
    """Determine liveness via TCP connect. Returns (is_alive, port, latency_ms)."""
    for port in probe_ports:
        started = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                latency_ms = (time.perf_counter() - started) * 1000
                return True, port, round(latency_ms, 2)
        except ConnectionRefusedError:
            latency_ms = (time.perf_counter() - started) * 1000
            return True, port, round(latency_ms, 2)
        except (TimeoutError, socket.timeout, OSError):
            continue

    return False, None, None


def reverse_lookup(ip: str, timeout: float = 0.5) -> str | None:
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (OSError, socket.herror, socket.gaierror):
        return None
    finally:
        socket.setdefaulttimeout(previous)


def read_arp_table(path: Path = ARP_TABLE_PATH) -> dict[str, str]:
    """Parse the kernel ARP table into a {ip: mac} mapping."""
    if not path.exists():
        return {}

    table: dict[str, str] = {}
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return table

    lines = content.splitlines()
    if len(lines) < 2:
        return table

    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip = parts[0]
        mac = parts[3].lower()
        if not MAC_PATTERN.match(mac) or mac == NULL_MAC:
            continue
        table[ip] = mac

    return table


def discover_hosts(
    hosts: Iterable[str],
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    threads: int = DEFAULT_DISCOVERY_THREADS,
    probe_ports: Iterable[int] = DEFAULT_PROBE_PORTS,
    on_progress: Callable[[int, int], None] | None = None,
    on_discovery: Callable[[Device], None] | None = None,
    resolve_hostnames: bool = True,
    arp_table: dict[str, str] | None = None,
    oui_table: dict[str, str] | None = None,
    query_mdns: bool = True,
    mdns_timeout: float = MDNS_DEFAULT_TIMEOUT,
) -> list[Device]:
    """Probe a list of IPs in parallel and return the live ones as Devices."""
    hosts = list(hosts)
    if not hosts:
        return []

    live_with_meta: list[tuple[str, int | None, float | None]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        future_map = {
            executor.submit(probe_host, host, timeout, tuple(probe_ports)): host
            for host in hosts
        }
        completed = 0
        total = len(future_map)
        for future in concurrent.futures.as_completed(future_map):
            host = future_map[future]
            alive, port, latency = future.result()
            completed += 1
            if on_progress is not None:
                on_progress(completed, total)
            if alive:
                live_with_meta.append((host, port, latency))

    arp = arp_table if arp_table is not None else read_arp_table()
    oui = oui_table if oui_table is not None else {}

    sorted_live = sorted(
        live_with_meta,
        key=lambda r: socket.inet_aton(r[0]) if _is_ipv4(r[0]) else b"",
    )

    enrich_pool_size = min(max(len(sorted_live), 1), 16)
    enrichment: dict[str, tuple[str | None, str | None]] = {}

    def enrich_one(ip: str) -> tuple[str, str | None, str | None]:
        hostname = reverse_lookup(ip) if resolve_hostnames else None
        if hostname == ip:
            hostname = None
        mdns_name = query_mdns_hostname(ip, timeout=mdns_timeout) if query_mdns else None
        return ip, hostname, mdns_name

    if sorted_live and (resolve_hostnames or query_mdns):
        with concurrent.futures.ThreadPoolExecutor(max_workers=enrich_pool_size) as pool:
            for future in concurrent.futures.as_completed(
                pool.submit(enrich_one, ip) for ip, _, _ in sorted_live
            ):
                ip, hostname, mdns_name = future.result()
                enrichment[ip] = (hostname, mdns_name)

    devices: list[Device] = []
    for host, port, latency in sorted_live:
        hostname, mdns_name = enrichment.get(host, (None, None))
        mac = arp.get(host)
        vendor = _lookup_vendor(mac, oui) if oui else None
        device = Device(
            ip=host,
            mac=mac,
            hostname=hostname,
            mdns_name=mdns_name,
            vendor=vendor,
            is_randomized_mac=is_randomized_mac(mac),
            responded_port=port,
            latency_ms=latency,
        )
        devices.append(device)
        if on_discovery is not None:
            on_discovery(device)

    return devices


def _lookup_vendor(mac: str | None, oui_table: dict[str, str]) -> str | None:
    if not mac:
        return None
    cleaned = mac.replace(":", "").replace("-", "").replace(".", "").upper()
    if len(cleaned) < 6:
        return None
    return oui_table.get(cleaned[:6])


def _is_ipv4(value: str) -> bool:
    try:
        socket.inet_aton(value)
        return True
    except OSError:
        return False
