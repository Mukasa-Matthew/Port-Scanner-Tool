from __future__ import annotations

import concurrent.futures
import json
import socket
import time
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Iterable

from .banners import grab_banner
from .identify import identify_service
from .models import ScanResult
from .risk import classify_risk
from .services import lookup_service_name

DEFAULT_TIMEOUT = 1.0
DEFAULT_THREADS = 100


def scan_port(host: str, port: int, timeout: float, banner: bool) -> ScanResult:
    """Open a TCP connection and optionally grab a banner. Runs in a worker thread."""
    started = time.perf_counter()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency_ms = (time.perf_counter() - started) * 1000
            banner_text = grab_banner(sock, host, port, timeout) if banner else None
            return ScanResult(
                host=host,
                port=port,
                state="open",
                latency_ms=round(latency_ms, 2),
                banner=banner_text,
            )
    except (ConnectionRefusedError, TimeoutError, socket.timeout, OSError):
        return ScanResult(host=host, port=port, state="closed", latency_ms=None)


def enrich_result(result: ScanResult) -> ScanResult:
    """Add service name, protocol identification and risk in the main thread."""
    if not result.is_open:
        return result

    service = lookup_service_name(result.port)
    protocol, product, version = identify_service(result.banner)
    risk, reasons = classify_risk(result.port, protocol, service, result.banner)

    return ScanResult(
        host=result.host,
        port=result.port,
        state=result.state,
        latency_ms=result.latency_ms,
        banner=result.banner,
        service=service,
        protocol=protocol,
        product=product,
        version=version,
        risk=risk,
        risk_reasons=reasons,
    )


def scan_targets(
    hosts: Iterable[str],
    ports: Iterable[int],
    timeout: float = DEFAULT_TIMEOUT,
    threads: int = DEFAULT_THREADS,
    banner: bool = True,
    stream_path: Path | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    on_discovery: Callable[[ScanResult], None] | None = None,
) -> list[ScanResult]:
    """Scan a set of hosts/ports in parallel and return the (sorted) results."""
    jobs = [(host, port) for host in hosts for port in ports]
    results: list[ScanResult] = []

    if not jobs:
        return results

    stream_file = None
    if stream_path is not None:
        stream_file = stream_path.open("w", encoding="utf-8", buffering=1)
        stream_file.write(
            json.dumps(
                {
                    "event": "scan_start",
                    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "hosts": len({host for host, _ in jobs}),
                    "ports": len({port for _, port in jobs}),
                    "total_probes": len(jobs),
                }
            )
            + "\n"
        )

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
            future_map = {
                executor.submit(scan_port, host, port, timeout, banner): (host, port)
                for host, port in jobs
            }

            completed = 0
            total = len(future_map)
            for future in concurrent.futures.as_completed(future_map):
                enriched = enrich_result(future.result())
                results.append(enriched)
                completed += 1

                if on_progress is not None:
                    on_progress(completed, total)

                if enriched.is_open:
                    if on_discovery is not None:
                        on_discovery(enriched)
                    if stream_file is not None:
                        stream_file.write(
                            json.dumps(asdict(enriched), default=list) + "\n"
                        )
    finally:
        if stream_file is not None:
            stream_file.write(
                json.dumps(
                    {
                        "event": "scan_end",
                        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                        "open_ports_found": sum(1 for r in results if r.is_open),
                        "total_results": len(results),
                    }
                )
                + "\n"
            )
            stream_file.close()

    return sorted(results, key=lambda r: (r.host, r.port))


def open_results(results: Iterable[ScanResult]) -> list[ScanResult]:
    return [result for result in results if result.is_open]
