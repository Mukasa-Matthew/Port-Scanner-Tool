"""Command-line interface for portscanner."""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from . import __version__
from .discovery import DEFAULT_DISCOVERY_THREADS, DEFAULT_PROBE_TIMEOUT, discover_hosts
from .oui import default_cache_path, get_oui_table
from .reporter import (
    format_live_device,
    format_live_discovery,
    print_devices,
    print_results,
    write_json,
)
from .scanner import DEFAULT_THREADS, DEFAULT_TIMEOUT, open_results, scan_targets
from .targets import MAX_CIDR_HOSTS, parse_ports, parse_targets

try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    RICH_AVAILABLE = True
except ImportError:
    Console = None
    Progress = None
    SpinnerColumn = None
    TextColumn = None
    TimeElapsedColumn = None
    RICH_AVAILABLE = False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="TCP connect port scanner with live banner-based service identification.",
        epilog="Example: portscanner 127.0.0.1 -p 1-1024 --i-have-permission",
    )
    parser.add_argument("--version", action="version", version=f"portscanner {__version__}")
    parser.add_argument(
        "target",
        help="Target host/IP or CIDR, e.g. 127.0.0.1 or 192.168.1.0/24",
    )
    parser.add_argument(
        "-p",
        "--ports",
        help="Ports to scan, e.g. 22,80,443 or 1-1024 (required unless --discover-only)",
    )

    discovery_group = parser.add_argument_group("host discovery")
    discovery_group.add_argument(
        "--no-discover",
        action="store_true",
        help="Disable host discovery for CIDR targets and port-scan every host (slower).",
    )
    discovery_group.add_argument(
        "--discover-only",
        action="store_true",
        help="List live devices on the network without performing a port scan.",
    )
    discovery_group.add_argument(
        "--discover-timeout",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT,
        help=f"Per-probe timeout for discovery in seconds. Default: {DEFAULT_PROBE_TIMEOUT}",
    )
    discovery_group.add_argument(
        "--discover-threads",
        type=int,
        default=DEFAULT_DISCOVERY_THREADS,
        help=f"Worker threads for discovery probes. Default: {DEFAULT_DISCOVERY_THREADS}",
    )
    discovery_group.add_argument(
        "--no-vendor",
        action="store_true",
        help="Skip MAC vendor lookup via the IEEE OUI registry.",
    )
    discovery_group.add_argument(
        "--update-oui",
        action="store_true",
        help="Force a re-download of the IEEE OUI registry before running discovery.",
    )
    discovery_group.add_argument(
        "--no-mdns",
        action="store_true",
        help="Skip mDNS / Bonjour hostname queries.",
    )
    discovery_group.add_argument(
        "--mdns-timeout",
        type=float,
        default=0.6,
        help="Per-host mDNS query timeout in seconds. Default: 0.6",
    )

    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Number of worker threads. Default: {DEFAULT_THREADS}",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Connection timeout in seconds. Default: {DEFAULT_TIMEOUT}",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Disable banner grabbing (banner grabbing is on by default)",
    )
    parser.add_argument("--json", type=Path, help="Write final scan results to a JSON file")
    parser.add_argument(
        "--stream",
        type=Path,
        help="Stream open ports to a JSON-Lines file in real time.",
    )
    parser.add_argument(
        "--max-hosts",
        type=int,
        default=MAX_CIDR_HOSTS,
        help=f"Safety limit for CIDR target expansion. Default: {MAX_CIDR_HOSTS}",
    )
    parser.add_argument(
        "--i-have-permission",
        action="store_true",
        help="Confirm you are authorized to scan the target",
    )
    return parser


def validate_args(args: argparse.Namespace) -> None:
    if args.threads < 1:
        raise ValueError("--threads must be at least 1")
    if args.timeout <= 0:
        raise ValueError("--timeout must be greater than 0")
    if args.max_hosts < 1:
        raise ValueError("--max-hosts must be at least 1")
    if args.discover_threads < 1:
        raise ValueError("--discover-threads must be at least 1")
    if args.discover_timeout <= 0:
        raise ValueError("--discover-timeout must be greater than 0")
    if args.mdns_timeout <= 0:
        raise ValueError("--mdns-timeout must be greater than 0")
    if args.no_discover and args.discover_only:
        raise ValueError("--no-discover and --discover-only cannot be used together")
    if not args.discover_only and not args.ports:
        raise ValueError("-p/--ports is required unless using --discover-only")
    if not args.i_have_permission:
        raise ValueError(
            "Authorization confirmation required. Re-run with --i-have-permission only "
            "if you own the target or have explicit permission to scan it."
        )


def _run_progress(description: str, total: int, work):
    if RICH_AVAILABLE and Progress is not None and Console is not None:
        console = Console()
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task(description, total=total)

            def on_progress(completed: int, _total: int) -> None:
                progress.update(task, completed=completed)

            return work(progress, on_progress)

    completed_total = total

    def on_progress(completed: int, _total: int) -> None:
        print(f"{description}: {completed}/{completed_total}", end="\r", flush=True)

    result = work(None, on_progress)
    print()
    return result


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        validate_args(args)
        hosts = parse_targets(args.target, args.max_hosts)
        ports = parse_ports(args.ports) if args.ports else []
    except ValueError as exc:
        parser.error(str(exc))

    is_cidr = "/" in args.target
    do_discover = is_cidr and not args.no_discover

    if args.discover_only:
        do_discover = True

    started = time.perf_counter()

    devices = []
    if do_discover:
        print(f"Discovering live devices on {args.target} ({len(hosts)} host(s))...")

        oui_table: dict[str, str] = {}
        if not args.no_vendor:
            cache_path = default_cache_path()
            if args.update_oui or not cache_path.exists():
                print(
                    "Fetching IEEE OUI registry for MAC vendor lookup "
                    f"(cached at {cache_path})..."
                )
            oui_table = get_oui_table(force_refresh=args.update_oui)
            if not oui_table:
                print(
                    "Warning: could not load OUI registry; "
                    "device vendors will not be identified."
                )

        def discover_work(progress, on_progress):
            def on_discovery(device):
                line = format_live_device(device)
                if progress is not None:
                    progress.console.print(line)
                else:
                    print(line, flush=True)

            return discover_hosts(
                hosts=hosts,
                timeout=args.discover_timeout,
                threads=args.discover_threads,
                on_progress=on_progress,
                on_discovery=on_discovery,
                oui_table=oui_table,
                query_mdns=not args.no_mdns,
                mdns_timeout=args.mdns_timeout,
            )

        devices = _run_progress("Discovering", len(hosts), discover_work)
        print_devices(devices)

        if args.discover_only:
            elapsed = time.perf_counter() - started
            print(f"Discovery complete in {elapsed:.2f}s. Live devices: {len(devices)}")
            return 0

        if not devices:
            print("No live devices found. Nothing to port-scan.")
            return 0

        scan_hosts = [d.ip for d in devices]
    else:
        scan_hosts = hosts

    print(f"Authorized TCP connect scan: {len(scan_hosts)} host(s), {len(ports)} port(s)")
    if args.stream:
        print(f"Streaming live discoveries to {args.stream} (tail -f to watch)")

    def scan_work(progress, on_progress):
        def on_discovery(result):
            line = format_live_discovery(result)
            if progress is not None:
                progress.console.print(line)
            else:
                print(line, flush=True)

        return scan_targets(
            hosts=scan_hosts,
            ports=ports,
            timeout=args.timeout,
            threads=args.threads,
            banner=not args.no_banner,
            stream_path=args.stream,
            on_progress=on_progress,
            on_discovery=on_discovery,
        )

    results = _run_progress("Scanning", len(scan_hosts) * len(ports), scan_work)

    elapsed = time.perf_counter() - started

    print_results(results)
    print(f"Scan complete in {elapsed:.2f}s. Open ports found: {len(open_results(results))}")

    if args.json:
        write_json(results, args.json)
        print(f"JSON results written to {args.json}")

    return 0
