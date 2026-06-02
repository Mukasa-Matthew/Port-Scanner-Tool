from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path

from .discovery import Device
from .models import ScanResult
from .scanner import open_results

try:
    from rich.console import Console
    from rich.table import Table

    RICH_AVAILABLE = True
except ImportError:
    Console = None
    Table = None
    RICH_AVAILABLE = False


RISK_COLORS = {
    "high": "bold red",
    "medium": "yellow",
    "low": "green",
    "info": "cyan",
}


def _device_name(device: Device) -> str:
    return device.mdns_name or device.hostname or "-"


def format_live_device(device: Device) -> str:
    parts = [f"DEVICE {device.ip}"]
    name = device.mdns_name or device.hostname
    if name:
        parts.append(f"[{name}]")
    vendor = device.display_vendor
    if vendor:
        parts.append(f"({vendor})")
    if device.mac:
        parts.append(f"mac={device.mac}")
    if device.responded_port is not None:
        parts.append(f"via tcp/{device.responded_port}")
    return " ".join(parts)


def print_devices(devices: list[Device]) -> None:
    if RICH_AVAILABLE and Console is not None and Table is not None:
        console = Console()
        if not devices:
            console.print("[yellow]No live devices found during discovery.[/yellow]")
            return

        table = Table(title=f"Live Devices ({len(devices)} found)")
        table.add_column("IP", style="cyan")
        table.add_column("Name")
        table.add_column("Vendor")
        table.add_column("MAC")
        table.add_column("Responded on")
        table.add_column("Latency", justify="right")

        for device in devices:
            vendor_display = device.display_vendor or "-"
            if device.is_randomized_mac and not device.vendor:
                vendor_display = f"[yellow]{vendor_display}[/yellow]"
            table.add_row(
                device.ip,
                _device_name(device),
                vendor_display,
                device.mac or "-",
                f"tcp/{device.responded_port}" if device.responded_port is not None else "-",
                f"{device.latency_ms} ms" if device.latency_ms is not None else "-",
            )
        console.print(table)
        return

    if not devices:
        print("No live devices found during discovery.")
        return

    print(f"Live Devices ({len(devices)} found)")
    print("-" * 96)
    for device in devices:
        name = _device_name(device)
        vendor = device.display_vendor or "-"
        mac = device.mac or "-"
        port = f"tcp/{device.responded_port}" if device.responded_port is not None else "-"
        latency = f"{device.latency_ms} ms" if device.latency_ms is not None else "-"
        print(f"{device.ip:<18} {name:<30} {vendor:<28} {mac:<19} {port:<10} {latency}")


def truncate(text: str, limit: int = 80) -> str:
    text = text.replace("\r", "\\r").replace("\n", " | ")
    if len(text) > limit:
        return text[: limit - 1] + "..."
    return text


def format_live_discovery(result: ScanResult) -> str:
    detected = result.protocol or result.service or "?"
    if result.product:
        detected = f"{detected}: {result.product}"
    if result.version:
        detected += f" {result.version}"

    color = RISK_COLORS.get(result.risk, "white")
    if RICH_AVAILABLE:
        return (
            f"[{color}]OPEN[/{color}] {result.host}:{result.port} "
            f"[bold]{detected}[/bold] "
            f"[{color}]({result.risk})[/{color}]"
        )
    return f"OPEN {result.host}:{result.port} {detected} ({result.risk})"


def print_results(results: list[ScanResult]) -> None:
    opens = open_results(results)

    if RICH_AVAILABLE and Console is not None and Table is not None:
        console = Console()
        table = Table(title="Open TCP Ports (live banner-based identification)")
        table.add_column("Host", style="cyan")
        table.add_column("Port", justify="right")
        table.add_column("Service")
        table.add_column("Detected")
        table.add_column("Version")
        table.add_column("Risk")
        table.add_column("Banner", overflow="fold")

        for result in opens:
            color = RISK_COLORS.get(result.risk, "white")
            detected = result.protocol or "-"
            if result.product:
                detected = (
                    f"{result.protocol}: {result.product}" if result.protocol else result.product
                )
            version = result.version or "-"
            table.add_row(
                result.host,
                str(result.port),
                result.service,
                detected,
                version,
                f"[{color}]{result.risk}[/{color}]",
                truncate(result.banner) if result.banner else "",
            )

        if opens:
            console.print(table)
            for result in opens:
                if result.risk_reasons and result.risk in {"high", "medium"}:
                    color = RISK_COLORS[result.risk]
                    console.print(
                        f"  [{color}]![/{color}] {result.host}:{result.port} - "
                        + "; ".join(result.risk_reasons)
                    )
        else:
            console.print("[yellow]No open TCP ports found.[/yellow]")
        return

    if not opens:
        print("No open TCP ports found.")
        return

    print("Open TCP Ports")
    print("-" * 88)
    for result in opens:
        version = f" v{result.version}" if result.version else ""
        detected = f"{result.protocol}{version}" if result.protocol else result.service
        banner = f" | {truncate(result.banner)}" if result.banner else ""
        print(f"[{result.risk:>6}] {result.host}:{result.port:<5} {detected:<25}{banner}")
        for reason in result.risk_reasons:
            print(f"         ! {reason}")


def write_json(results: list[ScanResult], output_path: Path) -> None:
    payload = {
        "scanner": "portscanner",
        "scan_type": "tcp_connect",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "open_ports": [asdict(result) for result in open_results(results)],
        "all_results": [asdict(result) for result in results],
    }
    output_path.write_text(json.dumps(payload, indent=2, default=list), encoding="utf-8")
