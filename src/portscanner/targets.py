from __future__ import annotations

import ipaddress

MAX_CIDR_HOSTS = 256


def parse_port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f"Invalid port '{value}'") from exc

    if port < 1 or port > 65535:
        raise ValueError(f"Port must be between 1 and 65535: {port}")

    return port


def parse_ports(port_spec: str) -> list[int]:
    """Parse strings like '22,80,1000-1010' into a sorted list of ports."""
    ports: set[int] = set()

    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start = parse_port_number(start_text)
            end = parse_port_number(end_text)
            if start > end:
                raise ValueError(f"Invalid port range '{part}': start is greater than end")
            ports.update(range(start, end + 1))
        else:
            ports.add(parse_port_number(part))

    if not ports:
        raise ValueError("No valid ports were provided")

    return sorted(ports)


def parse_targets(target_spec: str, max_hosts: int = MAX_CIDR_HOSTS) -> list[str]:
    """Parse a hostname/IP or a CIDR network into a list of hosts."""
    target_spec = target_spec.strip()
    if not target_spec:
        raise ValueError("Target cannot be empty")

    if "/" not in target_spec:
        return [target_spec]

    try:
        network = ipaddress.ip_network(target_spec, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR target '{target_spec}'") from exc

    hosts = [str(host) for host in network.hosts()]
    if len(hosts) > max_hosts:
        raise ValueError(
            f"CIDR target expands to {len(hosts)} hosts, which is above the safety limit "
            f"of {max_hosts}. Use --max-hosts {len(hosts)} if this is intentional."
        )

    return hosts
