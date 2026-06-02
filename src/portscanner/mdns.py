"""Minimal mDNS (RFC 6762) reverse-PTR query for hostname discovery."""

from __future__ import annotations

import random
import socket
import struct

MDNS_PORT = 5353
DEFAULT_TIMEOUT = 0.6

DNS_TYPE_PTR = 0x000C
DNS_CLASS_IN = 0x0001
DNS_QU_BIT = 0x8000
DNS_COMPRESSION_MASK = 0xC0


def reverse_ptr_name(ip: str) -> str:
    """Convert `192.168.1.5` into `5.1.168.192.in-addr.arpa`."""
    parts = ip.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        raise ValueError(f"Not an IPv4 address: {ip!r}")
    return ".".join(reversed(parts)) + ".in-addr.arpa"


def encode_dns_name(name: str) -> bytes:
    encoded = bytearray()
    for label in name.split("."):
        if not label:
            continue
        data = label.encode("ascii", errors="replace")
        if len(data) > 63:
            raise ValueError(f"DNS label too long: {label!r}")
        encoded.append(len(data))
        encoded.extend(data)
    encoded.append(0)
    return bytes(encoded)


def build_ptr_query(ip: str, transaction_id: int | None = None) -> bytes:
    if transaction_id is None:
        transaction_id = random.randint(0, 0xFFFF)

    header = struct.pack(">HHHHHH", transaction_id, 0x0000, 1, 0, 0, 0)
    qname = encode_dns_name(reverse_ptr_name(ip))
    qsection = qname + struct.pack(">HH", DNS_TYPE_PTR, DNS_CLASS_IN | DNS_QU_BIT)

    return header + qsection


def _skip_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if (length & DNS_COMPRESSION_MASK) == DNS_COMPRESSION_MASK:
            return offset + 2
        offset += length + 1
    return offset


def _read_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 16:
        return "", offset

    labels: list[str] = []
    jumped = False
    next_offset = offset

    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if (length & DNS_COMPRESSION_MASK) == DNS_COMPRESSION_MASK:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = pointer
            if offset >= len(data):
                break
            continue
        offset += 1
        if offset + length > len(data):
            break
        labels.append(data[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length
        if not jumped:
            next_offset = offset

    return ".".join(labels), next_offset


def parse_ptr_response(data: bytes) -> str | None:
    """Return the first PTR rdata in a DNS response, or None."""
    if len(data) < 12:
        return None

    _, _, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
    if ancount == 0:
        return None

    offset = 12

    for _ in range(qdcount):
        offset = _skip_name(data, offset)
        offset += 4

    for _ in range(ancount):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            return None
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        if rtype == DNS_TYPE_PTR:
            name, _ = _read_name(data, offset)
            name = name.rstrip(".")
            if name and not name.endswith(".in-addr.arpa"):
                return name
        offset += rdlength

    return None


def query_mdns_hostname(ip: str, timeout: float = DEFAULT_TIMEOUT) -> str | None:
    """Send a unicast mDNS PTR query and return the hostname the device advertises."""
    try:
        query = build_ptr_query(ip)
    except ValueError:
        return None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (ip, MDNS_PORT))
        data, _ = sock.recvfrom(4096)
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()

    return parse_ptr_response(data)
