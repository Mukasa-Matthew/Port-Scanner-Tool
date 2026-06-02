from __future__ import annotations

import re
import socket

SERVICE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9+\-]*$", re.IGNORECASE)


def lookup_service_name(port: int) -> str:
    """Look up a TCP service name from the OS service database.

    Not thread-safe on glibc; call only from the main thread.
    """
    try:
        raw = socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"

    raw = raw.strip()
    if not raw or not SERVICE_NAME_PATTERN.match(raw):
        return "unknown"

    return raw.lower()
