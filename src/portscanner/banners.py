from __future__ import annotations

import socket

HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n"


def grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str | None:
    """Read what an open service sends; fall back to an HTTP HEAD probe if silent."""
    sock.settimeout(timeout)

    try:
        peek = sock.recv(1024, socket.MSG_PEEK)
    except (socket.timeout, BlockingIOError):
        peek = b""
    except OSError:
        return None

    if not peek:
        try:
            host_header = host.encode("ascii", errors="ignore") or b"localhost"
            sock.sendall(HTTP_PROBE % host_header)
        except OSError:
            return None

    try:
        data = sock.recv(2048)
    except (socket.timeout, OSError):
        return None

    if not data:
        return None

    return data.decode("utf-8", errors="replace").strip()
