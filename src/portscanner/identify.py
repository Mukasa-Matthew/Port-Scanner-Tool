from __future__ import annotations

import re


def split_product_version(text: str) -> tuple[str, str | None]:
    """Split a Server-header-style value into (product, version)."""
    text = text.strip()
    m = re.match(r"^(?P<product>\S.*?)/(?P<version>\d[\w.\-+]*)", text)
    if m:
        return m.group("product").strip(), m.group("version")
    parts = text.split()
    return (parts[0] if parts else text), None


def identify_service(banner: str | None) -> tuple[str | None, str | None, str | None]:
    """Identify (protocol, product, version) from live banner content."""
    if not banner:
        return None, None, None

    head = banner[:512]
    first_line = head.splitlines()[0] if head else ""

    m = re.match(
        r"^SSH-(?P<sshver>\d+\.\d+)-(?P<product>[\w.\-]+)(?:\s+(?P<version>\S+))?",
        first_line,
    )
    if m:
        product = m.group("product")
        version = m.group("version")
        tail = re.search(r"[_\-](\d[\w.\-]*)$", product)
        if tail:
            version = tail.group(1)
            product = product[: tail.start()]
        return "ssh", product, version

    if first_line.startswith(("HTTP/1.", "HTTP/2")):
        server = re.search(
            r"^Server:\s*(?P<server>.+?)\s*$", head, re.MULTILINE | re.IGNORECASE
        )
        if server:
            product, version = split_product_version(server.group("server").strip())
            return "http", product, version
        return "http", None, None

    if first_line.startswith(("220 ", "220-")):
        text = first_line[4:].strip()
        lower = text.lower()
        if any(token in lower for token in ("smtp", "esmtp", "postfix", "exim")):
            product, version = split_product_version(text)
            return "smtp", product, version
        if any(token in lower for token in ("ftp", "filezilla", "vsftpd", "proftpd")):
            product, version = split_product_version(text)
            return "ftp", product, version
        if "vmware authentication daemon" in lower:
            m = re.search(r"version\s+([\d.]+)", text, re.IGNORECASE)
            return "vmware-authd", "VMware Authentication Daemon", m.group(1) if m else None

    if first_line.startswith(("+OK", "+OK ")):
        return "pop3", None, None

    if first_line.startswith("* OK"):
        return "imap", None, None

    if "mysql" in head.lower() and "\x00" in banner[:5]:
        m = re.search(r"([4-9]\.\d+\.\d+[\w.\-]*)", head)
        return "mysql", "MySQL", m.group(1) if m else None

    if head.startswith("RFB "):
        return "vnc", "VNC", first_line.strip()

    if "redis" in head.lower():
        return "redis", "Redis", None

    return None, None, None
