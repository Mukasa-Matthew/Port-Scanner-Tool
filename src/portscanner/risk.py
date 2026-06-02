from __future__ import annotations

RISK_LEVELS = ("high", "medium", "low", "info")


def classify_risk(
    port: int,
    protocol: str | None,
    service: str,
    banner: str | None,
) -> tuple[str, tuple[str, ...]]:
    """Return (risk_level, reasons) for an open port based on its live banner."""
    reasons: list[str] = []
    proto = (protocol or service or "").lower()

    if proto == "telnet" or service == "telnet":
        return "high", ("Telnet sends credentials in cleartext",)

    if proto == "ftp" or service == "ftp":
        reasons.append("FTP transmits credentials and data in cleartext")
        if banner and "anonymous" in banner.lower():
            reasons.append("Banner mentions anonymous access")
        return "high", tuple(reasons)

    if proto == "smtp" and banner and "open relay" in banner.lower():
        return "high", ("Banner suggests open relay",)

    if proto in {"mysql", "postgresql", "mssql", "mongodb", "redis"}:
        reasons.append(f"Database service ({proto}) exposed on the network")
        if proto == "redis" and banner and "noauth" in banner.lower():
            reasons.append("Redis reports no authentication required")
        return "high", tuple(reasons)

    if proto == "vnc" or service == "vnc":
        return "high", ("VNC remote desktop exposed",)

    if service == "rdp" or port == 3389:
        return "medium", ("RDP exposed on the network",)

    if service in {"netbios-ssn", "microsoft-ds"} or port in {139, 445}:
        return "medium", ("SMB/NetBIOS exposed",)

    if proto == "ssh":
        return "low", ("SSH - prefer key-based auth and fail2ban",)

    if proto == "http":
        return "low", ("HTTP without TLS",)

    if proto in {"https", "imaps", "pop3s"} or service in {"https", "imaps", "pop3s"}:
        return "info", ("Encrypted service",)

    return "info", ()
