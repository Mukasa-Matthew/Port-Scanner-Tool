"""MAC vendor lookup via the live IEEE OUI registry, cached locally."""

from __future__ import annotations

import csv
import os
import time
from pathlib import Path
from typing import Callable
from urllib.error import URLError
from urllib.request import Request, urlopen

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
DEFAULT_CACHE_MAX_AGE_DAYS = 30
DEFAULT_FETCH_TIMEOUT = 15.0


def default_cache_path() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / "portscanner" / "oui.csv"


def cache_age_days(path: Path) -> float | None:
    if not path.exists():
        return None
    return (time.time() - path.stat().st_mtime) / 86400


def fetch_oui_csv(url: str = OUI_URL, timeout: float = DEFAULT_FETCH_TIMEOUT) -> bytes:
    req = Request(url, headers={"User-Agent": "portscanner/0.1"})
    with urlopen(req, timeout=timeout) as response:
        return response.read()


def ensure_cache(
    path: Path | None = None,
    max_age_days: float = DEFAULT_CACHE_MAX_AGE_DAYS,
    force_refresh: bool = False,
    fetcher: Callable[[], bytes] | None = None,
) -> Path | None:
    """Ensure a usable OUI CSV exists at `path`. Returns the path or None."""
    target = path if path is not None else default_cache_path()
    age = cache_age_days(target)

    if not force_refresh and age is not None and age < max_age_days:
        return target

    try:
        data = (fetcher or fetch_oui_csv)()
    except (URLError, OSError, TimeoutError):
        return target if target.exists() else None

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    except OSError:
        return target if target.exists() else None

    return target


def parse_oui_csv(content: str) -> dict[str, str]:
    """Parse the IEEE OUI CSV into `{oui_prefix: organization}`."""
    table: dict[str, str] = {}
    reader = csv.reader(content.splitlines())

    header = next(reader, None)
    if not header:
        return table

    for row in reader:
        if len(row) < 3:
            continue
        oui = row[1].strip().upper()
        org = row[2].strip()
        if len(oui) == 6 and org and all(c in "0123456789ABCDEF" for c in oui):
            table[oui] = org

    return table


def load_oui_table(path: Path | None = None) -> dict[str, str]:
    target = path if path is not None else default_cache_path()
    if not target.exists():
        return {}

    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}

    return parse_oui_csv(content)


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None

    cleaned = mac.replace(":", "").replace("-", "").replace(".", "").upper().strip()
    if len(cleaned) < 6:
        return None
    prefix = cleaned[:6]
    if not all(c in "0123456789ABCDEF" for c in prefix):
        return None
    return prefix


def lookup_vendor(mac: str | None, table: dict[str, str]) -> str | None:
    prefix = normalize_mac(mac)
    if prefix is None:
        return None
    return table.get(prefix)


def get_oui_table(
    cache_path: Path | None = None,
    force_refresh: bool = False,
    max_age_days: float = DEFAULT_CACHE_MAX_AGE_DAYS,
) -> dict[str, str]:
    target = ensure_cache(
        path=cache_path,
        max_age_days=max_age_days,
        force_refresh=force_refresh,
    )
    if target is None:
        return {}
    return load_oui_table(target)
