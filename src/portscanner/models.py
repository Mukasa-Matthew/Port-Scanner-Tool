from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ScanResult:
    host: str
    port: int
    state: str
    latency_ms: float | None
    banner: str | None = None
    service: str = "unknown"
    protocol: str | None = None
    product: str | None = None
    version: str | None = None
    risk: str = "info"
    risk_reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_open(self) -> bool:
        return self.state == "open"
