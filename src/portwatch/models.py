from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class PortEntry:
    protocol: str
    local_address: str
    port: int
    pid: int | None
    process_name: str
    command: str = ""
    state: str = "LISTEN"

    @property
    def is_public_bind(self) -> bool:
        addr = self.local_address.strip().strip("[]").lower()
        return addr in {"0.0.0.0", "::", "*", ""}

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["is_public_bind"] = self.is_public_bind
        return data

    def key(self) -> tuple[str, str, int]:
        return (self.protocol.lower(), self.local_address.lower(), self.port)


@dataclass(frozen=True)
class PortDiff:
    opened: list[PortEntry]
    closed: list[PortEntry]
    changed: list[tuple[PortEntry, PortEntry]]

    def is_empty(self) -> bool:
        return not self.opened and not self.closed and not self.changed

    def to_dict(self) -> dict[str, object]:
        return {
            "opened": [e.to_dict() for e in self.opened],
            "closed": [e.to_dict() for e in self.closed],
            "changed": [
                {"before": b.to_dict(), "after": a.to_dict()} for b, a in self.changed
            ],
        }
