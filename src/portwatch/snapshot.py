from __future__ import annotations

import json
from pathlib import Path

from .models import PortDiff, PortEntry


def compute_diff(before: list[PortEntry], after: list[PortEntry]) -> PortDiff:
    before_map = {e.key(): e for e in before}
    after_map = {e.key(): e for e in after}

    opened = [
        after_map[k]
        for k in sorted(after_map.keys() - before_map.keys(), key=lambda x: (x[2], x[0], x[1]))
    ]
    closed = [
        before_map[k]
        for k in sorted(before_map.keys() - after_map.keys(), key=lambda x: (x[2], x[0], x[1]))
    ]
    changed: list[tuple[PortEntry, PortEntry]] = []
    for k in sorted(before_map.keys() & after_map.keys(), key=lambda x: (x[2], x[0], x[1])):
        b, a = before_map[k], after_map[k]
        if b.pid != a.pid or b.process_name != a.process_name:
            changed.append((b, a))

    return PortDiff(opened=opened, closed=closed, changed=changed)


def save_snapshot(path: str | Path, entries: list[PortEntry]) -> None:
    target = Path(path)
    payload = [e.to_dict() for e in entries]
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_snapshot(path: str | Path) -> list[PortEntry]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    entries: list[PortEntry] = []
    for item in raw:
        entries.append(
            PortEntry(
                protocol=str(item["protocol"]),
                local_address=str(item["local_address"]),
                port=int(item["port"]),
                pid=int(item["pid"]) if item.get("pid") is not None else None,
                process_name=str(item.get("process_name", "unknown")),
                command=str(item.get("command", "")),
                state=str(item.get("state", "LISTEN")),
            )
        )
    return entries
