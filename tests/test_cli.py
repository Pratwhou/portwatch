from __future__ import annotations

import json
from pathlib import Path

from portwatch.cli import main
from portwatch.models import PortEntry
from portwatch.platform_probe import kill_pid
from portwatch.snapshot import compute_diff, load_snapshot, save_snapshot


def test_snapshot_round_trip_and_diff(tmp_path: Path) -> None:
    snap = tmp_path / "snap.json"
    before = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "node"),
        PortEntry("tcp", "0.0.0.0", 5432, 200, "postgres"),
    ]
    save_snapshot(snap, before)
    loaded = load_snapshot(snap)
    assert loaded == before

    after = [
        PortEntry("tcp", "127.0.0.1", 3000, 101, "node"),
        PortEntry("tcp", "127.0.0.1", 8080, 300, "python"),
    ]
    diff = compute_diff(loaded, after)
    assert [e.port for e in diff.opened] == [8080]
    assert [e.port for e in diff.closed] == [5432]
    assert len(diff.changed) == 1
    assert diff.changed[0][0].pid == 100
    assert diff.changed[0][1].pid == 101


def test_kill_pid_protects_system_pids() -> None:
    ok, msg = kill_pid(1, force=True, dry_run=False)
    assert ok is False
    assert "protected" in msg.lower()

    ok_dry, msg_dry = kill_pid(99999, force=False, dry_run=True)
    assert ok_dry is True
    assert "dry-run" in msg_dry


def test_cli_free_json(capsys) -> None:
    rc = main(["free", "--start", "47000", "--count", "2", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["host"] == "127.0.0.1"
    assert len(payload["ports"]) == 2
