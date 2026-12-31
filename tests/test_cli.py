from __future__ import annotations

import json
import os
from contextlib import nullcontext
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


def test_watch_reports_opened_and_closed_ports(monkeypatch, capsys) -> None:
    from portwatch import cli

    try:
        cli.build_parser().parse_args(["list", "--watch"])
    except SystemExit as error:
        raise AssertionError("list should accept --watch") from error

    first = PortEntry("tcp", "127.0.0.1", 3000, 100, "node")
    second = PortEntry("tcp", "127.0.0.1", 8080, 200, "python")
    scans = iter([[first], [second]])
    delays = []

    def pause(seconds):
        delays.append(seconds)
        if len(delays) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: next(scans))
    monkeypatch.setattr(cli, "sleep", pause)

    assert main(["list", "--watch", "--interval", "0.25"]) == 0
    output = capsys.readouterr().out
    assert "+ TCP 127.0.0.1:8080" in output
    assert "- TCP 127.0.0.1:3000" in output
    assert delays == [0.25, 0.25]


def test_watch_rejects_invalid_intervals(capsys) -> None:
    for interval in ("0", "-1", "nan", "inf"):
        assert main(["list", "--watch", "--interval", interval]) == 2
        assert "positive finite" in capsys.readouterr().err


def test_watch_reports_interval_overflow(monkeypatch, capsys) -> None:
    from portwatch import cli

    def unsupported_interval(seconds):
        assert seconds == 1e100
        raise OverflowError("timestamp out of range")

    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [])
    monkeypatch.setattr(cli, "sleep", unsupported_interval)

    assert main(["list", "--watch", "--interval", "1e100"]) == 2
    assert "exceeds the supported sleep duration" in capsys.readouterr().err


def test_watch_redraws_the_interactive_table(monkeypatch, capsys) -> None:
    from portwatch import cli

    before = PortEntry("tcp", "127.0.0.1", 3000, 100, "node")
    after = PortEntry("tcp", "127.0.0.1", 8080, 200, "python")
    scans = iter([[before], [before], [after]])
    pauses = 0

    def stop_after_three_frames(seconds):
        nonlocal pauses
        pauses += 1
        if pauses == 3:
            raise KeyboardInterrupt

    monkeypatch.setenv("LINES", "24")
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((100, 24)))
    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: next(scans))
    monkeypatch.setattr(cli, "sleep", stop_after_three_frames)

    assert cli.main(["list", "--watch"]) == 0
    initial, unchanged, changed = capsys.readouterr().out.split("\033[H\033[J")[1:]
    assert "127.0.0.1:3000" in initial
    assert "127.0.0.1:3000" in unchanged
    assert "+ TCP 127.0.0.1:8080" in changed
    assert "- TCP 127.0.0.1:3000" in changed


def test_watch_without_redraw_does_not_emit_terminal_controls(monkeypatch, capsys) -> None:
    from portwatch import cli

    first = PortEntry("tcp", "127.0.0.1", 3000, 100, "node")
    scans = iter([[first], [first], []])
    pauses = iter([None, None])

    def pause(seconds):
        if next(pauses, False) is False:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: next(scans))
    monkeypatch.setattr(cli, "sleep", pause)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert "[" not in output
    assert output.count("PROTO") == 1
    assert "- TCP 127.0.0.1:3000" in output


def test_watch_exits_cleanly_if_interrupted_during_terminal_setup(monkeypatch) -> None:
    from portwatch import cli

    def interrupt():
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_can_redraw", interrupt)
    assert cli.main(["list", "--watch"]) == 0


def test_watch_oversized_frames_use_plain_changed_snapshots(monkeypatch, capsys) -> None:
    from portwatch import cli

    first = PortEntry("tcp", "127.0.0.1", 3000, 100, "node")
    scans = iter([[first], [first], []])
    pauses = iter([None, None])

    def pause(seconds):
        if next(pauses, False) is False:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setenv("LINES", "100")
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((100, 2)))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: next(scans))
    monkeypatch.setattr(cli, "sleep", pause)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert "\033[" not in output
    assert output.count("PROTO") == 1
    assert "- TCP 127.0.0.1:3000" in output


def test_watch_uses_plain_snapshots_for_wide_names_that_exceed_the_viewport(monkeypatch, capsys) -> None:
    from portwatch import cli

    entry = PortEntry("tcp", "127.0.0.1", 3000, 100, "服務器" * 7)

    def pause(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((60, 24)))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [entry])
    monkeypatch.setattr(cli, "sleep", pause)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert "服務器" in output
    assert "\033[" not in output


def test_watch_prints_fallback_when_terminal_shrinks_without_port_changes(monkeypatch, capsys) -> None:
    from portwatch import cli

    entry = PortEntry("tcp", "127.0.0.1", 3000, 100, "node")
    sizes = iter([os.terminal_size((100, 24)), os.terminal_size((100, 2))])
    pauses = iter([None])

    def pause(seconds):
        if next(pauses, False) is False:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setattr(cli, "_output_size", lambda: next(sizes))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [entry])
    monkeypatch.setattr(cli, "sleep", pause)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert output.count("\033[H\033[J") == 1
    assert output.count("127.0.0.1:3000") == 2


def test_watch_redraws_when_a_short_unicode_name_fits(monkeypatch, capsys) -> None:
    from portwatch import cli

    entry = PortEntry("tcp", "127.0.0.1", 3000, 100, "café")

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((120, 40)))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [entry])
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert "\033[H\033[J" in output
    assert "café" in output


def test_watch_renders_tabbed_names_with_a_visible_escape(monkeypatch, capsys) -> None:
    from portwatch import cli

    entry = PortEntry("tcp", "127.0.0.1", 3000, 100, "worker\tprocess")

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((120, 40)))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [entry])
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert r"worker\tprocess" in output
    assert "\t" not in output


def test_watch_releases_console_mode_on_interrupt(monkeypatch) -> None:
    from contextlib import contextmanager
    from portwatch import cli

    active = []

    @contextmanager
    def console():
        active.append("enabled")
        try:
            yield True
        finally:
            active.append("restored")

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", console)
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((120, 40)))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [])
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    assert active == ["enabled", "restored"]


def test_windows_watch_enables_both_console_flags_and_restores_them(monkeypatch) -> None:
    import ctypes
    import sys
    from types import SimpleNamespace
    from portwatch import cli

    modes = []

    def get_console_mode(handle, value):
        value._obj.value = 0x0002
        return True

    def set_console_mode(handle, value):
        modes.append(value)
        return True

    kernel = SimpleNamespace(GetConsoleMode=get_console_mode, SetConsoleMode=set_console_mode)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error: kernel, raising=False)
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(get_osfhandle=lambda fd: 1))
    monkeypatch.setattr(cli.sys, "stdout", SimpleNamespace(fileno=lambda: 1))
    with cli._windows_redraw() as enabled:
        assert enabled is True
        assert modes == [0x0007]
    assert modes == [0x0007, 0x0002]


def test_watch_uses_terminal_capabilities_instead_of_terminal_names(monkeypatch) -> None:
    import sys
    from types import SimpleNamespace

    from portwatch import cli

    definitions = {
        "st-256color": (b"\033[H", b"\033[J"),
        "vt100": (b"\033[H", b"\033[J$<50>"),
        "vt52": (b"\033H", b"\033J"),
        "dumb": (None, None),
    }
    looked_up = []

    def setupterm(terminal, fd):
        assert fd == 1
        looked_up.append(terminal)
        if terminal not in definitions:
            raise LookupError(terminal)

    fake_curses = SimpleNamespace(
        error=LookupError,
        setupterm=setupterm,
        tigetstr=lambda key: definitions[looked_up[-1]][{"home": 0, "ed": 1}[key]],
    )
    monkeypatch.setitem(sys.modules, "curses", fake_curses)
    monkeypatch.setattr(cli.os, "name", "posix")
    monkeypatch.setattr(cli.sys, "stdout", SimpleNamespace(isatty=lambda: True, fileno=lambda: 1))
    for terminal, expected in (
        ("st-256color", True), ("vt100", True), ("vt52", False), ("dumb", False), ("unknown", False)
    ):
        monkeypatch.setenv("TERM", terminal)
        assert cli._can_redraw() is expected

    monkeypatch.setenv("TERM", "st-256color")
    monkeypatch.setitem(sys.modules, "curses", None)
    assert cli._can_redraw() is False


def test_watch_escapes_names_when_stdout_cannot_encode_them(monkeypatch) -> None:
    from portwatch import cli

    entry = PortEntry("tcp", "127.0.0.1", 3000, 100, "café")
    frames = iter([[entry], []])
    pauses = iter([None])

    def pause(seconds):
        if next(pauses, False) is False:
            raise KeyboardInterrupt

    class AsciiOutput:
        encoding = "ascii"

        def write(self, text):
            text.encode(self.encoding)
            return len(text)

        def flush(self):
            pass

    with monkeypatch.context() as patch:
        output = []

        def write(text):
            text.encode("ascii")
            output.append(text)
            return len(text)

        stream = AsciiOutput()
        stream.write = write
        patch.setattr(cli.sys, "stdout", stream)
        patch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
        patch.setattr(cli, "list_listening_ports", lambda proto: next(frames))
        patch.setattr(cli, "sleep", pause)
        try:
            result = cli.main(["list", "--watch"])
        except UnicodeEncodeError as error:
            raise AssertionError("watch frames must be printable using the stdout encoding") from error

    assert result == 0
    assert r"caf\xe9" in "".join(output)
    assert "- TCP 127.0.0.1:3000" in "".join(output)


def test_watch_aligns_bind_columns_after_wide_process_names(monkeypatch, capsys) -> None:
    import unicodedata
    from portwatch import cli

    entries = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "server"),
        PortEntry("tcp", "127.0.0.1", 4000, 200, "服務器"),
    ]

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: entries)
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    header, _, *rows = capsys.readouterr().out.splitlines()
    assert len(rows) == 2
    for row in rows:
        prefix = row[:row.index("LOCAL")]
        start = sum(2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1 for char in prefix)
        assert start == header.index("BIND")


def test_watch_aligns_columns_after_escaping_non_ascii_stdout(monkeypatch) -> None:
    import io
    from portwatch import cli

    entries = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "server"),
        PortEntry("tcp", "127.0.0.1", 4000, 200, "café"),
    ]

    def stop(seconds):
        raise KeyboardInterrupt

    with io.TextIOWrapper(io.BytesIO(), encoding="ascii", write_through=True) as output:
        with monkeypatch.context() as patch:
            patch.setattr(cli.sys, "stdout", output)
            patch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
            patch.setattr(cli, "list_listening_ports", lambda proto: entries)
            patch.setattr(cli, "sleep", stop)
            assert cli.main(["list", "--watch"]) == 0
        text = output.buffer.getvalue().decode("ascii")
    assert r"caf\xe9" in text
    header, _, *rows = text.splitlines()
    assert [row.index("LOCAL") for row in rows] == [header.index("BIND")] * 2


def test_watch_aligns_columns_for_text_variation_selectors(monkeypatch, capsys) -> None:
    from portwatch import cli

    name = "dev♥︎"
    entries = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "devA"),
        PortEntry("tcp", "127.0.0.1", 4000, 200, name),
    ]

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: entries)
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    header, _, *rows = capsys.readouterr().out.splitlines()
    assert name in rows[1]
    starts = [len(row[:row.index("LOCAL")].replace("︎", "")) for row in rows]
    assert starts == [header.index("BIND")] * 2


def test_watch_accounts_for_emoji_presentation_columns(monkeypatch, capsys) -> None:
    from portwatch import cli

    name = "dev❤️"
    entries = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "devAB"),
        PortEntry("tcp", "127.0.0.1", 4000, 200, name),
    ]
    frames = iter([entries, entries])
    viewports = iter([os.terminal_size((120, 40)), os.terminal_size((35, 40))])
    pauses = iter([None])

    def pause(seconds):
        if next(pauses, False) is False:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setattr(cli, "_output_size", lambda: next(viewports))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: next(frames))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(cli, "sleep", pause)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert output.count("\033[H\033[J") == 1
    header, _, *rows = output.replace("\033[H\033[J", "").splitlines()[:4]
    assert len(rows) == 2
    starts = [len(row[:row.index("LOCAL")].replace("❤️", "xx")) for row in rows]
    assert starts == [header.index("BIND")] * 2


def test_watch_aligns_columns_for_emoji_with_skin_tone(monkeypatch, capsys) -> None:
    from portwatch import cli

    name = "dev👍🏽"
    entries = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "devAB"),
        PortEntry("tcp", "127.0.0.1", 4000, 200, name),
    ]

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: entries)
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    header, _, *rows = capsys.readouterr().out.splitlines()
    assert name in rows[1]
    starts = [len(row[:row.index("LOCAL")].replace("👍🏽", "xx")) for row in rows]
    assert starts == [header.index("BIND")] * 2


def test_watch_keeps_bind_before_terminal_dependent_process_names(monkeypatch, capsys) -> None:
    from portwatch import cli

    entries = [
        PortEntry("tcp", "127.0.0.1", 3000, 100, "node"),
        PortEntry("tcp", "127.0.0.1", 4000, 200, "café"),
    ]

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(False))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: entries)
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    header, _, *rows = capsys.readouterr().out.splitlines()
    assert header.index("BIND") < header.index("PROCESS")
    assert [row.index("LOCAL") for row in rows] == [header.index("BIND")] * 2
    assert rows[0].endswith("node") and rows[1].endswith("café")


def test_watch_uses_safe_bound_for_separately_rendered_emoji_modifier(monkeypatch, capsys) -> None:
    from portwatch import cli

    entry = PortEntry("tcp", "127.0.0.1", 3000, 100, "process-name-with-rocket-🚀🏽")
    cells = ("TCP", "127.0.0.1:3000", "100", "LOCAL")
    headers = ("PROTO", "ADDRESS", "PID", "BIND")
    prefix_width = sum(max(len(text), len(header)) + 2 for text, header in zip(cells, headers))
    width_if_rendered_separately = prefix_width + len("process-name-with-rocket-") + 4

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_redraw_mode", lambda: nullcontext(True))
    monkeypatch.setattr(cli, "_output_size", lambda: os.terminal_size((width_if_rendered_separately, 40)))
    monkeypatch.setattr(cli, "list_listening_ports", lambda proto: [entry])
    monkeypatch.setattr(cli, "sleep", stop)
    assert cli.main(["list", "--watch"]) == 0
    output = capsys.readouterr().out
    assert "🚀🏽" in output
    assert "\033[H\033[J" not in output


def test_list_rejects_interval_without_watch_before_scanning(monkeypatch, capsys) -> None:
    from portwatch import cli

    scanned = []

    def scan(proto):
        scanned.append(proto)
        return []

    monkeypatch.setattr(cli, "list_listening_ports", scan)
    for args in (["list", "--interval", "0"], ["list", "--json", "--interval", "1"]):
        assert cli.main(args) == 2
        assert "--interval requires --watch" in capsys.readouterr().err
    assert not scanned
