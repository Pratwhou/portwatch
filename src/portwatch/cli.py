from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import unicodedata
from contextlib import contextmanager
from dataclasses import replace
from time import sleep
from typing import Iterator, Sequence

from . import __version__
from .docker import annotate_docker
from .models import PortEntry
from .net import find_free_ports, parse_port_spec, parse_target, wait_for_port
from .platform_probe import kill_pid, list_listening_ports
from .snapshot import compute_diff, load_snapshot, save_snapshot


def _use_color() -> bool:
    return bool(sys.stdout.isatty()) and not os.environ.get("NO_COLOR")


def _color(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def _format_table(entries: list[PortEntry], *, color: bool = True, watch: bool = False) -> str:
    if not entries:
        return "No listening ports found."
    rows = [
        (
            e.protocol.upper(),
            f"{e.local_address}:{e.port}",
            str(e.pid) if e.pid is not None else "-",
            e.process_name,
            "PUBLIC" if e.is_public_bind else "LOCAL",
        )
        for e in entries
    ]
    headers = ("PROTO", "ADDRESS", "PID", "PROCESS", "BIND")
    if watch:
        # Process names have terminal-dependent display widths. Keep them
        # last so that the meaning and alignment of other cells is stable.
        headers = ("PROTO", "ADDRESS", "PID", "BIND", "PROCESS")
        rows = [(proto, address, pid, bind, name) for proto, address, pid, name, bind in rows]
    bind_index = 3 if watch else 4
    width = _display_width if watch else len
    widths = [max(width(headers[i]), *(width(row[i]) for row in rows)) for i in range(5)]

    def padded(value: str, column: int) -> str:
        if watch and column == 4:
            return value
        return value + " " * (widths[column] - width(value))

    lines = ["  ".join(padded(headers[i], i) for i in range(5))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        cells = [padded(value, i) for i, value in enumerate(row)]
        if color:
            cells[bind_index] = _color("33" if row[bind_index] == "PUBLIC" else "32", cells[bind_index])
        lines.append("  ".join(cells))
    return "\n".join(lines)


def _list_entries(proto: str, public_only: bool, docker: bool) -> list[PortEntry]:
    entries = list_listening_ports(proto=proto)
    if docker:
        entries = annotate_docker(entries)
    return [entry for entry in entries if entry.is_public_bind] if public_only else entries


@contextmanager
def _windows_redraw() -> Iterator[bool]:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetConsoleMode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    mode = wintypes.DWORD()
    try:
        handle = msvcrt.get_osfhandle(sys.stdout.fileno())
    except (OSError, ValueError):
        yield False
        return
    if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
        yield False
        return
    enable_processed_output = 0x0001
    enable_virtual_terminal_processing = 0x0004
    wanted = mode.value | enable_processed_output | enable_virtual_terminal_processing
    if wanted == mode.value:
        yield True
        return
    changed = False
    try:
        changed = bool(kernel.SetConsoleMode(handle, wanted))
        yield changed
    finally:
        if changed:
            kernel.SetConsoleMode(handle, mode.value)


def _can_redraw() -> bool:
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        return True
    terminal = os.environ.get("TERM")
    if not terminal or terminal == "dumb":
        return False
    try:
        import curses
    except ImportError:
        return False

    try:
        curses.setupterm(terminal, sys.stdout.fileno())
        home = curses.tigetstr("home")
        erase = curses.tigetstr("ed")
    except (curses.error, OSError, ValueError):
        return False

    # The watch renderer uses these ANSI controls. Ignore terminfo padding
    # annotations when comparing capabilities, and fall back for other controls.
    return home == b"\033[H" and erase is not None and re.sub(rb"\$<[^>]+>", b"", erase) == b"\033[J"


@contextmanager
def _redraw_mode() -> Iterator[bool]:
    if not _can_redraw():
        yield False
    elif os.name == "nt":
        with _windows_redraw() as redraw:
            yield redraw
    else:
        yield True


def _output_size() -> os.terminal_size | None:
    try:
        return os.get_terminal_size(sys.stdout.fileno())
    except (OSError, ValueError):
        return None


def _display_width(line: str, *, conservative: bool = False) -> int:
    # Overestimate ambiguous-width characters so a redraw cannot wrap in a
    # terminal configured to display those characters at double width.
    wide = {"A", "F", "W"} if conservative else {"F", "W"}
    width = 0
    last_cell = 0
    last_base = ""
    for character in line:
        if not conservative and "\U0001F3FB" <= character <= "\U0001F3FF" and last_base:
            if ("\U0001F300" <= last_base <= "\U0001FAFF" or last_base in "☝⛹✊✋✌✍"):
                if last_cell == 1:
                    width += 1
                    last_cell = 2
                last_base = ""
                continue
        if character == "\uFE0F":
            if last_cell == 1:
                width += 1
                last_cell = 2
        elif unicodedata.category(character) not in {"Mn", "Me"}:
            last_base = character
            last_cell = 2 if unicodedata.east_asian_width(character) in wide else 1
            width += last_cell
    return width


def _watch_entry(entry: PortEntry) -> PortEntry:
    def printable(value: str) -> str:
        text = "".join(character if character.isprintable() else ascii(character)[1:-1] for character in value)
        encoding = sys.stdout.encoding
        return text.encode(encoding, "backslashreplace").decode(encoding) if encoding else text

    return replace(entry, process_name=printable(entry.process_name), local_address=printable(entry.local_address))


def _watch_ports(proto: str, public_only: bool, interval: float, docker: bool) -> int:
    if not math.isfinite(interval) or interval <= 0:
        raise ValueError("--interval must be a positive finite number")
    previous = None
    was_redrawing = False
    try:
        with _redraw_mode() as interactive:
            while True:
                entries = _list_entries(proto, public_only, docker)
                diff = compute_diff(previous, entries) if previous is not None else None
                lines = [_format_table([_watch_entry(entry) for entry in entries], color=interactive, watch=True)]
                if diff is not None:
                    for sign, color, changed in (("+", "32", diff.opened), ("-", "31", diff.closed)):
                        for value in changed:
                            entry = _watch_entry(value)
                            address = f"{entry.protocol.upper()} {entry.local_address}:{entry.port}"
                            row = f"{sign} {address} ({entry.process_name}, PID {entry.pid})"
                            lines.append(_color(color, row) if interactive else row)
                frame = "\n".join(lines)
                plain = re.sub(r"\x1b\[[0-9;]*m", "", frame)
                viewport = _output_size() if interactive else None
                redraw = viewport is not None and len(plain.splitlines()) < viewport.lines and all(
                    _display_width(line, conservative=True) < viewport.columns
                    for line in plain.splitlines()
                )
                if redraw:
                    print("\033[H\033[J" + frame, flush=True)
                elif previous is None or was_redrawing or diff is not None and not diff.is_empty():
                    print(plain, flush=True)
                was_redrawing = redraw
                previous = entries
                try:
                    sleep(interval)
                except OverflowError as error:
                    raise ValueError("--interval exceeds the supported sleep duration") from error
    except KeyboardInterrupt:
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portwatch",
        description="Cross-platform zero-dependency CLI to inspect ports, kill stuck servers, find free ports, and wait for TCP readiness.",
    )
    parser.add_argument("--version", "-v", action="version", version=f"portwatch {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_list = sub.add_parser("list", help="List listening TCP/UDP ports")
    p_list.add_argument("--proto", choices=("tcp", "udp", "all"), default="all")
    p_list.add_argument("--public-only", action="store_true", help="Show only wildcard (0.0.0.0 / ::) binds")
    p_list.add_argument("--docker", action="store_true", help="Annotate published Docker ports when available")
    display = p_list.add_mutually_exclusive_group()
    display.add_argument("--json", action="store_true", help="Emit JSON output")
    display.add_argument("--watch", action="store_true", help="Refresh the table and show opened and closed ports")
    p_list.add_argument("--interval", type=float, help="Watch refresh interval in seconds (default: 2)")

    p_find = sub.add_parser("find", help="Find processes listening on specific port(s) or range")
    p_find.add_argument("spec", help="Port, comma list, or range (e.g. 3000, 3000,5173, 8000-8010)")
    p_find.add_argument("--proto", choices=("tcp", "udp", "all"), default="all")
    p_find.add_argument("--docker", action="store_true", help="Annotate published Docker ports when available")
    p_find.add_argument("--json", action="store_true")

    p_free = sub.add_parser("free", help="Find available local TCP port(s)")
    p_free.add_argument("--start", type=int, default=3000)
    p_free.add_argument("--count", type=int, default=1)
    p_free.add_argument("--host", default="127.0.0.1")
    p_free.add_argument("--json", action="store_true")

    p_kill = sub.add_parser("kill", help="Stop process(es) listening on a port")
    p_kill.add_argument("port", type=int)
    p_kill.add_argument("--proto", choices=("tcp", "udp", "all"), default="tcp")
    p_kill.add_argument("--yes", "-y", action="store_true", help="Confirm termination without prompt")
    p_kill.add_argument("--force", "-f", action="store_true", help="Force kill (SIGKILL / /F)")
    p_kill.add_argument("--dry-run", action="store_true", help="Show what would be killed without stopping anything")
    p_kill.add_argument("--json", action="store_true")

    p_wait = sub.add_parser("wait", help="Wait until a TCP port accepts connections")
    p_wait.add_argument("target", help="Port (e.g. 5432) or host:port (e.g. 127.0.0.1:5432)")
    p_wait.add_argument("--timeout", type=float, default=30.0)
    p_wait.add_argument("--interval", type=float, default=0.2)
    p_wait.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Compare current ports against a saved snapshot JSON file")
    p_diff.add_argument("--snapshot", default=".portwatch.snapshot.json")
    p_diff.add_argument("--save", action="store_true", help="Save current listening ports as the baseline snapshot")
    p_diff.add_argument("--proto", choices=("tcp", "udp", "all"), default="all")
    p_diff.add_argument("--json", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "list":
            if args.watch:
                interval = 2.0 if args.interval is None else args.interval
                return _watch_ports(args.proto, args.public_only, interval, args.docker)
            if args.interval is not None:
                raise ValueError("--interval requires --watch")
            entries = _list_entries(args.proto, args.public_only, args.docker)
            if args.json:
                print(json.dumps([e.to_dict() for e in entries], indent=2))
            else:
                print(_format_table(entries))
            return 0

        if args.command == "find":
            wanted = set(parse_port_spec(args.spec))
            entries = [e for e in list_listening_ports(proto=args.proto) if e.port in wanted]
            if args.docker:
                entries = annotate_docker(entries)
            if args.json:
                print(json.dumps([e.to_dict() for e in entries], indent=2))
            else:
                print(_format_table(entries))
            return 0 if entries else 1

        if args.command == "free":
            ports = find_free_ports(start=args.start, count=args.count, host=args.host)
            if args.json:
                print(json.dumps({"host": args.host, "ports": ports}, indent=2))
            else:
                for p in ports:
                    print(p)
            return 0

        if args.command == "kill":
            entries = [e for e in list_listening_ports(proto=args.proto) if e.port == args.port]
            pids = sorted({e.pid for e in entries if e.pid is not None})
            if not pids:
                msg = f"No process found listening on port {args.port}."
                print(json.dumps({"ok": False, "message": msg}) if args.json else msg)
                return 1
            if not args.yes and not args.dry_run:
                names = ", ".join(f"{e.process_name}(PID {e.pid})" for e in entries if e.pid is not None)
                reply = input(f"Terminate {names} on port {args.port}? [y/N]: ").strip().lower()
                if reply not in {"y", "yes"}:
                    print("Aborted.")
                    return 1
            results = []
            all_ok = True
            for pid in pids:
                ok, msg = kill_pid(pid, force=args.force, dry_run=args.dry_run)
                results.append({"pid": pid, "ok": ok, "message": msg})
                if not ok:
                    all_ok = False
            if args.json:
                print(json.dumps({"ok": all_ok, "results": results}, indent=2))
            else:
                for r in results:
                    print(r["message"])
            return 0 if all_ok else 1

        if args.command == "wait":
            host, port = parse_target(args.target)
            ok, elapsed = wait_for_port(host, port, timeout=args.timeout, interval=args.interval)
            if args.json:
                print(json.dumps({"ok": ok, "host": host, "port": port, "elapsed_s": round(elapsed, 3)}, indent=2))
            elif ok:
                print(f"Ready: {host}:{port} accepted connection in {elapsed:.2f}s.")
            else:
                print(f"Timeout: {host}:{port} not reachable after {elapsed:.2f}s.", file=sys.stderr)
            return 0 if ok else 1

        if args.command == "diff":
            current = list_listening_ports(proto=args.proto)
            if args.save:
                save_snapshot(args.snapshot, current)
                print(f"Saved {len(current)} listening port(s) to {args.snapshot}.")
                return 0
            before = load_snapshot(args.snapshot)
            diff = compute_diff(before, current)
            if args.json:
                print(json.dumps(diff.to_dict(), indent=2))
            elif diff.is_empty():
                print("No port changes since snapshot.")
            else:
                for e in diff.opened:
                    print(_color("32", f"+ {e.protocol.upper()} {e.local_address}:{e.port} ({e.process_name}, PID {e.pid})"))
                for e in diff.closed:
                    print(_color("31", f"- {e.protocol.upper()} {e.local_address}:{e.port} ({e.process_name}, PID {e.pid})"))
                for b, a in diff.changed:
                    print(_color("33", f"~ {a.protocol.upper()} {a.local_address}:{a.port}: {b.process_name}({b.pid}) -> {a.process_name}({a.pid})"))
            return 0 if diff.is_empty() else 1

        parser.error(f"Unknown command: {args.command}")
        return 2
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
