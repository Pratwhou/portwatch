from __future__ import annotations

import socket
import threading
import time

import pytest

from portwatch.net import find_free_ports, is_port_open, parse_port_spec, parse_target, wait_for_port


def test_parse_port_spec() -> None:
    assert parse_port_spec("3000") == [3000]
    assert parse_port_spec("5173,3000,3000") == [3000, 5173]
    assert parse_port_spec("8000-8003") == [8000, 8001, 8002, 8003]
    with pytest.raises(ValueError):
        parse_port_spec("0")
    with pytest.raises(ValueError):
        parse_port_spec("9000-8000")
    with pytest.raises(ValueError):
        parse_port_spec("abc")


def test_parse_target() -> None:
    assert parse_target("5432") == ("127.0.0.1", 5432)
    assert parse_target("localhost:8080") == ("localhost", 8080)
    assert parse_target("[::1]:6379") == ("::1", 6379)
    with pytest.raises(ValueError):
        parse_target("localhost")


def test_find_free_ports_returns_unique_bindable_ports() -> None:
    ports = find_free_ports(start=45000, count=3, host="127.0.0.1")
    assert len(ports) == 3
    assert len(set(ports)) == 3
    assert all(45000 <= p <= 65535 for p in ports)


def test_wait_for_port_succeeds_and_times_out() -> None:
    free_port = find_free_ports(start=46000, count=1, host="127.0.0.1")[0]
    assert is_port_open("127.0.0.1", free_port, timeout=0.1) is False

    ok, _ = wait_for_port("127.0.0.1", free_port, timeout=0.25, interval=0.05)
    assert ok is False

    ready_event = threading.Event()
    stop_event = threading.Event()

    def server() -> None:
        time.sleep(0.15)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", free_port))
            srv.listen(1)
            srv.settimeout(0.5)
            ready_event.set()
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                    conn.close()
                except OSError:
                    break

    t = threading.Thread(target=server, daemon=True)
    t.start()
    try:
        ok2, elapsed = wait_for_port("127.0.0.1", free_port, timeout=3.0, interval=0.05)
        assert ok2 is True
        assert elapsed < 3.0
    finally:
        stop_event.set()
        t.join(timeout=1.0)
