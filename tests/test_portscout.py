"""Tests for port_scout.py. Loopback only — no external network."""

import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from port_scout import grab_banner, main, parse_ports, resolve_target


def test_parse_single_port():
    assert parse_ports("80") == [80]


def test_parse_range():
    assert parse_ports("20-22") == [20, 21, 22]


def test_parse_list():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_rejects_bad_port():
    try:
        parse_ports("99999")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_parse_rejects_inverted_range():
    try:
        parse_ports("100-10")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_parse_rejects_underscore_and_unicode_digits():
    # int() accepts "1_0" as 10 and non-ASCII digits as numbers, so
    # these used to silently scan different ports than the ones typed
    for spec in ("1_0", "1_000", "1_0-1_2", "٨٠", "１２３"):
        try:
            parse_ports(spec)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {spec!r}")


def test_resolve_localhost():
    assert resolve_target("localhost") == "127.0.0.1"


def test_resolve_ipv6_literal():
    # gethostbyname is IPv4-only, so ::1 used to die with "can't resolve"
    assert resolve_target("::1") == "::1"


def _open_ipv6_test_server():
    """Listening IPv6 socket on ::1; return (sock, port)."""
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_once():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"TEST-BANNER 1.0\r\n")
            conn.close()
        except OSError:
            pass

    threading.Thread(target=accept_once, daemon=True).start()
    return srv, port


def test_ipv6_open_port_scanned():
    srv, port = _open_ipv6_test_server()
    try:
        is_open, banner = grab_banner("::1", port, timeout=2.0)
        assert is_open is True
        assert "TEST-BANNER" in banner
    finally:
        srv.close()


def _open_test_server():
    """Bind a listening socket on an ephemeral port; return (sock, port)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_once():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"TEST-BANNER 1.0\r\n")
            conn.close()
        except OSError:
            pass

    threading.Thread(target=accept_once, daemon=True).start()
    return srv, port


def _closed_port():
    """Grab an ephemeral port and release it — almost certainly closed after."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_open_port_detected_with_banner():
    srv, port = _open_test_server()
    try:
        is_open, banner = grab_banner("127.0.0.1", port, timeout=2.0)
        assert is_open is True
        assert "TEST-BANNER" in banner
    finally:
        srv.close()


def test_closed_port_reported_closed():
    port = _closed_port()
    is_open, banner = grab_banner("127.0.0.1", port, timeout=1.0)
    assert is_open is False
    assert banner == ""


def test_bad_ports_flag_is_a_usage_error(monkeypatch, capsys):
    # --ports abc used to blow up with a bare ValueError traceback;
    # it should exit like any other bad flag (usage error, code 2)
    monkeypatch.setattr(sys, "argv", ["port_scout.py", "localhost", "--ports", "abc"])
    try:
        main()
    except SystemExit as e:
        assert e.code == 2
        assert "bad port: 'abc'" in capsys.readouterr().err
        return
    raise AssertionError("expected SystemExit")


def _open_quiet_http_server():
    """Listening socket that only answers once it receives a request —
    like a plain HTTP server that never sends an unsolicited banner."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_once():
        try:
            conn, _ = srv.accept()
            conn.settimeout(5)
            request = conn.recv(1024)
            if request.startswith(b"GET "):
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            conn.close()
        except OSError:
            pass

    threading.Thread(target=accept_once, daemon=True).start()
    return srv, port


def test_http_probe_gets_banner_from_quiet_server(monkeypatch):
    import port_scout
    srv, port = _open_quiet_http_server()
    try:
        # ephemeral test port isn't in HTTP_PORTS by default; treat it as
        # one so the probe fires
        monkeypatch.setattr(port_scout, "HTTP_PORTS", {port})
        is_open, banner = grab_banner("127.0.0.1", port, timeout=2.0)
        assert is_open is True
        assert banner.startswith("HTTP/1.1 200 OK")
    finally:
        srv.close()


def _open_silent_server():
    """Listening socket that accepts and says nothing."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_once():
        try:
            conn, _ = srv.accept()
            conn.settimeout(5)
            conn.recv(1024)  # swallow any probe, stay quiet
            conn.close()
        except OSError:
            pass

    threading.Thread(target=accept_once, daemon=True).start()
    return srv, port


def test_silent_non_http_port_reports_empty_banner():
    # no GET probe on non-HTTP ports — an open but quiet service still
    # reports open with no banner, as before
    srv, port = _open_silent_server()
    try:
        is_open, banner = grab_banner("127.0.0.1", port, timeout=2.0)
        assert is_open is True
        assert banner == ""
    finally:
        srv.close()


def test_crlf_banner_loses_trailing_carriage_return():
    # a multi-line CRLF banner kept its \r: split("\n") left
    # "SSH-2.0-OpenSSH_9.6\r" as the first line
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve_once():
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\nprotocol mismatch\r\n")
        conn.close()

    threading.Thread(target=serve_once, daemon=True).start()
    try:
        is_open, banner = grab_banner("127.0.0.1", port, timeout=2.0)
        assert is_open is True
        assert banner == "SSH-2.0-OpenSSH_9.6"
    finally:
        srv.close()


def test_nan_timeout_is_a_usage_error(monkeypatch, capsys):
    # --timeout nan passed both range comparisons (they're False for
    # NaN) and crashed inside the scanner with a ValueError traceback
    monkeypatch.setattr(sys, "argv", ["port_scout.py", "127.0.0.1",
                                      "--ports", "9", "--timeout", "nan"])
    try:
        main()
    except SystemExit as e:
        assert e.code == 2
        assert "timeout must be between 0 and 30 seconds" in capsys.readouterr().err
        return
    raise AssertionError("expected SystemExit")
