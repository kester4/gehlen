import base64
import hashlib
import socket
import socketserver
import threading
import unittest

from schat.transport import (
    connect_peer,
    parse_address,
    recv_json,
    send_json,
    validate_onion_address,
)


def _make_onion_address(pubkey: bytes) -> str:
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + b"\x03").digest()[:2]
    raw = pubkey + checksum + b"\x03"
    return base64.b32encode(raw).decode("ascii").lower() + ".onion"


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            obj = recv_json(self.request)
            if obj is None:
                return
            send_json(self.request, {"echo": obj})


class _FakeSocksHandler(socketserver.BaseRequestHandler):
    """Minimal SOCKS5 no-auth proxy that relays to a fixed target."""

    target = None

    def handle(self):
        def read_exact(n):
            buf = b""
            while len(buf) < n:
                chunk = self.request.recv(n - len(buf))
                if not chunk:
                    raise ConnectionError("eof")
                buf += chunk
            return buf

        greeting = read_exact(3)
        assert greeting[0] == 5 and greeting[1] == 1 and greeting[2] == 0
        self.request.sendall(b"\x05\x00")
        header = read_exact(4)
        assert header[0] == 5 and header[1] == 1
        atyp = header[3]
        if atyp == 3:
            name_len = read_exact(1)[0]
            self._dest_name = read_exact(name_len).decode("idna")
            read_exact(2)
        elif atyp == 1:
            self._dest_name = socket.inet_ntoa(read_exact(4))
            read_exact(2)
        else:  # pragma: no cover - exercised shapes are domain/ipv4
            raise AssertionError(f"unexpected atyp {atyp}")
        upstream = socket.create_connection(self.target, timeout=10)
        self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=pump, args=(self.request, upstream), daemon=True)
        t.start()
        pump(upstream, self.request)
        upstream.close()


class TestFrames(unittest.TestCase):
    def test_json_roundtrip_over_localhost(self):
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with connect_peer(f"127.0.0.1:{port}") as sock:
                send_json(sock, {"hello": "world", "n": 42})
                self.assertEqual(recv_json(sock), {"echo": {"hello": "world", "n": 42}})
        finally:
            server.shutdown()
            server.server_close()


class TestSocks5(unittest.TestCase):
    def test_connect_via_fake_socks_to_echo_server(self):
        echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
        echo_port = echo.server_address[1]
        _FakeSocksHandler.target = ("127.0.0.1", echo_port)
        proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FakeSocksHandler)
        proxy_port = proxy.server_address[1]
        threads = [
            threading.Thread(target=s.serve_forever, daemon=True) for s in (echo, proxy)
        ]
        for t in threads:
            t.start()
        try:
            # Destination is a name (ATYP=3 path); the fake proxy ignores
            # the name and relays to the echo server regardless.
            with connect_peer("example.onion:7777", socks=f"127.0.0.1:{proxy_port}") as sock:
                send_json(sock, {"via": "socks"})
                self.assertEqual(recv_json(sock), {"echo": {"via": "socks"}})
        finally:
            for s in (echo, proxy):
                s.shutdown()
                s.server_close()


class TestOnionValidation(unittest.TestCase):
    def test_valid_v3(self):
        addr = _make_onion_address(bytes(range(32)))
        self.assertTrue(validate_onion_address(addr))
        self.assertTrue(validate_onion_address(f"{addr}:7777"))

    def test_bad_checksum(self):
        addr = _make_onion_address(bytes(range(32)))
        label = addr[: -len(".onion")]
        replacement = "a" if label[0] != "a" else "b"
        bad = replacement + label[1:] + ".onion"
        self.assertFalse(validate_onion_address(bad))

    def test_rejects_v2_length_and_clearnet(self):
        self.assertFalse(validate_onion_address("example.com"))
        self.assertFalse(validate_onion_address("abcd.onion"))
        self.assertFalse(validate_onion_address("x" * 56 + ".onion"))


class TestParseAddress(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(parse_address("abc.onion"), ("abc.onion", 7777))
        self.assertEqual(parse_address("127.0.0.1:9999"), ("127.0.0.1", 9999))

    def test_ipv6(self):
        self.assertEqual(parse_address("[::1]:7777"), ("::1", 7777))
        self.assertEqual(parse_address("[::1]"), ("::1", 7777))
        self.assertEqual(parse_address("::1"), ("::1", 7777))


if __name__ == "__main__":
    unittest.main()
