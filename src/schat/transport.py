"""Transport: length-prefixed JSON frames over TCP, optionally via Tor.

* Direct mode — plain TCP to ``host:port`` (localhost / LAN tests).
* Tor mode — SOCKS5 (RFC 1928, no-auth) to a system Tor daemon, typically
  ``127.0.0.1:9050``, then a CONNECT to a ``.onion`` destination with the
  domain-name address type.  This is the standard way for an application to
  reach onion services: Tor Browser alone is not a SOCKS daemon for other
  apps, a standalone ``tor`` process is.  See docs/TOR.md for the torrc
  snippet that maps an onion address onto the local ``schat serve`` socket.

Frames are padded with trailing spaces to a multiple of 1024 bytes so that
small metadata variations (e.g. decimal index digits) do not change frame
sizes at a coarse granularity.  This is *not* constant-rate cover traffic;
see docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import socket
import struct

from .errors import ProtocolError

FRAME_LIMIT = 64 * 1024 * 1024
_FRAME_PAD_MULTIPLE = 1024


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed mid-frame")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    padded_len = -(-len(payload) // _FRAME_PAD_MULTIPLE) * _FRAME_PAD_MULTIPLE
    padded = payload + b" " * (padded_len - len(payload))
    sock.sendall(struct.pack(">I", len(padded)) + padded)


def recv_frame(sock: socket.socket) -> bytes | None:
    """Read one frame.  Returns None on a clean EOF before a new frame."""
    first = sock.recv(4)
    if not first:
        return None
    if len(first) < 4:
        first += _read_exact(sock, 4 - len(first))
    (length,) = struct.unpack(">I", first)
    if length > FRAME_LIMIT:
        raise ProtocolError(f"frame too large: {length}")
    return _read_exact(sock, length)


def send_json(sock: socket.socket, obj: dict) -> None:
    send_frame(sock, json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def recv_json(sock: socket.socket) -> dict | None:
    raw = recv_frame(sock)
    if raw is None:
        return None
    return json.loads(raw.decode("utf-8"))


def parse_address(address: str, default_port: int = 7777) -> tuple[str, int]:
    address = address.strip()
    if address.startswith("["):
        # Bracketed IPv6 literal: "[::1]" or "[::1]:7777".
        end = address.find("]")
        if end == -1:
            raise ValueError(f"unterminated IPv6 literal in address {address!r}")
        rest = address[end + 1 :]
        if not rest:
            return address[1:end], default_port
        if not rest.startswith(":") or not rest[1:]:
            raise ValueError(f"malformed port in address {address!r}")
        return address[1:end], int(rest[1:])
    if address.count(":") > 1:
        # Bare IPv6 literal without a port, e.g. "::1".
        return address, default_port
    host, sep, port = address.partition(":")
    if not sep:
        return address, default_port
    if not host or not port:
        raise ValueError(f"malformed address {address!r}")
    return host, int(port)


def connect_direct(address: str, timeout: float = 30.0) -> socket.socket:
    host, port = parse_address(address)
    return socket.create_connection((host, port), timeout=timeout)


def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = 60.0,
) -> socket.socket:
    """Connect to ``dest_host:dest_port`` through a SOCKS5 proxy (no auth)."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")  # VER, NMETHODS=1, NO-AUTH
        ver, method = _read_exact(sock, 2)
        if ver != 0x05 or method != 0x00:
            raise ProtocolError("SOCKS5 proxy refused no-auth negotiation")

        try:
            ip = socket.inet_pton(socket.AF_INET, dest_host)
            addr = b"\x01" + ip
        except OSError:
            try:
                ip = socket.inet_pton(socket.AF_INET6, dest_host)
                addr = b"\x04" + ip
            except OSError:
                encoded = dest_host.encode("idna")
                if len(encoded) > 255:
                    raise ProtocolError("destination hostname too long") from None
                addr = b"\x03" + bytes([len(encoded)]) + encoded
        request = b"\x05\x01\x00" + addr + struct.pack(">H", dest_port)
        sock.sendall(request)

        reply = _read_exact(sock, 4)
        if reply[0] != 0x05:
            raise ProtocolError("bad SOCKS5 reply version")
        if reply[1] != 0x00:
            raise ProtocolError(f"SOCKS5 connect failed, reply code {reply[1]}")
        atyp = reply[3]
        if atyp == 0x01:
            _read_exact(sock, 4 + 2)
        elif atyp == 0x04:
            _read_exact(sock, 16 + 2)
        elif atyp == 0x03:
            name_len = _read_exact(sock, 1)[0]
            _read_exact(sock, name_len + 2)
        else:
            raise ProtocolError(f"unknown SOCKS5 reply address type {atyp}")
        return sock
    except Exception:
        sock.close()
        raise


def connect_peer(address: str, socks: str | None = None, timeout: float = 60.0) -> socket.socket:
    """Connect to a peer ``address`` (``host:port``), via SOCKS if given.

    ``socks`` is ``host:port`` of a Tor SOCKS listener, e.g.
    ``127.0.0.1:9050``.  Onion destinations are sent to the proxy verbatim,
    so resolution happens inside Tor and the .onion name never leaks to DNS.
    """
    host, port = parse_address(address)
    if socks:
        proxy_host, proxy_port = parse_address(socks, default_port=9050)
        return socks5_connect(proxy_host, proxy_port, host, port, timeout=timeout)
    return connect_direct(address, timeout=timeout)


def validate_onion_address(address: str) -> bool:
    """Validate a v3 onion address (optionally with ``:port`` suffix)."""
    host, _ = parse_address(address)
    host = host.strip().lower()
    if not host.endswith(".onion"):
        return False
    label = host[: -len(".onion")]
    if len(label) != 56:
        return False
    try:
        raw = base64.b32decode(label.upper())
    except (ValueError, binascii.Error):
        return False
    if len(raw) != 35:
        return False
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34]
    if version != 3:
        return False
    expected = hashlib.sha3_256(b".onion checksum" + pubkey + b"\x03").digest()[:2]
    return checksum == expected
