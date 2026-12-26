"""Node server and sending helpers.

``schat serve`` listens on a local TCP socket (by default
``127.0.0.1:7777``).  In Tor deployment a hidden service in torrc forwards
an onion address to that socket (docs/TOR.md); the serve socket itself is
never exposed to a clearnet interface by default.

Group sending is deliberately *not* a shared group key: for each group
member the sender creates a separate envelope under the pairwise pool it
shares with that member and delivers it to that member's node.  A group of
N therefore needs N*(N-1)/2 pairwise relationships — for N=6, 15
relationships and 30 directional message pools.  See docs/KEY_CEREMONY.md.

The server thread-per-connection model matches the prototype's
one-process-per-token assumption.
"""

from __future__ import annotations

import os
import socketserver
import struct
import threading
from pathlib import Path

from .errors import ProtocolError, SchatError
from .protocol import TYPE_MSG, TYPE_RENEW, decrypt_payload, encrypt_payload
from .renewal import handle_responder_envelope
from .transport import connect_peer, recv_json, send_json

# File-transfer payloads ride inside ordinary msg envelopes:
#   FILE_MAGIC(10) || transfer_id(16 ascii) || index(u32) || total(u32)
#   || [name_len(u16) || filename]   (index 0 only) || data chunk
FILE_MAGIC = b"SCHATFILE1"
_FILE_HEADER_LEN = len(FILE_MAGIC) + 16 + 8


def _parse_file_chunk(payload: bytes):
    if len(payload) < _FILE_HEADER_LEN:
        raise ProtocolError("file chunk shorter than header")
    try:
        tid = payload[10:26].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProtocolError("file transfer id is not ASCII") from exc
    if len(tid) != 16 or any(c not in "0123456789abcdef" for c in tid):
        raise ProtocolError(f"malformed file transfer id {tid!r}")
    index, total = struct.unpack(">II", payload[26:34])
    if total <= 0 or index >= total:
        raise ProtocolError(f"file chunk index {index} out of range for total {total}")
    off = 34
    filename = None
    if index == 0:
        if len(payload) < off + 2:
            raise ProtocolError("file chunk 0 missing filename length")
        (name_len,) = struct.unpack(">H", payload[off : off + 2])
        off += 2
        if len(payload) < off + name_len:
            raise ProtocolError("file chunk 0 filename truncated")
        filename = payload[off : off + name_len].decode("utf-8", "replace")
        off += name_len
    return tid, index, total, filename, payload[off:]


def _handle_file_chunk(server, token, sender: str, payload: bytes) -> str:
    """Store one file chunk; on completion assemble and save the download.
    Returns a human-readable log line."""
    tid, index, total, filename, data = _parse_file_chunk(payload)
    key = (sender, tid)
    with server.file_lock:
        state = server.file_transfers.get(key)
        if state is None:
            state = {"total": total, "filename": "file.bin", "parts": {}}
            server.file_transfers[key] = state
        elif state["total"] != total:
            raise ProtocolError(
                f"file transfer {tid}: total changed {state['total']} -> {total}"
            )
        if index in state["parts"]:
            raise ProtocolError(f"file transfer {tid}: duplicate chunk {index}")
        if filename:
            state["filename"] = filename
        state["parts"][index] = data
        if len(state["parts"]) < state["total"]:
            return f"file chunk {index + 1}/{state['total']} stored"
        # Indices are distinct and validated < total, so a full set of
        # `total` parts necessarily covers every index in range.
        assembled = b"".join(state["parts"][i] for i in range(state["total"]))
        name = state["filename"]
        del server.file_transfers[key]
    path = token.save_download(sender, f"file-{tid}", name, assembled)
    return f"file received: {path} ({len(assembled)} bytes)"


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        token = self.server.token  # type: ignore[attr-defined]
        renew_sessions: dict = {}
        while True:
            try:
                envelope = recv_json(self.request)
            except (ConnectionError, OSError, ValueError):
                return
            if envelope is None:
                return
            try:
                env_type = envelope.get("type")
                if env_type == TYPE_MSG:
                    sender, payload = decrypt_payload(token, envelope)
                    if payload.startswith(FILE_MAGIC):
                        info = _handle_file_chunk(self.server, token, sender, payload)
                        print(f"[schat] {info}", flush=True)
                    else:
                        path = token.save_inbox_message(sender, envelope["msg_id"], payload)
                        try:
                            text = payload.decode("utf-8")
                        except UnicodeDecodeError:
                            text = "<binary payload>"
                        print(
                            f"[schat] message from {sender[:8]}... -> {path.name}: {text}",
                            flush=True,
                        )
                    ack = {"ack": envelope["msg_id"]}
                    try:
                        # Peer-witnessed checkpoint: our burned cursor for
                        # this pool, witnessed by the sender (anti-rollback).
                        ack["checkpoint"] = token.find_pool(envelope["pool_id"]).checkpoint()
                    except Exception:
                        pass
                    send_json(self.request, ack)
                elif env_type == TYPE_RENEW:
                    responses = handle_responder_envelope(token, envelope, renew_sessions)
                    for response in responses:
                        send_json(self.request, response)
                else:
                    raise ProtocolError(f"unsupported envelope type {env_type!r}")
            except Exception as exc:  # keep the node alive; log and drop
                print(f"[schat] dropping envelope: {exc}", flush=True)
                return


class NodeServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, token, bind_and_activate=True):
        self.token = token
        self.file_transfers: dict = {}
        self.file_lock = threading.Lock()
        super().__init__(address, _Handler, bind_and_activate=bind_and_activate)


def make_server(token, listen: str = "127.0.0.1:7777") -> NodeServer:
    from .transport import parse_address

    host, port = parse_address(listen)
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise SchatError(
            "refusing to bind serve socket to a non-loopback address; "
            "publish the node through a Tor hidden service instead "
            "(see docs/TOR.md)"
        )
    return NodeServer((host, port), token)


def serve_in_thread(token, listen: str = "127.0.0.1:0"):
    """Start a server on a background thread (tests/demo).  Returns
    ``(server, address)`` where address is ``127.0.0.1:<actual port>``."""
    server = make_server(token, listen)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"{host}:{port}"


def get_peer_address(token, peer_entry: dict, override: str | None) -> str:
    address = override or peer_entry.get("address")
    if not address:
        raise SchatError(
            f"no address for peer {peer_entry.get('name')}; "
            "set one with `schat address` or pass --address"
        )
    return address


def send_envelope(token, peer_id: str, envelope: dict, *, address: str | None = None, socks: str | None = None) -> None:
    """Deliver one already-encrypted envelope and wait for the peer's ACK."""
    entry = token.peers[peer_id]
    target = get_peer_address(token, entry, address)
    sock = connect_peer(target, socks=socks)
    try:
        send_json(sock, envelope)
        ack = recv_json(sock)
        if ack is None or ack.get("ack") != envelope["msg_id"]:
            raise SchatError(f"peer {peer_id} did not acknowledge message {envelope['msg_id']}")
        checkpoint = ack.get("checkpoint")
        if checkpoint:
            try:
                token.record_peer_checkpoint(checkpoint)
            except Exception:
                pass  # witness recording is best-effort; local anchor still applies
    finally:
        sock.close()


def send_text_to_peer(token, peer_id: str, text: str, *, address: str | None = None, socks: str | None = None) -> str:
    """Encrypt ``text`` under the pairwise pool for ``peer_id`` and deliver
    it to that peer's node.  Returns the envelope msg_id."""
    envelope = encrypt_payload(token, peer_id, text.encode("utf-8"), kind="msg", env_type=TYPE_MSG)
    send_envelope(token, peer_id, envelope, address=address, socks=socks)
    return envelope["msg_id"]


def send_file_to_peer(token, peer_id: str, path: str | Path, *, address: str | None = None, socks: str | None = None) -> dict:
    """Send a file as chunked msg envelopes (one pool segment per chunk).

    Every chunk is independently Vernam-encrypted under the pairwise pool.
    The receiver reassembles into its ``downloads/`` directory.  Returns
    ``{"transfer_id": ..., "msg_ids": [...], "chunks": n}``.
    """
    path = Path(path)
    data = path.read_bytes()
    entry = token.peers[peer_id]
    pool = token.find_pool(entry["out_msg_pool_id"])
    name_bytes = os.path.basename(str(path)).encode("utf-8")[:200] or b"file.bin"
    capacity = pool.block_size - 4 - _FILE_HEADER_LEN
    first_capacity = capacity - 2 - len(name_bytes)
    if first_capacity <= 0:
        raise SchatError("block size too small to transfer files (need larger ceremony blocks)")
    chunks: list[bytes] = []
    if not data:
        chunks = [b""]
    else:
        chunks.append(data[:first_capacity])
        rest = data[first_capacity:]
        while rest:
            chunks.append(rest[:capacity])
            rest = rest[capacity:]
    total = len(chunks)
    transfer_id = os.urandom(8).hex()
    msg_ids: list[str] = []
    for index, chunk in enumerate(chunks):
        header = FILE_MAGIC + transfer_id.encode("ascii") + struct.pack(">II", index, total)
        if index == 0:
            header += struct.pack(">H", len(name_bytes)) + name_bytes
        envelope = encrypt_payload(
            token, peer_id, header + chunk, kind="msg", env_type=TYPE_MSG
        )
        send_envelope(token, peer_id, envelope, address=address, socks=socks)
        msg_ids.append(envelope["msg_id"])
    return {"transfer_id": transfer_id, "msg_ids": msg_ids, "chunks": total}


def send_group_text(token, text: str, *, socks: str | None = None, exclude: tuple[str, ...] = ()) -> dict[str, str]:
    """Send ``text`` to every group peer, one pairwise envelope each.

    Returns ``{peer_id: msg_id}``.  A failure for one peer does not stop
    delivery to the others; the exception is re-raised after all attempts
    if every delivery failed.
    """
    results: dict[str, str] = {}
    errors: list[Exception] = []
    for entry in token.group_peers():
        peer_id = entry["peer_id"]
        if peer_id in exclude:
            continue
        try:
            results[peer_id] = send_text_to_peer(token, peer_id, text, socks=socks)
        except Exception as exc:
            errors.append(exc)
            print(f"[schat] group delivery to {entry.get('name')} failed: {exc}", flush=True)
    if errors and not results:
        raise errors[0]
    return results
