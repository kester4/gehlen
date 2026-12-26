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

import base64
import binascii
import hashlib
import json
import os
import socketserver
import struct
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .errors import ProtocolError, SchatError
from .protocol import TYPE_MSG, TYPE_RENEW, decrypt_payload, encrypt_payload
from .renewal import handle_responder_envelope
from .transport import connect_peer, recv_json, send_json

# File-transfer payloads ride inside ordinary msg envelopes:
#   FILE_MAGIC(10) || transfer_id(16 ascii) || index(u32) || total(u32)
#   || [name_len(u16) || filename]   (index 0 only) || data chunk
FILE_MAGIC = b"SCHATFILE1"
FILE_MAGIC_V2 = b"SCHATFILE2"
_FILE_HEADER_LEN = len(FILE_MAGIC) + 16 + 8
_FILE_V2_HEADER_LEN = _FILE_HEADER_LEN + 32  # + SHA-256 of the whole file
TEXT_MAGIC = b"SCHATTEXT1"
_TEXT_HEADER_LEN = len(TEXT_MAGIC) + 16 + 8
TTL_MAGIC = b"SCHATTTL1"
REVOKE_MAGIC = b"SCHATREVOKE1"
ESCAPE_MAGIC = b"SCHATESCP1"


def _validate_tid(tid: str) -> None:
    if len(tid) != 16 or any(c not in "0123456789abcdef" for c in tid):
        raise ProtocolError(f"malformed transfer id {tid!r}")


def _parse_file_chunk(payload: bytes):
    """Parse a file chunk.  Returns (tid, index, total, filename, data, sha256).

    V1 (``SCHATFILE1``) has no integrity digest; V2 (``SCHATFILE2``) carries
    the SHA-256 of the whole file after the index/total fields.
    """
    if payload.startswith(FILE_MAGIC_V2):
        if len(payload) < _FILE_V2_HEADER_LEN:
            raise ProtocolError("file chunk shorter than header")
        try:
            tid = payload[10:26].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ProtocolError("file transfer id is not ASCII") from exc
        _validate_tid(tid)
        index, total = struct.unpack(">II", payload[26:34])
        if total <= 0 or index >= total:
            raise ProtocolError(f"file chunk index {index} out of range for total {total}")
        sha256 = payload[34:66].hex()
        off = 66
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
        return tid, index, total, filename, payload[off:], sha256
    if len(payload) < _FILE_HEADER_LEN:
        raise ProtocolError("file chunk shorter than header")
    try:
        tid = payload[10:26].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProtocolError("file transfer id is not ASCII") from exc
    _validate_tid(tid)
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
    return tid, index, total, filename, payload[off:], None


def _transfer_state_path(token, sender: str, tid: str) -> Path:
    return token.transfers_dir / f"{sender}_{tid}.json"


def _load_file_transfer_state(token, sender: str, tid: str) -> dict | None:
    try:
        raw = json.loads(_transfer_state_path(token, sender, tid).read_text("utf-8"))
        total = int(raw["total"])
        if total <= 0 or not isinstance(raw.get("parts"), dict):
            return None
        parts = {}
        for k, v in raw["parts"].items():
            idx = int(k)
            if not (0 <= idx < total):
                return None
            parts[idx] = base64.b64decode(v, validate=True)
        return {"total": total, "filename": str(raw.get("filename", "file.bin")), "sha256": raw.get("sha256"), "parts": parts}
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError, binascii.Error):
        return None


def _save_file_transfer_state(token, sender: str, tid: str, state: dict) -> None:
    raw = {
        "total": state["total"],
        "filename": state["filename"],
        "sha256": state.get("sha256"),
        "parts": {str(k): base64.b64encode(v).decode("ascii") for k, v in state["parts"].items()},
    }
    from .pool import atomic_write_json

    path = _transfer_state_path(token, sender, tid)
    atomic_write_json(path, raw)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _delete_file_transfer_state(token, sender: str, tid: str) -> None:
    try:
        _transfer_state_path(token, sender, tid).unlink(missing_ok=True)
    except OSError:
        pass


def _handle_file_chunk(server, token, sender: str, payload: bytes) -> str:
    """Store one file chunk; on completion assemble and save the download.
    Returns a human-readable log line."""
    tid, index, total, filename, data, sha256 = _parse_file_chunk(payload)
    key = (sender, tid)
    with server.file_lock:
        state = server.file_transfers.get(key)
        if state is None:
            state = _load_file_transfer_state(token, sender, tid)
        if state is None:
            state = {"total": total, "filename": "file.bin", "sha256": None, "parts": {}}
        elif state["total"] != total:
            raise ProtocolError(
                f"file transfer {tid}: total changed {state['total']} -> {total}"
            )
        if sha256 and state.get("sha256") and state["sha256"] != sha256:
            raise ProtocolError(f"file transfer {tid}: SHA-256 changed mid-transfer")
        if index in state["parts"]:
            raise ProtocolError(f"file transfer {tid}: duplicate chunk {index}")
        if filename:
            state["filename"] = filename
        if sha256:
            state["sha256"] = sha256
        state["parts"][index] = data
        server.file_transfers[key] = state
        if len(state["parts"]) < state["total"]:
            _save_file_transfer_state(token, sender, tid, state)
            return f"file chunk {index + 1}/{state['total']} stored"
        # Indices are distinct and validated < total, so a full set of
        # `total` parts necessarily covers every index in range.
        assembled = b"".join(state["parts"][i] for i in range(state["total"]))
        name = state["filename"]
        expected = state.get("sha256")
        if expected and hashlib.sha256(assembled).hexdigest() != expected:
            # Keep state so the transfer can be inspected/resent; only a
            # successful digest check clears it.
            _save_file_transfer_state(token, sender, tid, state)
            raise ProtocolError(f"file transfer {tid}: assembled file failed SHA-256 check")
        del server.file_transfers[key]
    _delete_file_transfer_state(token, sender, tid)
    path = token.save_download(sender, f"file-{tid}", name, assembled)
    return f"file received: {path} ({len(assembled)} bytes)"


def _parse_text_chunk(payload: bytes):
    if len(payload) < _TEXT_HEADER_LEN:
        raise ProtocolError("text chunk shorter than header")
    try:
        tid = payload[10:26].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProtocolError("text transfer id is not ASCII") from exc
    _validate_tid(tid)
    index, total = struct.unpack(">II", payload[26:34])
    if total <= 0 or index >= total:
        raise ProtocolError(f"text chunk index {index} out of range for total {total}")
    return tid, index, total, payload[34:]


def _text_transfer_state_path(token, sender: str, tid: str) -> Path:
    return token.transfers_dir / f"text_{sender}_{tid}.json"


def _load_text_transfer_state(token, sender: str, tid: str) -> dict | None:
    try:
        raw = json.loads(_text_transfer_state_path(token, sender, tid).read_text("utf-8"))
        total = int(raw["total"])
        if total <= 0 or not isinstance(raw.get("parts"), dict):
            return None
        parts = {}
        for k, v in raw["parts"].items():
            idx = int(k)
            if not (0 <= idx < total):
                return None
            parts[idx] = base64.b64decode(v, validate=True)
        return {"total": total, "parts": parts}
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError, binascii.Error):
        return None


def _save_text_transfer_state(token, sender: str, tid: str, state: dict) -> None:
    from .pool import atomic_write_json

    path = _text_transfer_state_path(token, sender, tid)
    atomic_write_json(path, {"total": state["total"], "parts": {str(k): base64.b64encode(v).decode("ascii") for k, v in state["parts"].items()}})
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _delete_text_transfer_state(token, sender: str, tid: str) -> None:
    try:
        _text_transfer_state_path(token, sender, tid).unlink(missing_ok=True)
    except OSError:
        pass


def _handle_text_chunk(server, token, sender: str, payload: bytes) -> str:
    tid, index, total, data = _parse_text_chunk(payload)
    key = (sender, tid)
    text_transfers = getattr(server, "text_transfers", None)
    if text_transfers is None:
        text_transfers = server.text_transfers = {}
    with server.file_lock:
        state = text_transfers.get(key)
        if state is None:
            state = _load_text_transfer_state(token, sender, tid)
        if state is None:
            state = {"total": total, "parts": {}}
        elif state["total"] != total:
            text_transfers.pop(key, None)
            _delete_text_transfer_state(token, sender, tid)
            raise ProtocolError(f"text transfer {tid}: total changed {state['total']} -> {total}")
        if index in state["parts"]:
            text_transfers.pop(key, None)
            _delete_text_transfer_state(token, sender, tid)
            raise ProtocolError(f"text transfer {tid}: duplicate chunk {index}")
        state["parts"][index] = data
        text_transfers[key] = state
        if len(state["parts"]) < state["total"]:
            _save_text_transfer_state(token, sender, tid, state)
            return f"text chunk {index + 1}/{state['total']} stored"
        assembled = b"".join(state["parts"][i] for i in range(state["total"]))
        del text_transfers[key]
    _delete_text_transfer_state(token, sender, tid)
    assembled, expires_at = _strip_ttl(assembled)
    if assembled.startswith(ESCAPE_MAGIC):
        assembled = assembled[len(ESCAPE_MAGIC) :]
    token.save_inbox_message(sender, f"text-{tid}", assembled, expires_at=expires_at)
    return f"text message received ({len(assembled)} bytes)"


def _strip_ttl(payload: bytes) -> tuple[bytes, str | None]:
    if payload.startswith(TTL_MAGIC) and len(payload) >= len(TTL_MAGIC) + 8:
        (expires_unix,) = struct.unpack(">Q", payload[len(TTL_MAGIC) : len(TTL_MAGIC) + 8])
        if expires_unix > 253402300799:  # 9999-12-31
            raise ProtocolError("TTL expiry out of range")
        try:
            expires = datetime.fromtimestamp(expires_unix, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ProtocolError("TTL expiry out of range") from exc
        return payload[len(TTL_MAGIC) + 8 :], expires.isoformat()
    return payload, None


def _encode_ttl_payload(payload: bytes, ttl_seconds: float) -> bytes:
    expires_unix = int((datetime.now(timezone.utc) + timedelta(seconds=float(ttl_seconds))).timestamp())
    return TTL_MAGIC + struct.pack(">Q", expires_unix) + payload


def _is_revoke_payload(payload: bytes) -> bool:
    if not payload.startswith(REVOKE_MAGIC):
        return False
    try:
        parsed = json.loads(payload[len(REVOKE_MAGIC) :])
    except (json.JSONDecodeError, UnicodeDecodeError):
        return False
    return isinstance(parsed, dict) and parsed.get("action") == "revoke"


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        token = self.server.token  # type: ignore[attr-defined]
        renew_sessions: dict = {}
        while True:
            try:
                envelope = recv_json(self.request)
            except (ConnectionError, OSError, ValueError):
                return
            if envelope is None or not isinstance(envelope, dict):
                return
            if envelope.get("type") == "ping":
                send_json(self.request, {"pong": True, "device_id": token.device_id})
                continue
            try:
                env_type = envelope.get("type")
                if env_type == TYPE_MSG:
                    sender, payload = decrypt_payload(token, envelope)
                    if payload.startswith(ESCAPE_MAGIC):
                        payload = payload[len(ESCAPE_MAGIC) :]
                        path = token.save_inbox_message(sender, envelope["msg_id"], payload)
                        print(f"[schat] message from {sender[:8]}... -> {path.name}", flush=True)
                    elif payload.startswith(FILE_MAGIC) or payload.startswith(FILE_MAGIC_V2):
                        info = _handle_file_chunk(self.server, token, sender, payload)
                        print(f"[schat] {info}", flush=True)
                    elif payload.startswith(TEXT_MAGIC):
                        info = _handle_text_chunk(self.server, token, sender, payload)
                        print(f"[schat] {info}", flush=True)
                    elif _is_revoke_payload(payload):
                        token.remove_peer(sender)
                        print(f"[schat] peer {sender[:8]}... revoked by request", flush=True)
                    else:
                        payload, expires_at = _strip_ttl(payload)
                        if payload.startswith(ESCAPE_MAGIC):
                            payload = payload[len(ESCAPE_MAGIC) :]
                        path = token.save_inbox_message(sender, envelope["msg_id"], payload, expires_at=expires_at)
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
        self.text_transfers: dict = {}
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


def _call_progress(progress, done: int, total: int) -> None:
    if progress is not None:
        try:
            progress(done, total)
        except Exception:
            pass


def _send_payload_to_peer_impl(token, peer_id: str, payload: bytes, *, address: str | None = None, socks: str | None = None, progress=None) -> tuple[list[str], str | None]:
    entry = token.peers[peer_id]
    pool = token.find_pool(entry["out_msg_pool_id"])
    capacity = pool.block_size - 4 - _TEXT_HEADER_LEN
    if len(payload) <= pool.block_size - 4:
        envelope = encrypt_payload(token, peer_id, payload, kind="msg", env_type=TYPE_MSG)
        send_envelope(token, peer_id, envelope, address=address, socks=socks)
        _call_progress(progress, 1, 1)
        return [envelope["msg_id"]], None
    if capacity <= 0:
        raise SchatError("block size too small for chunked payloads")
    chunks = [payload[i : i + capacity] for i in range(0, len(payload), capacity)] or [b""]
    transfer_id = os.urandom(8).hex()
    msg_ids: list[str] = []
    for index, chunk in enumerate(chunks):
        header = TEXT_MAGIC + transfer_id.encode("ascii") + struct.pack(">II", index, len(chunks))
        envelope = encrypt_payload(token, peer_id, header + chunk, kind="msg", env_type=TYPE_MSG)
        send_envelope(token, peer_id, envelope, address=address, socks=socks)
        msg_ids.append(envelope["msg_id"])
        _call_progress(progress, index + 1, len(chunks))
    return msg_ids, transfer_id


def send_payload_to_peer(token, peer_id: str, payload: bytes, *, address: str | None = None, socks: str | None = None, progress=None) -> list[str]:
    """Send an arbitrary payload, chunking it across pool segments if needed.

    Returns the list of envelope msg_ids (one for a short payload).
    """
    return _send_payload_to_peer_impl(token, peer_id, payload, address=address, socks=socks, progress=progress)[0]


def send_text_to_peer(token, peer_id: str, text: str, *, address: str | None = None, socks: str | None = None, ttl_seconds: float | None = None, progress=None) -> str:
    """Encrypt ``text`` under the pairwise pool for ``peer_id`` and deliver
    it to that peer's node.  Returns the envelope msg_id, or ``text-<tid>``
    for chunked payloads (matching the receiver's inbox record)."""
    payload = text.encode("utf-8")
    if payload.startswith((FILE_MAGIC, FILE_MAGIC_V2, TEXT_MAGIC, TTL_MAGIC, REVOKE_MAGIC, ESCAPE_MAGIC)):
        payload = ESCAPE_MAGIC + payload
    if ttl_seconds is not None:
        payload = _encode_ttl_payload(payload, ttl_seconds)
    msg_ids, transfer_id = _send_payload_to_peer_impl(token, peer_id, payload, address=address, socks=socks, progress=progress)
    return f"text-{transfer_id}" if transfer_id else msg_ids[0]


def send_long_text_to_peer(token, peer_id: str, text: str, *, address: str | None = None, socks: str | None = None, progress=None) -> list[str]:
    """Send a long text message as chunked payloads.  Returns all msg_ids."""
    return send_payload_to_peer(token, peer_id, text.encode("utf-8"), address=address, socks=socks, progress=progress)


def send_revoke_to_peer(token, peer_id: str, *, address: str | None = None, socks: str | None = None) -> str:
    payload = REVOKE_MAGIC + json.dumps({"action": "revoke"}).encode("utf-8")
    envelope = encrypt_payload(token, peer_id, payload, kind="msg", env_type=TYPE_MSG)
    send_envelope(token, peer_id, envelope, address=address, socks=socks)
    return envelope["msg_id"]


def ping_peer(token, peer_id: str, *, address: str | None = None, socks: str | None = None) -> dict:
    """Probe whether a peer's node is reachable.  Returns the pong dict."""
    entry = token.peers[peer_id]
    target = get_peer_address(token, entry, address)
    sock = connect_peer(target, socks=socks)
    try:
        send_json(sock, {"type": "ping"})
        response = recv_json(sock)
        if not response or not response.get("pong") or response.get("device_id") != peer_id:
            raise SchatError(f"peer {peer_id} did not respond to ping")
        return response
    finally:
        sock.close()


def send_file_to_peer(token, peer_id: str, path: str | Path, *, address: str | None = None, socks: str | None = None, progress=None) -> dict:
    """Send a file as chunked msg envelopes (one pool segment per chunk).

    Every chunk is independently Vernam-encrypted under the pairwise pool.
    The receiver reassembles into its ``downloads/`` directory and verifies
    the whole-file SHA-256 carried in the V2 header.  Returns
    ``{"transfer_id": ..., "msg_ids": [...], "chunks": n, "sha256": ...}``.
    """
    path = Path(path)
    data = path.read_bytes()
    entry = token.peers[peer_id]
    pool = token.find_pool(entry["out_msg_pool_id"])
    name_str = os.path.basename(str(path)) or "file.bin"
    name_bytes = name_str.encode("utf-8")
    if len(name_bytes) > 200:
        name_bytes = name_bytes[:200].decode("utf-8", "ignore").encode("utf-8")
    sha256 = hashlib.sha256(data).digest()
    # V2 carries a whole-file digest; very small blocks cannot afford the
    # extra 32 bytes, so fall back to V1 (no digest) instead of refusing.
    use_v2 = pool.block_size - 4 - _FILE_V2_HEADER_LEN - 2 - len(name_bytes) > 0
    capacity = pool.block_size - 4 - (_FILE_V2_HEADER_LEN if use_v2 else _FILE_HEADER_LEN)
    first_capacity = capacity - 2 - len(name_bytes)
    if first_capacity < 0:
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
        header = (FILE_MAGIC_V2 if use_v2 else FILE_MAGIC) + transfer_id.encode("ascii") + struct.pack(">II", index, total)
        if use_v2:
            header += sha256
        if index == 0:
            header += struct.pack(">H", len(name_bytes)) + name_bytes
        envelope = encrypt_payload(
            token, peer_id, header + chunk, kind="msg", env_type=TYPE_MSG
        )
        send_envelope(token, peer_id, envelope, address=address, socks=socks)
        msg_ids.append(envelope["msg_id"])
        _call_progress(progress, index + 1, total)
    return {"transfer_id": transfer_id, "msg_ids": msg_ids, "chunks": total, "sha256": sha256.hex() if use_v2 else None}


def send_group_text(token, text: str, *, socks: str | None = None, exclude: tuple[str, ...] = (), group: str | None = None, ttl_seconds: float | None = None) -> dict[str, str]:
    """Send ``text`` to every group peer, one pairwise envelope each.

    Returns ``{peer_id: msg_id}``.  A failure for one peer does not stop
    delivery to the others; the exception is re-raised after all attempts
    if every delivery failed.
    """
    entries = token.group_members(group) if group else token.group_peers()
    results: dict[str, str] = {}
    errors: list[Exception] = []
    for entry in entries:
        peer_id = entry["peer_id"]
        if peer_id in exclude:
            continue
        try:
            results[peer_id] = send_text_to_peer(token, peer_id, text, socks=socks, ttl_seconds=ttl_seconds)
        except Exception as exc:
            errors.append(exc)
            print(f"[schat] group delivery to {entry.get('name')} failed: {exc}", flush=True)
    if errors and not results:
        raise errors[0]
    return results
