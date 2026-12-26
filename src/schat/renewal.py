"""Automated pool renewal using the pre-shared renewal reserve.

Renewal replaces the *message* pools without a new physical ceremony.  The
old pools contain a separately pre-shared **renewal reserve** (kind=
``renew``).  Each side generates a fresh random contribution for the next
message pools, sends it XOR-encrypted under its directional reserve pool
(as ordinary type=``renew`` envelopes), and both sides XOR the contributions
to obtain the new shared pools.

Entropy conservation matters: transferring a contribution of length L costs
L bytes of reserve, so renewal spends the stockpile provisioned at the
physical ceremony.  It cannot bootstrap new secret entropy from nothing —
when the reserve is exhausted a new physical ceremony is required.  See
docs/KEY_CEREMONY.md.

Handshake over one bidirectional connection (direct TCP or via Tor):

1. Initiator -> HELLO (params + new pool instance ids), via renew pool.
2. Responder -> ACK + its contribution chunks, via its renew pool.
3. Initiator -> its contribution chunks, via renew pool.
4. Responder installs new pools, replies DONE via the *new* message pool.
5. Initiator verifies DONE under the new pools, swaps registry pointers,
   and both sides destroy the old message pools.
"""

from __future__ import annotations

import base64
import json
import os

from .ceremony import CeremonyParams
from .crypto import xor_bytes
from .errors import ProtocolError, SchatError
from .pool import pool_layout
from .protocol import (
    TYPE_RENEW,
    TYPE_RENEW_DONE,
    decrypt_payload,
    encrypt_payload,
)
from .transport import connect_peer, recv_json, send_json

TAG_HELLO = 1
TAG_ACK = 2
TAG_DATA = 3
TAG_DONE = 4


def _payload(tag: int, body: bytes = b"") -> bytes:
    return bytes([tag]) + body


def _chunk_envelopes(token, peer_id: str, data: bytes, kind: str = "renew") -> list[dict]:
    pool = token.find_pool(token.peers[peer_id][f"out_{kind}_pool_id"])
    # Block capacity minus the 4-byte length prefix and our 1-byte tag.
    capacity = pool.block_size - 4 - 1
    envelopes = []
    for off in range(0, len(data), capacity):
        chunk = data[off : off + capacity]
        envelopes.append(
            encrypt_payload(token, peer_id, _payload(TAG_DATA, chunk), kind=kind, env_type=TYPE_RENEW)
        )
    return envelopes


def _hello_frames(token, peer_id: str, hello: dict) -> list[dict]:
    """Fragment the HELLO JSON across envelopes (it does not fit one small
    block when block_size is tiny, e.g. in tests).  Each fragment payload is
    ``TAG_HELLO || total_len(4B) || fragment``."""
    body = json.dumps(hello, sort_keys=True).encode("utf-8")
    pool = token.find_pool(token.peers[peer_id]["out_renew_pool_id"])
    capacity = pool.block_size - 4 - 1 - 4
    if capacity <= 0:
        raise ProtocolError("block size too small for renewal hello")
    frames = []
    for off in range(0, len(body), capacity):
        chunk = body[off : off + capacity]
        payload = _payload(TAG_HELLO, len(body).to_bytes(4, "big") + chunk)
        frames.append(
            encrypt_payload(token, peer_id, payload, kind="renew", env_type=TYPE_RENEW)
        )
    return frames


def _sections(lengths: list[int]) -> list[tuple[int, int]]:
    out, off = [], 0
    for n in lengths:
        out.append((off, off + n))
        off += n
    return out


def _install_new_msg_pools(token, peer_id: str, shared: dict, instance_ids: dict, block_size: int):
    return token.install_shared_pools(
        peer_id,
        shared,
        instance_ids,
        block_size,
        peer_name=None,
        address=None,
        update_registry=False,
    )


def _revoke_old_msg_pools(token, peer_id: str, old_ids: dict) -> None:
    for pool_id in old_ids.values():
        if pool_id:
            token.revoke_pool(pool_id)


def _old_msg_pool_ids(token, peer_id: str) -> dict:
    entry = token.peers[peer_id]
    return {
        "out": entry.get("out_msg_pool_id"),
        "in": entry.get("in_msg_pool_id"),
    }


class ResponderSession:
    """State of one renewal negotiation on the responder (server) side."""

    def __init__(self, token, sender_id: str, hello: dict):
        self.token = token
        self.initiator_id = sender_id
        self.peer_id = sender_id
        self.params = CeremonyParams.from_dict(hello["params"])
        self.layout = pool_layout(
            self.params.block_size, self.params.msg_blocks, self.params.renewals
        )
        self.instance_ids = hello["instances"]  # {sender_id: {"msg": pool_id}}
        self.expected_len = self.layout["transfer_len"]
        self.received = bytearray()
        self.my_contrib = os.urandom(self.expected_len)
        self.done = False

    def hello_responses(self) -> list[dict]:
        ack_body = json.dumps(
            {"status": "ok", "transfer_len": self.expected_len}, sort_keys=True
        ).encode("utf-8")
        envelopes = [
            encrypt_payload(
                self.token,
                self.peer_id,
                _payload(TAG_ACK, ack_body),
                kind="renew",
                env_type=TYPE_RENEW,
            )
        ]
        envelopes.extend(_chunk_envelopes(self.token, self.peer_id, self.my_contrib))
        return envelopes

    def handle_data(self, chunk: bytes) -> list[dict]:
        self.received.extend(chunk)
        if len(self.received) < self.expected_len:
            return []
        if len(self.received) > self.expected_len:
            raise ProtocolError("renewal contribution longer than announced")
        msg_len = self.layout["msg_len"]
        ranges = _sections([msg_len, msg_len])
        shared: dict[str, dict[str, bytes]] = {}
        for sender_id, (a, b) in zip((self.initiator_id, self.token.device_id), ranges):
            mine = self.my_contrib[a:b]
            theirs = bytes(self.received[a:b])
            shared[sender_id] = {"msg": xor_bytes(mine, theirs)}
        old_ids = _old_msg_pool_ids(self.token, self.peer_id)
        created = _install_new_msg_pools(
            self.token, self.peer_id, shared, self.instance_ids, self.params.block_size
        )
        self.token.update_peer_pool_pointers(self.peer_id, created)
        # Minimal DONE body: successful decryption under the fresh pool
        # (whose instance id the initiator can check in the envelope
        # header) is itself the proof that both sides derived the same
        # new pools.  A verbose body would not fit small blocks.
        done_env = encrypt_payload(
            self.token,
            self.peer_id,
            _payload(TAG_DONE, b"OK"),
            kind="msg",
            env_type=TYPE_RENEW_DONE,
        )
        _revoke_old_msg_pools(self.token, self.peer_id, old_ids)
        self.done = True
        return [done_env]


def handle_responder_envelope(token, envelope: dict, sessions: dict) -> list[dict]:
    """Server-side renewal dispatch.  ``sessions`` maps sender_id -> session.

    Returns response envelopes to write back on the same connection.
    """
    sender, payload = decrypt_payload(token, envelope)
    if not payload:
        raise ProtocolError("empty renewal payload")
    tag, body = payload[0], payload[1:]

    if tag == TAG_HELLO:
        if len(body) < 4:
            raise ProtocolError("renewal hello fragment too short")
        total = int.from_bytes(body[:4], "big")
        pending = sessions.get(sender)
        if not isinstance(pending, dict):
            pending = {"buf": bytearray(), "total": total}
            sessions[sender] = pending
        if pending["total"] != total:
            raise ProtocolError("inconsistent renewal hello fragmentation")
        pending["buf"].extend(body[4:])
        if len(pending["buf"]) < total:
            return []
        hello = json.loads(bytes(pending["buf"]).decode("utf-8"))
        if hello.get("initiator") != sender:
            raise ProtocolError("renewal hello initiator mismatch")
        session = ResponderSession(token, sender, hello)
        sessions[sender] = session
        return session.hello_responses()
    if tag == TAG_DATA:
        session = sessions.get(sender)
        if session is None:
            raise ProtocolError("renewal data without hello")
        return session.handle_data(body)
    raise ProtocolError(f"unexpected renewal tag {tag}")


def renew_with_peer(
    token,
    peer_id: str,
    *,
    address: str | None = None,
    socks: str | None = None,
    params: CeremonyParams | None = None,
    timeout: float = 60.0,
) -> dict:
    """Initiator side: renew message pools with an existing peer.

    Uses the renewal reserve pools both sides already share.  On success the
    old message pools are destroyed on this side (the responder destroys its
    copies after sending DONE).
    """
    entry = token.peers[peer_id]
    address = address or entry.get("address")
    if not address:
        raise SchatError(f"no address known for peer {peer_id}; pass --address or set one")
    if params is None:
        params = CeremonyParams(
            block_size=token.find_pool(entry["out_msg_pool_id"]).block_size,
            msg_blocks=token.find_pool(entry["out_msg_pool_id"]).total_blocks,
            renewals=0,
        )
    params.validate()
    layout = pool_layout(params.block_size, params.msg_blocks, params.renewals)
    transfer_len = layout["transfer_len"]

    instance_ids = {
        token.device_id: {"msg": os.urandom(16).hex()},
        peer_id: {"msg": os.urandom(16).hex()},
    }
    my_contrib = os.urandom(transfer_len)
    created_new: dict | None = None
    old_ids = _old_msg_pool_ids(token, peer_id)

    sock = connect_peer(address, socks=socks, timeout=timeout)
    try:
        hello = {
            "initiator": token.device_id,
            "params": params.to_dict(),
            "instances": instance_ids,
        }
        for env in _hello_frames(token, peer_id, hello):
            send_json(sock, env)

        received = bytearray()
        ack_seen = False
        while len(received) < transfer_len:
            frame = recv_json(sock)
            if frame is None:
                raise ProtocolError("connection closed during renewal hello/ack")
            _, payload = decrypt_payload(token, frame)
            if not payload:
                raise ProtocolError("empty frame during renewal")
            tag, body = payload[0], payload[1:]
            if tag == TAG_ACK:
                ack_seen = True
                continue
            if tag != TAG_DATA:
                raise ProtocolError(f"unexpected frame tag {tag} during renewal")
            received.extend(body)
        if not ack_seen:
            raise ProtocolError("renewal ack not received")
        if len(received) != transfer_len:
            raise ProtocolError("renewal contribution length mismatch")

        msg_len = layout["msg_len"]
        ranges = _sections([msg_len, msg_len])
        shared: dict[str, dict[str, bytes]] = {}
        for sender_id, (a, b) in zip((token.device_id, peer_id), ranges):
            mine = my_contrib[a:b]
            theirs = bytes(received[a:b])
            shared[sender_id] = {"msg": xor_bytes(mine, theirs)}
        created_new = _install_new_msg_pools(token, peer_id, shared, instance_ids, params.block_size)

        for env in _chunk_envelopes(token, peer_id, my_contrib):
            send_json(sock, env)

        done_frame = recv_json(sock)
        if done_frame is None:
            raise ProtocolError("connection closed before renewal DONE")
        if done_frame.get("pool_id") != instance_ids[peer_id]["msg"]:
            raise ProtocolError("DONE pool id does not match negotiated ids")
        _, payload = decrypt_payload(token, done_frame)
        if payload != _payload(TAG_DONE, b"OK"):
            raise ProtocolError("expected renewal DONE frame")

        token.update_peer_pool_pointers(peer_id, created_new)
        _revoke_old_msg_pools(token, peer_id, old_ids)
        return {"peer_id": peer_id, "pool_ids": created_new, "layout": layout}
    except Exception:
        if created_new:
            for kinds in created_new.values():
                token.revoke_pool(kinds["msg"])
        raise
    finally:
        sock.close()
