"""Key ceremony: establish pairwise OTP pools between two tokens in person.

Both tokens contribute independent random material and XOR the contributions,
so the resulting pools are secret as long as *either* side's entropy source
was honest and the reveal channel was physically controlled:

    shared = contribution_host XOR contribution_guest

Protocol (over an untrusted local channel — cable, direct TCP, in-memory):

1. ``hello`` exchange: device ids, names, nonces.
2. Host sends parameters (block size, pool sizes) and the agreed pool
   instance ids.  Both sides derive an SAS code (8 digits) from the full
   transcript; the human compares the codes on both token screens and
   confirms.  Mismatch aborts before any secret material moves.
3. Commitment exchange: ``H(contribution || commit_nonce)`` both ways.
4. Reveal exchange: contributions + nonces, commitments verified, XOR.
5. Install pools, then prove liveness with a sacrificial test segment in
   each direction (burned immediately).

The SAS check authenticates the handshake transcript; in the intended
deployment the channel is a physical cable / dock between the two tokens,
so the reveal step does not cross a recordable radio link.  See
docs/KEY_CEREMONY.md.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import queue
import socket
import threading
from dataclasses import dataclass

from .crypto import xor_bytes
from .errors import CeremonyAbort, ProtocolError
from .pool import pool_layout
from .protocol import decrypt_payload, encrypt_payload
from .transport import recv_json, send_json

TEST_PAYLOAD = b"SCHAT-CEREMONY-OK"
MAX_BLOCK_SIZE = 65536
MAX_MSG_BLOCKS = 1_000_000
MAX_RENEWALS = 32


@dataclass
class CeremonyParams:
    block_size: int = 4096
    msg_blocks: int = 128
    renewals: int = 2

    def validate(self) -> None:
        if not (64 <= self.block_size <= MAX_BLOCK_SIZE):
            raise ValueError(f"block_size must be in [64, {MAX_BLOCK_SIZE}]")
        if not (1 <= self.msg_blocks <= MAX_MSG_BLOCKS):
            raise ValueError("msg_blocks out of range")
        if not (0 <= self.renewals <= MAX_RENEWALS):
            raise ValueError("renewals out of range")

    def layout(self) -> dict:
        self.validate()
        return pool_layout(self.block_size, self.msg_blocks, self.renewals)

    def to_dict(self) -> dict:
        return {
            "block_size": self.block_size,
            "msg_blocks": self.msg_blocks,
            "renewals": self.renewals,
        }

    @classmethod
    def from_dict(cls, obj: dict) -> "CeremonyParams":
        params = cls(
            block_size=int(obj["block_size"]),
            msg_blocks=int(obj["msg_blocks"]),
            renewals=int(obj["renewals"]),
        )
        params.validate()
        return params


# -- channels ---------------------------------------------------------------


class MemoryChannel:
    """In-process channel for tests and the demo (two linked queues)."""

    def __init__(self):
        self._inbox: queue.Queue = queue.Queue()
        self._peer: "MemoryChannel | None" = None

    @classmethod
    def pair(cls) -> tuple["MemoryChannel", "MemoryChannel"]:
        a, b = cls(), cls()
        a._peer = b
        b._peer = a
        return a, b

    def send(self, obj: dict) -> None:
        assert self._peer is not None
        self._peer._inbox.put(obj)

    def recv(self, timeout: float = 30.0) -> dict:
        try:
            return self._inbox.get(timeout=timeout)
        except queue.Empty:
            raise CeremonyAbort("ceremony channel timeout") from None


class TcpChannel:
    """JSON frames over a connected TCP socket (local cable/dock/direct LAN)."""

    def __init__(self, sock: socket.socket):
        self.sock = sock

    def send(self, obj: dict) -> None:
        send_json(self.sock, obj)

    def recv(self, timeout: float | None = None) -> dict:
        if timeout is not None:
            self.sock.settimeout(timeout)
        obj = recv_json(self.sock)
        if obj is None:
            raise CeremonyAbort("ceremony channel closed by peer")
        return obj


def tcp_listen(host: str, port: int) -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    return srv


# -- protocol helpers -------------------------------------------------------


def _exchange(channel, mine: dict) -> dict:
    channel.send(mine)
    reply = channel.recv()
    if reply.get("type") == "abort":
        raise CeremonyAbort(f"peer aborted ceremony: {reply.get('reason', '')}")
    return reply


def _abort(channel, reason: str) -> None:
    try:
        channel.send({"type": "abort", "reason": reason})
    except OSError:
        pass


def _sas_code(transcript: list) -> str:
    digest = hashlib.sha256(
        json.dumps(transcript, sort_keys=True).encode("utf-8")
    ).digest()
    return f"{int.from_bytes(digest[:8], 'big') % 100_000_000:08d}"


def _section_lengths(layout: dict) -> list[int]:
    return [layout["msg_len"], layout["msg_len"], layout["renew_len"], layout["renew_len"]]


def _split_sections(buffer: bytes, lengths: list[int]) -> list[bytes]:
    out, off = [], 0
    for n in lengths:
        out.append(buffer[off : off + n])
        off += n
    if off != len(buffer):
        raise ProtocolError("contribution buffer length mismatch")
    return out


def _combined_shared(
    my_sections: list[bytes], peer_sections: list[bytes], sender_ids: list[str]
) -> dict[str, dict[str, bytes]]:
    """XOR contributions section-wise into per-sender pool bytes.

    Section order is [host msg, guest msg, host renew, guest renew] where
    the *sender* of a pool is host for sections 0/2 and guest for 1/3.
    """
    combined = [xor_bytes(a, b) for a, b in zip(my_sections, peer_sections)]
    shared: dict[str, dict[str, bytes]] = {sender_ids[0]: {}, sender_ids[1]: {}}
    shared[sender_ids[0]]["msg"] = combined[0]
    shared[sender_ids[1]]["msg"] = combined[1]
    shared[sender_ids[0]]["renew"] = combined[2]
    shared[sender_ids[1]]["renew"] = combined[3]
    return shared


def run_ceremony(
    channel,
    token,
    *,
    is_host: bool,
    confirm,
    params: CeremonyParams | None = None,
    peer_address: str | None = None,
    rng=os.urandom,
) -> dict:
    """Run one side of the ceremony.

    ``confirm(sas_code) -> bool`` is called once both sides must agree on
    the SAS code; it must return True only after a human compared the codes
    shown on both tokens.  ``params`` is required on the host side and is
    taken from the host on the guest side.

    Returns ``{"peer_id": ..., "pool_ids": ...}`` on success.
    """
    my_hello = {
        "type": "hello",
        "role": "host" if is_host else "guest",
        "device_id": token.device_id,
        "name": token.name,
        "nonce": rng(16).hex(),
    }

    instances: dict[str, dict[str, str]] | None = None
    pool_ids_by_sender: dict[str, dict[str, str]]
    try:
        if is_host:
            if params is None:
                raise ValueError("host side requires CeremonyParams")
            params.validate()
            channel.send(my_hello)
            peer_hello = channel.recv()
            if peer_hello.get("type") != "hello":
                raise ProtocolError(f"expected hello, got {peer_hello.get('type')!r}")
            host_id, guest_id = token.device_id, peer_hello["device_id"]
            instances = {
                host_id: {"msg": rng(16).hex(), "renew": rng(16).hex()},
                guest_id: {"msg": rng(16).hex(), "renew": rng(16).hex()},
            }
            init = {
                "type": "init",
                "params": params.to_dict(),
                "instances": instances,
            }
            channel.send(init)
            transcript = [my_hello, peer_hello, init]
        else:
            peer_hello = channel.recv()
            if peer_hello.get("type") != "hello":
                raise ProtocolError(f"expected hello, got {peer_hello.get('type')!r}")
            channel.send(my_hello)
            init = channel.recv()
            if init.get("type") != "init":
                raise ProtocolError(f"expected init, got {init.get('type')!r}")
            params = CeremonyParams.from_dict(init["params"])
            instances = init["instances"]
            host_id, guest_id = peer_hello["device_id"], token.device_id
            transcript = [peer_hello, my_hello, init]
    except (KeyError, TypeError, ValueError) as exc:
        raise CeremonyAbort(f"ceremony handshake failed: {exc}") from exc

    assert params is not None and instances is not None
    layout = params.layout()
    lengths = _section_lengths(layout)
    total_contrib = sum(lengths)

    sas = _sas_code(transcript)
    if not confirm(sas):
        _abort(channel, "SAS confirmation failed")
        raise CeremonyAbort("SAS confirmation failed on this side")

    my_contrib = rng(total_contrib)
    my_commit_nonce = rng(16)
    my_commitment = hashlib.sha256(my_contrib + my_commit_nonce).hexdigest()

    try:
        peer_commit = _exchange(
            channel, {"type": "commit", "commitment": my_commitment}
        )
        peer_reveal = _exchange(
            channel,
            {
                "type": "reveal",
                "contribution": base64.b64encode(my_contrib).decode("ascii"),
                "nonce": my_commit_nonce.hex(),
            },
        )
    except CeremonyAbort:
        raise
    except (OSError, socket.timeout) as exc:
        raise CeremonyAbort(f"ceremony transport failure: {exc}") from exc

    if peer_commit.get("type") != "commit" or peer_reveal.get("type") != "reveal":
        raise CeremonyAbort("unexpected ceremony message from peer")
    try:
        peer_contrib = base64.b64decode(peer_reveal["contribution"], validate=True)
        peer_nonce = bytes.fromhex(peer_reveal["nonce"])
    except (KeyError, ValueError) as exc:
        raise CeremonyAbort(f"malformed reveal: {exc}") from exc
    if len(peer_contrib) != total_contrib:
        raise CeremonyAbort("peer contribution has wrong length")
    expected = hashlib.sha256(peer_contrib + peer_nonce).hexdigest()
    if expected != peer_commit.get("commitment"):
        _abort(channel, "commitment mismatch")
        raise CeremonyAbort("peer commitment does not match reveal")

    my_sections = _split_sections(my_contrib, lengths)
    peer_sections = _split_sections(peer_contrib, lengths)
    shared = _combined_shared(my_sections, peer_sections, [host_id, guest_id])
    peer_id = guest_id if is_host else host_id
    peer_name = peer_hello.get("name")

    created = token.install_shared_pools(
        peer_id,
        shared,
        instances,
        params.block_size,
        peer_name=peer_name,
        address=peer_address,
        update_registry=True,
    )

    # Liveness proof: one sacrificial segment each way.
    try:
        if is_host:
            env = encrypt_payload(token, peer_id, TEST_PAYLOAD)
            channel.send({"type": "test_env", "env": env})
            reply = channel.recv()
            if reply.get("type") != "test_ack":
                raise CeremonyAbort("missing test acknowledgment")
            _, payload = decrypt_payload(token, reply["env"])
            if payload != TEST_PAYLOAD:
                raise CeremonyAbort("test acknowledgment payload mismatch")
        else:
            msg = channel.recv()
            if msg.get("type") != "test_env":
                raise CeremonyAbort("missing test envelope")
            _, payload = decrypt_payload(token, msg["env"])
            if payload != TEST_PAYLOAD:
                raise CeremonyAbort("test envelope payload mismatch")
            ack = encrypt_payload(token, peer_id, TEST_PAYLOAD)
            channel.send({"type": "test_ack", "env": ack})
    except Exception:
        token.remove_peer(peer_id)
        _abort(channel, "liveness test failed")
        raise

    return {"peer_id": peer_id, "pool_ids": created, "sas": sas, "layout": layout}


def run_ceremony_pair_in_memory(token_a, token_b, *, params: CeremonyParams, peer_addresses=None):
    """Run a ceremony between two Token objects in-process (tests/demo).

    Both sides auto-confirm the SAS code; physical deployments must use the
    interactive CLI confirmation instead.
    """
    ch_a, ch_b = MemoryChannel.pair()
    results: dict[str, dict] = {}
    errors: dict[str, Exception] = {}

    def side(key, channel, token, is_host):
        try:
            results[key] = run_ceremony(
                channel,
                token,
                is_host=is_host,
                confirm=lambda sas: True,
                params=params if is_host else None,
                peer_address=(peer_addresses or {}).get(token.device_id),
                rng=os.urandom,
            )
        except Exception as exc:  # surfaced to the caller below
            errors[key] = exc

    threads = [
        threading.Thread(target=side, args=("a", ch_a, token_a, True), daemon=True),
        threading.Thread(target=side, args=("b", ch_b, token_b, False), daemon=True),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    if errors:
        raise next(iter(errors.values()))
    if not results.get("a") or not results.get("b"):
        raise CeremonyAbort("ceremony threads did not finish")
    return results["a"], results["b"]
