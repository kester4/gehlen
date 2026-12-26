"""A schat token: identity, peer registry, pools, and inbox on disk.

Directory layout::

    <token>/                  (this directory alone is NOT sufficient)
      identity.json          device_id, display name
      peers.json             peer_id -> {name, address, group, pool ids}
      pools/<pool_id>.pool   ENCRYPTED one-time pad bytes (per pool)
      pools/<pool_id>.json   pool state (cursor, fingerprint, checkpoint)
      inbox/<msg_id>.json    decrypted messages received by the node
    <token>.schatkey          (sibling file OUTSIDE the directory)
                                32-byte master key encrypting pool files
    <token>.anchor.json       (sibling file OUTSIDE the directory)
                                external monotonic cursor anchor (anchor.py)

Backing up or syncing only ``<token>/`` deliberately does not yield a
usable or roll-back-able token: loading checks pool cursors against the
external anchor maxima and refuses rolled-back directories.

One process should own a token directory at a time.  The node server keeps
its pools in memory, so run a single ``schat serve`` per token and use other
commands only while the server is stopped (or accept that a second process
will see stale cursors).  A production token would live in a secure element;
see docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .anchor import AnchorStore
from .counter import NullCounter, default_counter
from .dpapi import dpapi_available, protect_bytes, unprotect_bytes
from .errors import PeerNotFoundError, ProtocolError, RollbackDetectedError, SchatError
from .pool import Pool, atomic_write_json, pool_file_is_encrypted

_AUTO_COUNTER = object()

DIRECTIONS = ("out", "in")
KINDS = ("msg", "renew")


def _pool_field(direction: str, kind: str) -> str:
    return f"{direction}_{kind}_pool_id"


def _safe_id(value: str, *, what: str = "id") -> str:
    """Validate an identifier that will be used as a file name.

    ``msg_id`` / transfer ids arrive inside MAC-authenticated envelopes,
    but the *sender* chooses them — a peer must not be able to steer a
    write out of ``inbox/`` or ``downloads/`` with ``../`` segments.
    """
    if (
        not value
        or value in (".", "..")
        or "/" in value
        or "\\" in value
        or "\x00" in value
    ):
        raise SchatError(f"unsafe {what}: {value!r}")
    return value


def _sibling(root: Path, suffix: str) -> Path:
    return root.parent / (root.name + suffix)


class Token:
    def __init__(self, root: Path, *, master_key: bytes | None = None, counter=_AUTO_COUNTER):
        self.root = Path(root)
        self._lock = threading.RLock()
        identity_path = self.root / "identity.json"
        if not identity_path.exists():
            raise SchatError(f"no token identity in {self.root} (run `schat init` first)")
        self.identity: dict = json.loads(identity_path.read_text("utf-8"))
        self.device_id: str = self.identity["device_id"]
        self.name: str = self.identity.get("name", "anon")
        self.pools_dir = self.root / "pools"
        self.inbox_dir = self.root / "inbox"
        self.sent_dir = self.root / "sent"
        self.downloads_dir = self.root / "downloads"
        self.pools_dir.mkdir(parents=True, exist_ok=True)
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        self.sent_dir.mkdir(parents=True, exist_ok=True)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        self._master_key = self._resolve_master_key(master_key)
        self.anchor = AnchorStore(_sibling(self.root, ".anchor.json"), self._master_key)
        # External monotonic counter (OS-backed where available): maxima
        # live outside every token file, so file restores cannot rewind them.
        self.counter = (
            default_counter(self.device_id, self._master_key)
            if counter is _AUTO_COUNTER
            else counter
        )
        peers_path = self.root / "peers.json"
        self.peers: dict[str, dict] = (
            json.loads(peers_path.read_text("utf-8")) if peers_path.exists() else {}
        )
        self.pools: dict[str, Pool] = {}
        for state_path in sorted(self.pools_dir.glob("*.json")):
            pool_path = state_path.with_suffix(".pool")
            if not pool_path.exists():
                raise ProtocolError(f"pool state {state_path} has no .pool file")
            pool = Pool(
                pool_path, state_path, key=self._master_key, on_checkpoint=self._anchor_record
            )
            if pool.pool_id in self.pools:
                raise ProtocolError(f"duplicate pool id {pool.pool_id}")
            self.pools[pool.pool_id] = pool
        # Anti-rollback: refuse cursors behind the external anchor maxima
        # and behind the OS/hardware-backed counter maxima.
        for pool in self.pools.values():
            self.anchor.check_pool(pool)
            external = self.counter.get(pool.pool_id)
            if pool.cursor_blocks < external:
                raise RollbackDetectedError(
                    f"pool {pool.pool_id} cursor {pool.cursor_blocks} is behind external "
                    f"monotonic counter maximum {external}: token files were rolled back; "
                    "refusing to load (pad reuse risk)"
                )
            get_entry = getattr(self.counter, "get_entry", None)
            if get_entry is not None:
                entry = get_entry(pool.pool_id)
                if entry and entry.get("fingerprint") not in ("", pool.fingerprint):
                    raise RollbackDetectedError(
                        f"pool {pool.pool_id} fingerprint mismatch against external counter"
                    )

    # -- master key & anchor ------------------------------------------------

    def _resolve_master_key(self, master_key: bytes | None) -> bytes:
        if master_key is not None:
            if len(master_key) != 32:
                raise SchatError("master key must be 32 bytes")
            return master_key
        key_path = _sibling(self.root, ".schatkey")
        if key_path.exists():
            # NOTE: never .strip() binary key data — DPAPI blobs may start
            # or end with whitespace-valued bytes.
            data = key_path.read_bytes()
            if len(data) == 32:
                return data  # legacy raw key file (pre-DPAPI tokens)
            if dpapi_available():
                return unprotect_bytes(data)  # DPAPI-sealed master key
            raise SchatError(f"master key file {key_path} is corrupt (expected 32 bytes)")
        # No key file: refuse if encrypted pools are present (a lone token
        # directory copy), otherwise mint a key (fresh/legacy token upgrade).
        pools_dir = self.root / "pools"
        if pools_dir.is_dir():
            for pool_path in pools_dir.glob("*.pool"):
                if pool_file_is_encrypted(pool_path):
                    raise SchatError(
                        f"encrypted pools in {self.root} but master key file {key_path} "
                        "is missing; a token directory alone is not a usable token — "
                        "keep the .schatkey sibling file with the token"
                    )
        key = os.urandom(32)
        self._write_key_file(key_path, key)
        return key

    @staticmethod
    def _write_key_file(key_path: Path, key: bytes) -> None:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        # Windows: store only the DPAPI-sealed blob (user/machine bound).
        # Other platforms: raw key file, protected by permissions.
        data = protect_bytes(key) if dpapi_available() else key
        with open(key_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass

    def _anchor_record(self, pool: Pool) -> None:
        with self._lock:
            self.anchor.record_local(
                pool.pool_id, pool.cursor_blocks, pool.checkpoint_head, pool.fingerprint
            )
            self.anchor.save()
            self.counter.advance(
                pool.pool_id, pool.cursor_blocks, pool.checkpoint_head, pool.fingerprint
            )

    def record_peer_checkpoint(self, checkpoint: dict) -> None:
        """Record a peer-witnessed checkpoint received in a delivery ACK."""
        with self._lock:
            self.anchor.record_witness(
                str(checkpoint["pool_id"]), int(checkpoint["cursor"]), str(checkpoint["head"])
            )
            self.anchor.save()
            self.counter.advance(
                str(checkpoint["pool_id"]),
                int(checkpoint["cursor"]),
                str(checkpoint.get("head", "")),
                str(checkpoint.get("fingerprint", "")),
            )

    def close_counter(self) -> None:
        try:
            self.counter.close()
        except Exception:
            pass

    # -- creation ---------------------------------------------------------

    @classmethod
    def create(cls, root: str | Path, name: str, *, counter=_AUTO_COUNTER) -> "Token":
        root = Path(root)
        if (root / "identity.json").exists():
            raise SchatError(f"token already exists in {root}")
        root.mkdir(parents=True, exist_ok=True)
        (root / "pools").mkdir(exist_ok=True)
        (root / "inbox").mkdir(exist_ok=True)
        identity = {"device_id": uuid.uuid4().hex, "name": name}
        atomic_write_json(root / "identity.json", identity)
        atomic_write_json(root / "peers.json", {})
        return cls(root, counter=counter)

    # -- persistence helpers ----------------------------------------------

    def _save_peers(self) -> None:
        atomic_write_json(self.root / "peers.json", self.peers)

    @property
    def device_id_bytes(self) -> bytes:
        return bytes.fromhex(self.device_id)

    # -- peers ------------------------------------------------------------

    def get_peer(self, selector: str) -> dict:
        """Find a peer by device id, id prefix, or (case-insensitive) name."""
        with self._lock:
            if selector in self.peers:
                return self.peers[selector]
            lowered = selector.lower()
            for entry in self.peers.values():
                if entry["peer_id"].lower().startswith(lowered):
                    return entry
                if entry.get("name", "").lower() == lowered:
                    return entry
            raise PeerNotFoundError(f"peer not found: {selector!r}")

    def set_peer_address(self, selector: str, address: str | None) -> dict:
        with self._lock:
            entry = self.get_peer(selector)
            entry["address"] = address
            self._save_peers()
            return entry

    def set_peer_group(self, selector: str, group: bool) -> dict:
        with self._lock:
            entry = self.get_peer(selector)
            entry["group"] = group
            self._save_peers()
            return entry

    def group_peers(self) -> list[dict]:
        with self._lock:
            return [e for e in self.peers.values() if e.get("group", True)]

    def remove_peer(self, peer_id: str) -> None:
        """Delete a peer entry and destroy all of its pools."""
        with self._lock:
            entry = self.peers.pop(peer_id, None)
            if entry is None:
                return
            for direction in DIRECTIONS:
                for kind in KINDS:
                    pool_id = entry.get(_pool_field(direction, kind))
                    if pool_id:
                        self.revoke_pool(pool_id)
            self._save_peers()

    # -- pools ------------------------------------------------------------

    def find_pool(self, pool_id: str) -> Pool:
        with self._lock:
            try:
                return self.pools[pool_id]
            except KeyError:
                raise ProtocolError(f"unknown pool id {pool_id}") from None

    def revoke_pool(self, pool_id: str) -> None:
        with self._lock:
            pool = self.pools.pop(pool_id, None)
            if pool is not None:
                pool.revoke_and_delete()

    def install_shared_pools(
        self,
        peer_id: str,
        shared_by_sender: dict[str, dict[str, bytes]],
        instance_ids: dict[str, dict[str, str]],
        block_size: int,
        *,
        peer_name: str | None = None,
        address: str | None = None,
        update_registry: bool = True,
    ) -> dict[str, dict[str, str]]:
        """Install shared pool bytes received from a ceremony/renewal.

        ``shared_by_sender[sender_id][kind]`` is the pool whose *sender* is
        ``sender_id``.  From this token's perspective that pool is "out" if
        we are the sender and "in" otherwise.  ``instance_ids`` carries the
        pool identifiers agreed during the handshake (identical on both
        tokens, even though the files live in different directories).

        Returns the created ``{sender_id: {kind: pool_id}}`` mapping.
        With ``update_registry=False`` the peer entry is left untouched;
        used by renewal, which swaps registry pointers only after the new
        pools have been proven live by a done-message.
        """
        created: dict[str, dict[str, str]] = {}
        with self._lock:
            for sender_id, kinds in shared_by_sender.items():
                direction = "out" if sender_id == self.device_id else "in"
                created[sender_id] = {}
                for kind, data in kinds.items():
                    pool_id = instance_ids[sender_id][kind]
                    if pool_id in self.pools:
                        self.revoke_pool(pool_id)
                    pool = Pool.create(
                        self.pools_dir,
                        pool_id=pool_id,
                        peer_id=peer_id,
                        direction=direction,
                        kind=kind,
                        block_size=block_size,
                        data=data,
                        key=self._master_key,
                        on_checkpoint=self._anchor_record,
                    )
                    self.pools[pool_id] = pool
                    self._anchor_record(pool)
                    created[sender_id][kind] = pool_id
            if update_registry and created:
                entry = self.peers.get(peer_id) or {
                    "peer_id": peer_id,
                    "name": peer_name or peer_id[:8],
                    "address": address,
                    "group": True,
                }
                if peer_name:
                    entry["name"] = peer_name
                if address is not None:
                    entry["address"] = address
                entry.setdefault("group", True)
                for sender_id, kinds in created.items():
                    direction = "out" if sender_id == self.device_id else "in"
                    for kind, pool_id in kinds.items():
                        entry[_pool_field(direction, kind)] = pool_id
                self.peers[peer_id] = entry
                self._save_peers()
        return created

    def update_peer_pool_pointers(self, peer_id: str, created: dict) -> None:
        with self._lock:
            entry = self.peers[peer_id]
            for sender_id, kinds in created.items():
                direction = "out" if sender_id == self.device_id else "in"
                for kind, pool_id in kinds.items():
                    entry[_pool_field(direction, kind)] = pool_id
            self._save_peers()

    # -- inbox ------------------------------------------------------------

    def save_inbox_message(self, sender_id: str, msg_id: str, payload: bytes) -> Path:
        _safe_id(msg_id, what="msg_id")
        with self._lock:
            try:
                text = payload.decode("utf-8")
                record = {"sender": sender_id, "msg_id": msg_id, "text": text, "kind": "text"}
            except UnicodeDecodeError:
                record = {
                    "sender": sender_id,
                    "msg_id": msg_id,
                    "data_b64": base64.b64encode(payload).decode("ascii"),
                    "kind": "binary",
                }
            now = datetime.now(timezone.utc).isoformat()
            record["received_at"] = now
            record["ts"] = now
            path = self.inbox_dir / f"{msg_id}.json"
            atomic_write_json(path, record)
            return path

    def list_inbox(self) -> list[dict]:
        records = []
        for path in sorted(self.inbox_dir.glob("*.json")):
            try:
                records.append(json.loads(path.read_text("utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        records.sort(key=lambda r: r.get("received_at", ""))
        return records

    def save_sent_message(
        self, peer_id: str, msg_id: str, payload: bytes, *, kind: str = "text", path: str | None = None
    ) -> Path:
        """Record an outgoing message in the sent log (history for the GUI)."""
        _safe_id(msg_id, what="msg_id")
        with self._lock:
            try:
                text = payload.decode("utf-8")
                record = {"peer_id": peer_id, "msg_id": msg_id, "text": text}
            except UnicodeDecodeError:
                record = {
                    "peer_id": peer_id,
                    "msg_id": msg_id,
                    "data_b64": base64.b64encode(payload).decode("ascii"),
                }
            record["kind"] = kind
            if path is not None:
                record["path"] = path
            now = datetime.now(timezone.utc).isoformat()
            record["sent_at"] = now
            record["ts"] = now
            out_path = self.sent_dir / f"{msg_id}.json"
            atomic_write_json(out_path, record)
            return out_path

    def save_download(self, sender_id: str, msg_id: str, filename: str, data: bytes) -> Path:
        """Store a received file under downloads/ and log it in the inbox."""
        _safe_id(msg_id, what="msg_id")
        with self._lock:
            safe_name = Path(filename).name or "file.bin"
            out_path = self.downloads_dir / f"{msg_id}_{safe_name}"
            tmp = out_path.with_suffix(out_path.suffix + ".tmp")
            with open(tmp, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, out_path)
            now = datetime.now(timezone.utc).isoformat()
            record = {
                "sender": sender_id,
                "msg_id": msg_id,
                "kind": "file",
                "filename": safe_name,
                "path": str(out_path),
                "size": len(data),
                "text": f"[file: {safe_name} ({len(data)} bytes) -> {out_path}]",
                "received_at": now,
                "ts": now,
            }
            atomic_write_json(self.inbox_dir / f"{msg_id}.json", record)
            return out_path

    def conversation(self, peer_id: str | None = None) -> list[dict]:
        """Merged sent+received history, oldest first.

        Each item is normalized to ``{ts, direction, peer_id, msg_id, kind,
        text, path}`` where direction is ``"in"`` or ``"out"`` relative to
        this token.  With ``peer_id`` given, only that relationship shows.
        """
        items: list[dict] = []
        for record in self.list_inbox():
            sender = record.get("sender", "")
            if peer_id is not None and sender != peer_id:
                continue
            items.append(
                {
                    "ts": record.get("ts") or record.get("received_at", ""),
                    "direction": "in",
                    "peer_id": sender,
                    "msg_id": record.get("msg_id", ""),
                    "kind": record.get("kind", "text"),
                    "text": record.get("text", ""),
                    "path": record.get("path"),
                }
            )
        for path in sorted(self.sent_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if peer_id is not None and record.get("peer_id") != peer_id:
                continue
            items.append(
                {
                    "ts": record.get("ts") or record.get("sent_at", ""),
                    "direction": "out",
                    "peer_id": record.get("peer_id", ""),
                    "msg_id": record.get("msg_id", ""),
                    "kind": record.get("kind", "text"),
                    "text": record.get("text", ""),
                    "path": record.get("path"),
                }
            )
        items.sort(key=lambda r: r.get("ts", ""))
        return items

    # -- single-process lock ---------------------------------------------
    # One process owns a token at a time (pools are kept in memory by the
    # node).  The lock file carries pid + heartbeat mtime; a stale lock
    # (owner gone) is reclaimed.  This prevents cursor corruption from two
    # processes burning the same pool concurrently.

    @contextmanager
    def locked(self, stale_after: float = 300.0):
        lock_path = self.root / ".token.lock"
        acquired = False
        for _attempt in range(2):
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                try:
                    age = time.time() - lock_path.stat().st_mtime
                except OSError:
                    continue
                if age < stale_after:
                    raise SchatError(
                        f"token {self.root} is locked by another process "
                        f"(lock age {age:.0f}s); stop it first or remove {lock_path} if it crashed"
                    )
                lock_path.unlink(missing_ok=True)
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(f"pid={os.getpid()}\n")
            acquired = True
            break
        if not acquired:
            raise SchatError(f"could not acquire token lock for {self.root}")
        stop = threading.Event()

        def _heartbeat():
            while not stop.wait(30.0):
                try:
                    lock_path.touch()
                except OSError:
                    return

        hb = threading.Thread(target=_heartbeat, daemon=True)
        hb.start()
        try:
            yield self
        finally:
            stop.set()
            lock_path.unlink(missing_ok=True)

    # -- status -----------------------------------------------------------

    def status(self) -> dict:
        with self._lock:
            return {
                "device_id": self.device_id,
                "name": self.name,
                "peers": [
                    {
                        "peer_id": e["peer_id"],
                        "name": e.get("name"),
                        "address": e.get("address"),
                        "group": e.get("group", True),
                        "pools": {
                            f"{d}_{k}": (
                                self.pools[e[f"{d}_{k}_pool_id"]].status()
                                if e.get(f"{d}_{k}_pool_id") in self.pools
                                else None
                            )
                            for d in DIRECTIONS
                            for k in KINDS
                        },
                    }
                    for e in sorted(self.peers.values(), key=lambda x: x.get("name", ""))
                ],
            }
