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
from datetime import datetime, timedelta, timezone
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


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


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
        self.outbox_dir = self.root / "outbox"
        self.transfers_dir = self.root / "transfers"
        self.meta_dir = self.root / "meta"
        self.pools_dir.mkdir(parents=True, exist_ok=True)
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        self.sent_dir.mkdir(parents=True, exist_ok=True)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        self.outbox_dir.mkdir(parents=True, exist_ok=True)
        self.transfers_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        # Optional local disappearing-message TTL applied when the node saves
        # incoming messages.  Local only: it never deletes the peer's copy.
        self.default_inbox_ttl_seconds: float | None = None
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

    # -- multi-device registry (bookkeeping only; pools stay pairwise) ----

    def _devices_path(self) -> Path:
        return self.root / "devices.json"

    def _load_devices(self) -> dict:
        path = self._devices_path()
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text("utf-8"))
        except json.JSONDecodeError as exc:
            raise SchatError(f"corrupt device registry {path}: {exc}") from exc

    def register_device(self, alias: str, device_id: str) -> dict:
        if not isinstance(alias, str) or not alias.strip():
            raise SchatError("device alias must not be empty")
        if not isinstance(device_id, str) or len(device_id) != 32 or any(c not in "0123456789abcdefABCDEF" for c in device_id):
            raise SchatError("device_id must be 32 hexadecimal characters")
        alias = alias.strip()
        with self._lock:
            devices = self._load_devices()
            devices[alias] = device_id.lower()
            atomic_write_json(self._devices_path(), devices)
            return devices

    def list_devices(self) -> list[dict]:
        with self._lock:
            return [{"alias": alias, "device_id": device_id} for alias, device_id in sorted(self._load_devices().items())]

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

    # -- named groups ------------------------------------------------------

    def _groups_path(self) -> Path:
        return self.root / "groups.json"

    def _load_groups(self) -> dict:
        path = self._groups_path()
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text("utf-8"))
        except json.JSONDecodeError as exc:
            raise SchatError(f"corrupt groups file {path}: {exc}") from exc

    def _save_groups(self, groups: dict) -> None:
        atomic_write_json(self._groups_path(), groups)

    def create_group(self, name: str, peer_ids: list[str] | tuple[str, ...] = ()) -> dict:
        if not isinstance(name, str) or not name.strip():
            raise SchatError("group name must not be empty")
        name = name.strip()
        with self._lock:
            groups = self._load_groups()
            if name in groups:
                raise SchatError(f"group {name!r} already exists")
            members = []
            for peer_id in peer_ids:
                if peer_id not in self.peers:
                    raise PeerNotFoundError(f"peer not found: {peer_id!r}")
                if peer_id not in members:
                    members.append(peer_id)
            groups[name] = {"name": name, "peer_ids": members}
            self._save_groups(groups)
            return groups[name]

    def list_groups(self) -> list[dict]:
        with self._lock:
            return sorted(self._load_groups().values(), key=lambda g: g.get("name", ""))

    def group_members(self, name: str) -> list[dict]:
        with self._lock:
            group = self._load_groups().get(name)
            if not group:
                raise SchatError(f"unknown group {name!r}")
            return [self.peers[pid] for pid in group.get("peer_ids", []) if pid in self.peers]

    def add_peer_to_group(self, name: str, peer_id: str) -> dict:
        with self._lock:
            groups = self._load_groups()
            if name not in groups:
                raise SchatError(f"unknown group {name!r}")
            if peer_id not in self.peers:
                raise PeerNotFoundError(f"peer not found: {peer_id!r}")
            members = groups[name].setdefault("peer_ids", [])
            if peer_id not in members:
                members.append(peer_id)
            self._save_groups(groups)
            return groups[name]

    def remove_peer_from_group(self, name: str, peer_id: str) -> dict:
        with self._lock:
            groups = self._load_groups()
            if name not in groups:
                raise SchatError(f"unknown group {name!r}")
            groups[name]["peer_ids"] = [p for p in groups[name].get("peer_ids", []) if p != peer_id]
            self._save_groups(groups)
            return groups[name]

    def delete_group(self, name: str) -> None:
        with self._lock:
            groups = self._load_groups()
            groups.pop(name, None)
            self._save_groups(groups)

    # -- pool budget -------------------------------------------------------

    def pool_budget(self, peer_id: str | None = None) -> dict:
        """Per-peer remaining pool budget with low-reserve warnings."""
        with self._lock:
            entries = [self.peers[peer_id]] if peer_id and peer_id in self.peers else list(self.peers.values())
            result: dict[str, dict] = {}
            for entry in entries:
                pools: dict[str, dict] = {}
                warnings: list[str] = []
                for direction in DIRECTIONS:
                    for kind in KINDS:
                        pool_id = entry.get(_pool_field(direction, kind))
                        pool = self.pools.get(pool_id) if pool_id else None
                        if pool is None:
                            continue
                        remaining = pool.remaining_blocks
                        threshold = max(1, int(0.1 * pool.total_blocks))
                        item = {
                            "pool_id": pool_id,
                            "direction": direction,
                            "kind": kind,
                            "block_size": pool.block_size,
                            "total_blocks": pool.total_blocks,
                            "used_blocks": pool.cursor_blocks,
                            "remaining_blocks": remaining,
                            "remaining_percent": round(100.0 * remaining / pool.total_blocks, 1) if pool.total_blocks else 0.0,
                        }
                        pools[f"{direction}_{kind}"] = item
                        if remaining <= threshold:
                            warnings.append(f"{direction}_{kind} pool low: {remaining}/{pool.total_blocks} blocks left")
                result[entry["peer_id"]] = {
                    "peer_id": entry["peer_id"],
                    "name": entry.get("name"),
                    "pools": pools,
                    "warnings": warnings,
                    "needs_renewal": bool(warnings),
                }
            return result

    def budget(self) -> dict:
        return self.pool_budget()

    def needs_renewal(self, peer_id: str) -> bool:
        return bool(self.pool_budget(peer_id).get(peer_id, {}).get("needs_renewal"))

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
            try:
                groups = self._load_groups()
                changed = False
                for group in groups.values():
                    if peer_id in group.get("peer_ids", []):
                        group["peer_ids"] = [p for p in group["peer_ids"] if p != peer_id]
                        changed = True
                if changed:
                    self._save_groups(groups)
            except Exception:
                pass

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

    def save_inbox_message(
        self,
        sender_id: str,
        msg_id: str,
        payload: bytes,
        *,
        ttl_seconds: float | None = None,
        expires_at: str | None = None,
    ) -> Path:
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
            now = datetime.now(timezone.utc)
            record["received_at"] = now.isoformat()
            record["ts"] = record["received_at"]
            if ttl_seconds is None and expires_at is None and self.default_inbox_ttl_seconds is not None:
                ttl_seconds = self.default_inbox_ttl_seconds
            if ttl_seconds is not None:
                record["expires_at"] = (now + timedelta(seconds=float(ttl_seconds))).isoformat()
            elif expires_at is not None:
                record["expires_at"] = expires_at
            path = self.inbox_dir / f"{msg_id}.json"
            atomic_write_json(path, record)
            return path

    def list_inbox(self) -> list[dict]:
        now = datetime.now(timezone.utc)
        records = []
        for path in sorted(self.inbox_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            expires = self._effective_expiry(record, self._load_meta(path.stem))
            if expires and expires <= now:
                continue
            records.append(record)
        records.sort(key=lambda r: r.get("received_at", ""))
        return records

    def save_sent_message(
        self,
        peer_id: str,
        msg_id: str,
        payload: bytes,
        *,
        kind: str = "text",
        path: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: str | None = None,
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
            now = datetime.now(timezone.utc)
            record["sent_at"] = now.isoformat()
            record["ts"] = record["sent_at"]
            if ttl_seconds is not None:
                record["expires_at"] = (now + timedelta(seconds=float(ttl_seconds))).isoformat()
            elif expires_at is not None:
                record["expires_at"] = expires_at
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

    # -- history metadata: pin, TTL, search, local delete, unread ---------

    def _meta_path(self, msg_id: str) -> Path:
        _safe_id(msg_id, what="msg_id")
        return self.meta_dir / f"{msg_id}.json"

    def _load_meta(self, msg_id: str) -> dict:
        try:
            return json.loads(self._meta_path(msg_id).read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_meta(self, msg_id: str, meta: dict) -> None:
        atomic_write_json(self._meta_path(msg_id), meta)

    def _record_exists(self, msg_id: str) -> bool:
        return (self.inbox_dir / f"{msg_id}.json").exists() or (self.sent_dir / f"{msg_id}.json").exists()

    @staticmethod
    def _effective_expiry(record: dict, meta: dict) -> datetime | None:
        candidates = [_parse_iso(record.get("expires_at")), _parse_iso(meta.get("expires_at"))]
        candidates = [c for c in candidates if c is not None]
        return min(candidates) if candidates else None

    def _is_download_path(self, value: str | None) -> bool:
        if not value:
            return False
        try:
            path = Path(value).resolve()
            return path.is_relative_to(self.downloads_dir.resolve())
        except (OSError, ValueError):
            return False

    def _delete_download_file(self, record: dict) -> None:
        if record.get("kind") == "file" and self._is_download_path(record.get("path")):
            try:
                Path(record["path"]).unlink(missing_ok=True)
            except OSError:
                pass

    def set_message_meta(
        self,
        msg_id: str,
        *,
        pinned: bool | None = None,
        ttl_seconds: float | None = None,
        expires_at: str | None = None,
    ) -> dict:
        with self._lock:
            if not self._record_exists(msg_id):
                raise SchatError(f"unknown message {msg_id!r}")
            meta = self._load_meta(msg_id)
            if pinned is not None:
                meta["pinned"] = bool(pinned)
            if ttl_seconds is not None:
                meta["expires_at"] = (datetime.now(timezone.utc) + timedelta(seconds=float(ttl_seconds))).isoformat()
            if expires_at is not None:
                meta["expires_at"] = expires_at
            self._save_meta(msg_id, meta)
            return meta

    def delete_message(self, msg_id: str) -> bool:
        """Delete a local inbox/sent record (and downloaded file, if any)."""
        _safe_id(msg_id, what="msg_id")
        removed = False
        with self._lock:
            for directory in (self.inbox_dir, self.sent_dir):
                path = directory / f"{msg_id}.json"
                if path.exists():
                    try:
                        record = json.loads(path.read_text("utf-8"))
                    except (OSError, json.JSONDecodeError):
                        record = {}
                    # Only received downloads live in downloads/.  A sent-file
                    # record's path is the user's original source file and
                    # must never be deleted here.
                    if directory == self.inbox_dir:
                        self._delete_download_file(record)
                    path.unlink(missing_ok=True)
                    removed = True
            try:
                self._meta_path(msg_id).unlink(missing_ok=True)
            except OSError:
                pass
        return removed

    def purge_expired(self, now: datetime | None = None) -> list[str]:
        now = now or datetime.now(timezone.utc)
        removed: list[str] = []
        with self._lock:
            for directory in (self.inbox_dir, self.sent_dir):
                for path in list(directory.glob("*.json")):
                    try:
                        record = json.loads(path.read_text("utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    expires = self._effective_expiry(record, self._load_meta(path.stem))
                    if expires and expires <= now:
                        if directory == self.inbox_dir:
                            self._delete_download_file(record)
                        path.unlink(missing_ok=True)
                        removed.append(path.stem)
            for msg_id in removed:
                try:
                    self._meta_path(msg_id).unlink(missing_ok=True)
                except OSError:
                    pass
        return removed

    def search_history(self, query: str, peer_id: str | None = None) -> list[dict]:
        if not isinstance(query, str) or not query.strip():
            raise SchatError("search query must not be empty")
        needle = query.casefold()
        return [
            item
            for item in self.conversation(peer_id)
            if needle in str(item.get("text", "")).casefold()
            or needle in str(item.get("path") or "").casefold()
            or needle in str(item.get("filename") or "").casefold()
        ]

    def _read_state_path(self) -> Path:
        return self.root / "read_state.json"

    def _load_read_state(self) -> dict:
        path = self._read_state_path()
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text("utf-8"))
        except json.JSONDecodeError as exc:
            raise SchatError(f"corrupt read state {path}: {exc}") from exc

    def mark_peer_read(self, peer_id: str) -> None:
        with self._lock:
            state = self._load_read_state()
            state[peer_id] = _iso_now()
            atomic_write_json(self._read_state_path(), state)

    def unread_counts(self) -> dict[str, int]:
        with self._lock:
            state = self._load_read_state()
            counts: dict[str, int] = {}
            for record in self.list_inbox():
                sender = record.get("sender", "")
                last_seen = _parse_iso(state.get(sender))
                ts = _parse_iso(record.get("ts") or record.get("received_at"))
                if not last_seen or (ts and ts > last_seen):
                    counts[sender] = counts.get(sender, 0) + 1
            return counts

    def conversation(self, peer_id: str | None = None) -> list[dict]:
        """Merged sent+received history, oldest first.

        Each item is normalized to ``{ts, direction, peer_id, msg_id, kind,
        text, path}`` where direction is ``"in"`` or ``"out"`` relative to
        this token.  With ``peer_id`` given, only that relationship shows.
        """
        now = datetime.now(timezone.utc)

        def normalize(record: dict, direction: str, peer: str, ts: str) -> dict | None:
            msg_id = record.get("msg_id", "")
            meta = self._load_meta(msg_id) if msg_id else {}
            expires = self._effective_expiry(record, meta)
            if expires and expires <= now:
                return None
            return {
                "ts": ts,
                "direction": direction,
                "peer_id": peer,
                "msg_id": msg_id,
                "kind": record.get("kind", "text"),
                "text": record.get("text", ""),
                "path": record.get("path"),
                "filename": record.get("filename"),
                "pinned": bool(meta.get("pinned", False)),
                "expires_at": expires.isoformat() if expires else None,
            }

        items: list[dict] = []
        for record in self.list_inbox():
            sender = record.get("sender", "")
            if peer_id is not None and sender != peer_id:
                continue
            item = normalize(record, "in", sender, record.get("ts") or record.get("received_at", ""))
            if item:
                items.append(item)
        for path in sorted(self.sent_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if peer_id is not None and record.get("peer_id") != peer_id:
                continue
            item = normalize(record, "out", record.get("peer_id", ""), record.get("ts") or record.get("sent_at", ""))
            if item:
                items.append(item)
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
                "groups": self.list_groups(),
                "budget": self.pool_budget(),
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
