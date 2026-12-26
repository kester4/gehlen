"""External monotonic checkpoint anchor (anti-rollback).

The anchor lives *outside* the token directory (sibling file
``<token>.anchor.json`` next to the token's ``.schatkey`` master-key file),
so the common accident — restoring a token directory from an old backup or
sync copy — does not roll the anchor back with it.

For every pool the anchor records the maximum cursor ever observed, from
two independent sources:

* ``local`` — this token's own pool consumption (its out- and in-pools);
* ``witness`` — peer-witnessed checkpoints: when a peer burns segment *i*
  of the shared pool, its node returns the pool's checkpoint (cursor +
  hash-chain head) in the delivery ACK, and the sender records it here.

The file is integrity-protected with HMAC-SHA256 under the token master
key.  On token load, every pool's cursor is compared against
``max(local, witness)``; a smaller cursor means the directory was rolled
back and loading is refused (`RollbackDetectedError`) instead of risking
pad reuse.  Widening the maxima is always allowed; narrowing never is.

Residual limitation (documented in THREAT_MODEL.md): an attacker who
restores *both* the token directory and its sibling anchor+key files
defeats the local anchor — but the peer's own cursor still rejects reused
segments, and a hardware monotonic counter is the production-grade fix.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from .errors import RollbackDetectedError
from .pool import atomic_write_json


def _canonical(entries: dict) -> bytes:
    return json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")


class AnchorStore:
    def __init__(self, path: Path, mac_key: bytes):
        self.path = Path(path)
        self._key = mac_key
        self.entries: dict = {"local": {}, "witness": {}}
        if self.path.exists():
            raw = json.loads(self.path.read_text("utf-8"))
            stored_mac = raw.pop("mac", None)
            if stored_mac is None or not hmac.compare_digest(
                stored_mac, self._mac(raw["entries"])
            ):
                raise RollbackDetectedError(
                    f"anchor {self.path} failed MAC verification (tampered or rolled back)"
                )
            self.entries = raw["entries"]

    def _mac(self, entries: dict) -> str:
        return hmac.new(self._key, _canonical(entries), hashlib.sha256).hexdigest()

    def save(self) -> None:
        payload = {"entries": self.entries, "mac": self._mac(self.entries)}
        atomic_write_json(self.path, payload)

    # -- recording ---------------------------------------------------------

    def record_local(self, pool_id: str, cursor: int, head: str, fingerprint: str) -> None:
        current = self.entries["local"].get(pool_id)
        if current is not None:
            if current["fingerprint"] != fingerprint:
                raise RollbackDetectedError(f"anchor fingerprint mismatch for pool {pool_id}")
            if cursor < current["cursor"]:
                raise RollbackDetectedError(
                    f"local cursor for pool {pool_id} moved backwards: {current['cursor']} -> {cursor}"
                )
        self.entries["local"][pool_id] = {
            "cursor": cursor, "head": head, "fingerprint": fingerprint,
        }

    def record_witness(self, pool_id: str, cursor: int, head: str) -> None:
        current = self.entries["witness"].get(pool_id)
        if current is None or cursor > current["cursor"]:
            self.entries["witness"][pool_id] = {"cursor": cursor, "head": head}

    # -- checking ------------------------------------------------------------

    def maxima(self, pool_id: str) -> int:
        seen = [
            section[pool_id]["cursor"]
            for section in (self.entries["local"], self.entries["witness"])
            if pool_id in section
        ]
        return max(seen, default=0)

    def check_pool(self, pool) -> None:
        """Refuse a pool whose cursor is behind the anchored maximum."""
        anchored = self.maxima(pool.pool_id)
        if pool.cursor_blocks < anchored:
            raise RollbackDetectedError(
                f"pool {pool.pool_id} cursor {pool.cursor_blocks} is behind "
                f"anchored maximum {anchored}: token directory appears rolled back; "
                "refusing to load (pad reuse risk). Restore the anchor and key "
                "matching this directory, or start a fresh ceremony."
            )
        local = self.entries["local"].get(pool.pool_id)
        if local is not None and local["fingerprint"] != pool.fingerprint:
            raise RollbackDetectedError(
                f"pool {pool.pool_id} fingerprint mismatch against anchor"
            )
