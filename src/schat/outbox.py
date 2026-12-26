"""Persistent outbox for text messages that failed immediate delivery.

The queue stores plaintext locally (the same trust boundary as the sent
history) and retries by encrypting a *fresh* envelope on each attempt: a
failed attempt may already have burned a pool segment, and reusing an old
envelope would be a replay.  Delivery is therefore at-least-once from the
sender's perspective; the receiver burns gaps caused by lost segments.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .errors import SchatError
from .pool import atomic_write_json


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _item_path(token, item_id: str) -> Path:
    if not item_id or "/" in item_id or "\\" in item_id or item_id in (".", ".."):
        raise SchatError(f"unsafe outbox id: {item_id!r}")
    return token.outbox_dir / f"{item_id}.json"


def enqueue_text(token, peer_id: str, text: str, *, ttl_seconds: float | None = None) -> dict:
    if peer_id not in token.peers:
        raise SchatError(f"unknown peer {peer_id}")
    item = {
        "id": uuid.uuid4().hex,
        "peer_id": peer_id,
        "text": text,
        "ttl_seconds": ttl_seconds,
        "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=float(ttl_seconds))).isoformat() if ttl_seconds is not None else None,
        "status": "queued",
        "attempts": 0,
        "msg_id": None,
        "error": None,
        "created_at": _now_iso(),
        "updated_at": _now_iso(),
    }
    atomic_write_json(_item_path(token, item["id"]), item)
    return item


def enqueue_group_text(token, text: str, *, group: str | None = None, ttl_seconds: float | None = None) -> list[dict]:
    entries = token.group_members(group) if group else token.group_peers()
    return [enqueue_text(token, entry["peer_id"], text, ttl_seconds=ttl_seconds) for entry in entries]


def list_outbox(token, *, status: str | None = None) -> list[dict]:
    items: list[dict] = []
    for path in sorted(token.outbox_dir.glob("*.json")):
        try:
            item = json.loads(path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if status and item.get("status") != status:
            continue
        items.append(item)
    items.sort(key=lambda i: i.get("created_at", ""))
    return items


_FLUSH_LOCK = threading.Lock()


def _save(token, item: dict) -> None:
    item["updated_at"] = _now_iso()
    atomic_write_json(_item_path(token, item["id"]), item)


def flush_outbox(token, *, socks: str | None = None, address: str | None = None) -> dict[str, dict]:
    """Attempt every queued/failed item once.  Returns {item_id: item}."""
    from .node import send_text_to_peer

    with _FLUSH_LOCK:
        return _flush_outbox_locked(token, socks=socks, address=address)


def _flush_outbox_locked(token, *, socks: str | None = None, address: str | None = None) -> dict[str, dict]:
    from .node import send_text_to_peer

    results: dict[str, dict] = {}
    pending = (
        list_outbox(token, status="queued")
        + list_outbox(token, status="failed")
        + list_outbox(token, status="sending")
    )
    for item in pending:
        remaining_ttl = item.get("ttl_seconds")
        if item.get("expires_at"):
            try:
                remaining_ttl = (datetime.fromisoformat(item["expires_at"]) - datetime.now(timezone.utc)).total_seconds()
            except ValueError:
                remaining_ttl = item.get("ttl_seconds")
            if remaining_ttl is not None and remaining_ttl <= 0:
                item["status"] = "failed"
                item["error"] = "queued message expired before delivery"
                _save(token, item)
                results[item["id"]] = item
                continue
        item["status"] = "sending"
        item["attempts"] = int(item.get("attempts", 0)) + 1
        _save(token, item)
        try:
            msg_id = send_text_to_peer(
                token,
                item["peer_id"],
                item["text"],
                address=address,
                socks=socks,
                ttl_seconds=remaining_ttl,
            )
        except Exception as exc:  # noqa: BLE001 - recorded, not fatal
            item["status"] = "failed"
            item["error"] = str(exc)
            _save(token, item)
        else:
            item["status"] = "acked"
            item["msg_id"] = msg_id
            item["error"] = None
            _save(token, item)
            try:
                token.save_sent_message(
                    item["peer_id"],
                    msg_id,
                    item["text"].encode("utf-8"),
                    expires_at=item.get("expires_at"),
                )
            except Exception:
                pass  # delivery already acked; history write must not abort the queue
        results[item["id"]] = item
    return results


def retry_failed(token, *, socks: str | None = None, address: str | None = None) -> dict[str, dict]:
    """Reset failed items to queued and flush.  Convenience wrapper."""
    for item in list_outbox(token, status="failed"):
        item["status"] = "queued"
        _save(token, item)
    return flush_outbox(token, socks=socks, address=address)


def delete_outbox_item(token, item_id: str) -> bool:
    try:
        _item_path(token, item_id).unlink(missing_ok=True)
    except OSError:
        return False
    return True
