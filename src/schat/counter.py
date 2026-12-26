"""Pluggable external monotonic counters for pool checkpoints.

A counter anchors per-pool cursor maxima *outside* the token files, so
restoring token-directory copies (even together with the sibling anchor
and key files) cannot quietly move a pool's cursor backwards:

* `RegistryCounter` (Windows) stores MAC-protected maxima in
  ``HKCU\\Software\\schat\\counters\\<namespace>`` — OS-backed, survives
  file restores, bound to the user profile.
* `FileCounter` (POSIX) stores the same MAC-protected maxima in
  ``$XDG_DATA_HOME/schat/counters/<namespace>.json``.
* `InMemoryCounter` is the pluggable stand-in for a hardware token /
  secure element counter in tests and embedded deployments: the caller
  keeps the instance alive outside any token file.
* `NullCounter` disables the external check (non-Windows fallback relies
  on the file anchor alone — see anchor.py).

All implementations share one interface: ``get(pool_id) -> int`` and
``advance(pool_id, cursor, head, fingerprint)`` which only ever moves
forward and raises `RollbackDetectedError` on a backwards step.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

from .errors import RollbackDetectedError, SchatError


def counter_namespace(device_id: str) -> str:
    return hashlib.sha256(device_id.encode("utf-8")).hexdigest()[:32]


def _entry_mac(mac_key: bytes, namespace: str, pool_id: str, body: dict) -> str:
    canonical = json.dumps(
        {"ns": namespace, "pool": pool_id, **body}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hmac.new(mac_key, canonical, hashlib.sha256).hexdigest()


class NullCounter:
    def get(self, pool_id: str) -> int:
        return 0

    def advance(self, pool_id: str, cursor: int, head: str = "", fingerprint: str = "") -> None:
        return None

    def close(self) -> None:
        return None


class InMemoryCounter:
    """Monotonic maxima held by the caller (hardware-counter stand-in)."""

    def __init__(self):
        self._maxima: dict[str, dict] = {}

    def get(self, pool_id: str) -> int:
        entry = self._maxima.get(pool_id)
        return int(entry["cursor"]) if entry else 0

    def advance(self, pool_id: str, cursor: int, head: str = "", fingerprint: str = "") -> None:
        current = self._maxima.get(pool_id)
        if current is not None:
            if cursor < current["cursor"]:
                raise RollbackDetectedError(
                    f"counter for pool {pool_id} moved backwards: {current['cursor']} -> {cursor}"
                )
            if fingerprint and current.get("fingerprint") not in ("", fingerprint):
                raise RollbackDetectedError(f"counter fingerprint mismatch for pool {pool_id}")
        self._maxima[pool_id] = {
            "cursor": cursor, "head": head, "fingerprint": fingerprint or (current or {}).get("fingerprint", ""),
        }

    def close(self) -> None:
        return None


class RegistryCounter:
    """Windows-registry-backed monotonic counter (HKCU, per token namespace)."""

    def __init__(self, namespace: str, mac_key: bytes):
        if not sys.platform.startswith("win"):
            raise SchatError("RegistryCounter requires Windows")
        import winreg

        self._winreg = winreg
        self.namespace = namespace
        self._mac_key = mac_key
        self._subkey = rf"Software\schat\counters\{namespace}"
        self._key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self._subkey, 0, winreg.KEY_ALL_ACCESS)

    # -- helpers -----------------------------------------------------------

    def _read_entry(self, pool_id: str) -> dict | None:
        try:
            raw, _kind = self._winreg.QueryValueEx(self._key, pool_id)
        except FileNotFoundError:
            return None
        entry = json.loads(bytes(raw).decode("utf-8"))
        mac = entry.pop("mac", None)
        if mac is None or not hmac.compare_digest(
            mac, _entry_mac(self._mac_key, self.namespace, pool_id, entry)
        ):
            raise RollbackDetectedError(f"registry counter entry for pool {pool_id} failed MAC verification")
        return entry

    # -- interface -----------------------------------------------------------

    def get(self, pool_id: str) -> int:
        entry = self._read_entry(pool_id)
        return int(entry["cursor"]) if entry else 0

    def get_entry(self, pool_id: str) -> dict | None:
        return self._read_entry(pool_id)

    def advance(self, pool_id: str, cursor: int, head: str = "", fingerprint: str = "") -> None:
        current = self._read_entry(pool_id)
        if current is not None:
            if cursor < current["cursor"]:
                raise RollbackDetectedError(
                    f"registry counter for pool {pool_id} moved backwards: "
                    f"{current['cursor']} -> {cursor} (external anchor refuses)"
                )
            if fingerprint and current.get("fingerprint") not in ("", fingerprint):
                raise RollbackDetectedError(f"registry counter fingerprint mismatch for pool {pool_id}")
            if cursor == current["cursor"] and not fingerprint:
                fingerprint = current.get("fingerprint", "")
        body = {"cursor": int(cursor), "head": head, "fingerprint": fingerprint}
        blob = json.dumps(
            {**body, "mac": _entry_mac(self._mac_key, self.namespace, pool_id, body)},
            sort_keys=True,
        ).encode("utf-8")
        self._winreg.SetValueEx(self._key, pool_id, 0, self._winreg.REG_BINARY, blob)

    def delete(self) -> None:
        """Remove this namespace's whole counter key (test cleanup / retire)."""
        self.close()
        winreg = self._winreg
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, f"Software\\schat\\counters\\{self.namespace}")
        except FileNotFoundError:
            pass
        # Prune empty parent keys if possible (best effort).
        for sub in (r"Software\schat\counters", r"Software\schat"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                break

    def close(self) -> None:
        if getattr(self, "_key", None) is not None:
            self._winreg.CloseKey(self._key)
            self._key = None


class FileCounter:
    """POSIX external counter: MAC-protected JSON in the XDG data dir.

    Lives at ``$XDG_DATA_HOME/schat/counters/<namespace>.json`` (default
    ``~/.local/share/schat/counters/…``) — outside the token directory,
    so token-dir backups/syncs do not carry it.  Writes are atomic
    (tmp + replace + fsync file and directory).  Same-user deletion is
    the documented residual, identical in spirit to the registry variant.
    """

    def __init__(self, namespace: str, mac_key: bytes, path: Path | None = None):
        self.namespace = namespace
        self._mac_key = mac_key
        if path is None:
            xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
            path = Path(xdg) / "schat" / "counters" / f"{namespace}.json"
        self.path = Path(path)
        self._entries: dict = {}
        if self.path.exists():
            raw = json.loads(self.path.read_text("utf-8"))
            mac = raw.pop("mac", None)
            if mac is None or not hmac.compare_digest(
                mac, _entry_mac(mac_key, namespace, "*", raw.get("entries", {}))
            ):
                raise RollbackDetectedError(f"file counter {self.path} failed MAC verification")
            self._entries = raw.get("entries", {})

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        payload = {
            "entries": self._entries,
            "mac": _entry_mac(self._mac_key, self.namespace, "*", self._entries),
        }
        tmp = self.path.with_suffix(".json.tmp")
        with open(tmp, "wb") as fh:
            fh.write(json.dumps(payload, sort_keys=True).encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        try:
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

    def get(self, pool_id: str) -> int:
        entry = self._entries.get(pool_id)
        return int(entry["cursor"]) if entry else 0

    def get_entry(self, pool_id: str) -> dict | None:
        return self._entries.get(pool_id)

    def advance(self, pool_id: str, cursor: int, head: str = "", fingerprint: str = "") -> None:
        current = self._entries.get(pool_id)
        if current is not None:
            if cursor < current["cursor"]:
                raise RollbackDetectedError(
                    f"file counter for pool {pool_id} moved backwards: {current['cursor']} -> {cursor}"
                )
            if fingerprint and current.get("fingerprint") not in ("", fingerprint):
                raise RollbackDetectedError(f"file counter fingerprint mismatch for pool {pool_id}")
            if cursor == current["cursor"] and not fingerprint:
                fingerprint = current.get("fingerprint", "")
        self._entries[pool_id] = {"cursor": int(cursor), "head": head, "fingerprint": fingerprint}
        self._save()

    def delete(self) -> None:
        self.path.unlink(missing_ok=True)

    def close(self) -> None:
        return None


def default_counter(device_id: str, mac_key: bytes):
    """Windows: registry-backed.  POSIX: XDG file counter.  Either way the
    maxima live outside the token directory."""
    namespace = counter_namespace(device_id)
    if sys.platform.startswith("win"):
        try:
            return RegistryCounter(namespace, mac_key)
        except RollbackDetectedError:
            raise
        except Exception:
            return NullCounter()
    try:
        return FileCounter(namespace, mac_key)
    except RollbackDetectedError:
        # A tampered counter file must refuse the token, not silently
        # disable the anti-rollback check.
        raise
    except Exception:
        return NullCounter()
