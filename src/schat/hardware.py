"""Hardware-backed counter/pool-storage interface.

The file/registry counters already protect against directory rollback on
software platforms.  A secure element (TPM, smart card, YubiKey-class
device) can provide the same monotonic maxima outside the host filesystem
and, in a future implementation, perform XOR internally so pool bytes never
leave the device.

This module is intentionally an interface plus detection helper, not a
vendor binding: no third-party dependency is introduced.  ``Token`` already
accepts any counter object with ``get``/``advance``/``close``.
"""

from __future__ import annotations

import shutil
from typing import Protocol, runtime_checkable


@runtime_checkable
class HardwareCounter(Protocol):
    """Monotonic counter backed by a secure element."""

    def get(self, pool_id: str) -> int: ...
    def advance(self, pool_id: str, cursor: int, head: str = "", fingerprint: str = "") -> None: ...
    def close(self) -> None: ...


def detect_hardware_counter() -> str | None:
    """Return a short label for a detected hardware counter backend.

    Detection is deliberately conservative: it only reports the presence of
    a plausible backend binary/device path.  It does not open or trust the
    device; callers should still verify a counter's MAC before relying on it.
    """
    if shutil.which("tpm2_getcap") or shutil.which("tpm2_createprimary"):
        return "tpm2"
    if shutil.which("ykman"):
        return "yubikey"
    return None
