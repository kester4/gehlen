"""Windows DPAPI key sealing (CryptProtectData / CryptUnprotectData).

The token master key is sealed with DPAPI when available, so the sibling
``.schatkey`` file only contains a blob that the same Windows user on the
same machine can unseal.  Copying a token directory (or its key file) to
another machine/account yields an unusable blob instead of key material.

On non-Windows platforms DPAPI is unavailable and callers fall back to a
raw key file protected by filesystem permissions (see token.py).
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

from .errors import SchatError

if sys.platform.startswith("win"):
    _crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    _kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
else:  # pragma: no cover - exercised on Windows
    _crypt32 = None
    _kernel32 = None

_DESCRIPTION = "schat token master key"


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi_available() -> bool:
    return _crypt32 is not None


def _make_blob(data: bytes) -> tuple[_DataBlob, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    return blob, buf


def _free(blob: _DataBlob) -> None:
    if blob.pbData:
        _kernel32.LocalFree(blob.pbData)
        blob.pbData = None


def protect_bytes(data: bytes) -> bytes:
    """Seal ``data`` with DPAPI (current user + machine)."""
    if not dpapi_available():
        raise SchatError("DPAPI is only available on Windows")
    src, _keep = _make_blob(data)
    out = _DataBlob()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(src), _DESCRIPTION, None, None, None, 0, ctypes.byref(out)
    )
    if not ok:
        raise SchatError(f"CryptProtectData failed (GetLastError={ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _free(out)


def unprotect_bytes(blob_bytes: bytes) -> bytes:
    """Unseal a DPAPI blob.  Raises SchatError on a foreign/tampered blob."""
    if not dpapi_available():
        raise SchatError("DPAPI is only available on Windows")
    src, _keep = _make_blob(blob_bytes)
    out = _DataBlob()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out)
    )
    if not ok:
        raise SchatError(
            "CryptUnprotectData failed: key blob belongs to another "
            f"user/machine or is corrupt (GetLastError={ctypes.get_last_error()})"
        )
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _free(out)
