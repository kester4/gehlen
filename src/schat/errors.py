"""Exception types used across schat."""

from __future__ import annotations


class SchatError(Exception):
    """Base class for all schat errors."""


class PoolExhaustedError(SchatError):
    """A one-time pad pool has no unused segments left."""


class ReplayError(SchatError):
    """An envelope reuses an already consumed segment (or an old index)."""


class AuthenticationError(SchatError):
    """One-time MAC verification failed."""


class ProtocolError(SchatError):
    """Malformed envelope, frame, or handshake message."""


class CeremonyAbort(SchatError):
    """A key ceremony was aborted (e.g. SAS confirmation mismatch)."""


class PeerNotFoundError(SchatError):
    """The requested peer is not registered on this token."""


class RollbackDetectedError(SchatError):
    """Pool cursors moved backwards relative to the external anchor.

    Raised when a token directory was restored from an older copy (or the
    anchor was tampered with).  Loading such a token would risk one-time
    pad reuse, so it is refused outright.
    """
