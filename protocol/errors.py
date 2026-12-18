"""Protocol-level error codes and exception classes (SPEC Section 15)."""

from __future__ import annotations

ERR_AUTH_FAILED = "ERR_AUTH_FAILED"
ERR_INVALID_SIGNATURE = "ERR_INVALID_SIGNATURE"
ERR_TIMESTAMP_OUT_OF_RANGE = "ERR_TIMESTAMP_OUT_OF_RANGE"
ERR_KEY_CONSUMED_OR_MISSING = "ERR_KEY_CONSUMED_OR_MISSING"
ERR_SENDER_MISMATCH = "ERR_SENDER_MISMATCH"
ERR_REPLAY_DETECTED = "ERR_REPLAY_DETECTED"
ERR_AEAD_TAG_FAILED = "ERR_AEAD_TAG_FAILED"
ERR_REKEY_REQUIRED = "ERR_REKEY_REQUIRED"
ERR_UNAUTHORIZED_GROUP_OP = "ERR_UNAUTHORIZED_GROUP_OP"

# Additional local/framing error codes for protocol validation
ERR_MALFORMED_FRAME = "ERR_MALFORMED_FRAME"
ERR_FRAME_TOO_LARGE = "ERR_FRAME_TOO_LARGE"
ERR_KEY_PINNING_VIOLATION = "ERR_KEY_PINNING_VIOLATION"
ERR_SESSION_CLOSED = "ERR_SESSION_CLOSED"


class ProtocolError(Exception):
    """Base exception for QuantumChat protocol-layer failures."""

    def __init__(self, message: str, code: str = ERR_MALFORMED_FRAME) -> None:
        super().__init__(message)
        self.code = code


class FramingError(ProtocolError):
    """Raised when CBOR serialization, deserialization, or frame validation fails."""


class HandshakeError(ProtocolError):
    """Raised when authenticated key exchange validation or confirmation fails."""


class SessionError(ProtocolError):
    """Raised on session state, counter, rekey, or decryption failures."""


class ReplayError(SessionError):
    """Raised when a replayed or out-of-order counter <= last accepted is detected."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=ERR_REPLAY_DETECTED)


class KeyStoreError(ProtocolError):
    """Raised on key store decryption, missing key, or TOFU pinning violations."""

