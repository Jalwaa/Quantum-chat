"""Authenticated session encryption, replay protection, and rekey policy (SPEC Sections 11-13)."""

from __future__ import annotations

import os
import time
from typing import Any, Callable

from crypto.aead import aead_decrypt, aead_encrypt
from crypto.base import AuthenticationError
from protocol.encoding import build_data_aad
from protocol.errors import (
    ERR_AEAD_TAG_FAILED,
    ERR_MALFORMED_FRAME,
    ERR_REKEY_REQUIRED,
    ERR_SENDER_MISMATCH,
    ERR_SESSION_CLOSED,
    ReplayError,
    SessionError,
)
from protocol.messages import SESSION_ID_SIZE, build_data, validate_message

MAX_MESSAGES_PER_SESSION = 1000
MAX_SESSION_AGE_SECONDS = 3600.0


def wipe_bytearray(buf: bytearray) -> None:
    """Best-effort overwrite of mutable key material in memory."""
    for i in range(len(buf)):
        buf[i] = 0


class Session:
    """Holds directional keys, monotonic replay counters, and rekey state for one session."""

    def __init__(
        self,
        session_id: bytes,
        local_id: str,
        peer_id: str,
        role: str,
        send_key: bytes | bytearray,
        recv_key: bytes | bytearray,
        *,
        max_messages: int = MAX_MESSAGES_PER_SESSION,
        max_age_seconds: float = MAX_SESSION_AGE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if len(session_id) != SESSION_ID_SIZE:
            raise SessionError(f"session_id must be {SESSION_ID_SIZE} bytes.")
        if len(send_key) != 32 or len(recv_key) != 32:
            raise SessionError("Session directional keys must be 32 bytes each.")
        if role not in ("initiator", "responder"):
            raise SessionError("Session role must be 'initiator' or 'responder'.")

        self.session_id: bytes = bytes(session_id)
        self.local_id: str = local_id
        self.peer_id: str = peer_id
        self.role: str = role

        self._send_key: bytearray = bytearray(send_key)
        self._recv_key: bytearray = bytearray(recv_key)

        self.send_counter: int = 0
        self.last_accepted_counter: int = 0
        self.message_count: int = 0

        self._clock: Callable[[], float] = clock
        self.created_at: float = clock()
        self.max_messages: int = max_messages
        self.max_age_seconds: float = max_age_seconds
        self.closed: bool = False

    def needsRekey(self) -> bool:
        """Return ``True`` when the session reached 1,000 messages, 1 hour, or was closed."""
        if self.closed:
            return True
        if self.message_count >= self.max_messages:
            return True
        return (self._clock() - self.created_at) >= self.max_age_seconds

    def needs_rekey(self) -> bool:
        """Snake-case alias for :meth:`needsRekey`."""
        return self.needsRekey()

    def encrypt(self, plaintext: bytes, group_id: str | None = None) -> dict[str, Any]:
        """Encrypt ``plaintext`` into a ``DATA`` message with header fields bound as AAD."""
        if self.closed:
            raise SessionError("Cannot encrypt on a closed session.", code=ERR_SESSION_CLOSED)
        if self.needsRekey():
            raise SessionError(
                "Session exceeded rekey threshold; establish a new handshake before sending.",
                code=ERR_REKEY_REQUIRED,
            )
        if not isinstance(plaintext, (bytes, bytearray)):
            raise SessionError("Plaintext must be bytes.", code=ERR_MALFORMED_FRAME)

        next_counter = self.send_counter + 1
        nonce = os.urandom(12)
        aad = build_data_aad(
            msg_type="DATA",
            session_id=self.session_id,
            sender=self.local_id,
            receiver=self.peer_id,
            group_id=group_id,
            counter=next_counter,
        )
        ct_tag = aead_encrypt(bytes(self._send_key), nonce, bytes(plaintext), aad)

        self.send_counter = next_counter
        self.message_count += 1
        return build_data(
            session_id=self.session_id,
            sender=self.local_id,
            receiver=self.peer_id,
            group_id=group_id,
            counter=next_counter,
            nonce=nonce,
            ciphertext_tag=ct_tag,
        )

    def decrypt(self, msg: dict[str, Any], expected_group_id: str | None = None) -> bytes:
        """Verify metadata, replay counter, and AES-GCM tag on a ``DATA`` message."""
        if self.closed:
            raise SessionError("Cannot decrypt on a closed session.", code=ERR_SESSION_CLOSED)

        validated = validate_message(msg)
        if validated["type"] != "DATA":
            raise SessionError(
                f"Expected DATA message, got {validated['type']}.",
                code=ERR_MALFORMED_FRAME,
            )

        if validated["session_id"] != self.session_id:
            raise SessionError("Message session_id does not match active session.", code=ERR_AEAD_TAG_FAILED)

        if validated["sender"] != self.peer_id or validated["receiver"] != self.local_id:
            raise SessionError(
                "Message sender/receiver does not match session direction.",
                code=ERR_SENDER_MISMATCH,
            )

        if validated["group_id"] != expected_group_id:
            raise SessionError(
                "Message group_id does not match expected context.",
                code=ERR_AEAD_TAG_FAILED,
            )

        counter = validated["counter"]
        if counter <= self.last_accepted_counter:
            raise ReplayError(
                f"Rejected replay/out-of-order counter {counter} <= {self.last_accepted_counter}."
            )

        aad = build_data_aad(
            msg_type="DATA",
            session_id=validated["session_id"],
            sender=validated["sender"],
            receiver=validated["receiver"],
            group_id=validated["group_id"],
            counter=counter,
        )
        try:
            plaintext = aead_decrypt(
                bytes(self._recv_key),
                validated["nonce"],
                validated["ciphertext_tag"],
                aad,
            )
        except AuthenticationError as exc:
            raise SessionError("DATA authentication tag verification failed.", code=ERR_AEAD_TAG_FAILED) from exc

        # Advance replay window only after authenticated decryption succeeds.
        self.last_accepted_counter = counter
        self.message_count += 1
        return plaintext

    def close(self) -> None:
        """Overwrite directional session keys in memory and mark session closed."""
        wipe_bytearray(self._send_key)
        wipe_bytearray(self._recv_key)
        self.closed = True

