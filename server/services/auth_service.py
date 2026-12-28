"""Challenge-response authentication service using ML-DSA-65."""

from __future__ import annotations

import logging
import secrets
from sqlalchemy import select
from sqlalchemy.orm import Session

from crypto.base import CryptoError
from crypto.signatures.base import Signature
from crypto.signatures.ed25519 import Ed25519
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_AUTH_FAILED, ProtocolError
from server.config import AUTH_DOMAIN_SEPARATOR
from server.models import User

logger = logging.getLogger(__name__)


class AuthenticationError(ProtocolError):
    """Raised when WebSocket challenge-response authentication fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=ERR_AUTH_FAILED)


class AuthService:
    """Handles challenge generation and ML-DSA-65 signature verification."""

    def __init__(
        self,
        sig_provider: Signature | None = None,
        nonce_bytes: int = 32,
        *,
        allow_benchmark_algorithms: bool = False,
    ) -> None:
        if nonce_bytes < 16:
            raise ValueError("nonce_bytes must be at least 16.")
        self._sig = sig_provider or MLDSA65()
        self._nonce_bytes = nonce_bytes
        self._allow_benchmark_algorithms = allow_benchmark_algorithms
        self._ed25519 = Ed25519() if allow_benchmark_algorithms else None

    def generate_challenge(self) -> bytes:
        """Generate a fresh cryptographically secure random nonce."""
        return secrets.token_bytes(self._nonce_bytes)

    @staticmethod
    def build_auth_payload(nonce: bytes) -> bytes:
        """Construct the canonical authentication message ``nonce || 'QuantumChat-auth'``."""
        return nonce + AUTH_DOMAIN_SEPARATOR

    def verify_auth_response(
        self,
        db: Session,
        user_id: str,
        nonce: bytes,
        signature: bytes,
    ) -> User:
        """Verify ``AUTH_RESPONSE`` against the registered user's ML-DSA-65 public key.

        Raises :class:`AuthenticationError` if the user is unknown or the signature
        is invalid. Never logs signatures or key material.
        """
        user = db.scalar(select(User).where(User.user_id == user_id))
        if user is None:
            logger.info("Authentication rejected: unknown user_id=%r", user_id)
            raise AuthenticationError("Authentication failed.")

        payload = self.build_auth_payload(nonce)
        verifier: Signature = self._sig
        if (
            self._ed25519 is not None
            and len(user.dsa_pk) == self._ed25519.public_key_length
        ):
            verifier = self._ed25519

        try:
            valid = verifier.verify(user.dsa_pk, payload, signature)
        except CryptoError as exc:
            logger.warning("Authentication verification error for user_id=%r", user_id)
            raise AuthenticationError("Authentication failed.") from exc

        if not valid:
            logger.info("Authentication rejected: invalid signature for user_id=%r", user_id)
            raise AuthenticationError("Authentication failed.")

        return user
