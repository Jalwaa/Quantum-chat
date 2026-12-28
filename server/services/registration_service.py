"""User registration and signed KEM prekey validation service."""

from __future__ import annotations

import logging
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from crypto.base import CryptoError, KEM
from crypto.kem.ecdh_kem import ECDHKEM, SUPPORTED_ECDH_ALGORITHMS
from crypto.kem.mlkem import MLKEMProvider, SUPPORTED_MLKEM_ALGORITHMS
from crypto.kem.rsa_kem import RSAKEM, SUPPORTED_RSA_ALGORITHMS
from crypto.signatures.base import Signature
from crypto.signatures.ed25519 import Ed25519
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_INVALID_SIGNATURE,
    ERR_MALFORMED_FRAME,
    ERR_SENDER_MISMATCH,
    ProtocolError,
)
from server.models import OneTimeKey, User

logger = logging.getLogger(__name__)


class RegistrationError(ProtocolError):
    """Raised when user registration or prekey replenishment fails validation."""


class RegistrationService:
    """Validates identity keys, prekey signatures, and persists them atomically."""

    def __init__(
        self,
        sig_provider: Signature | None = None,
        *,
        allow_benchmark_algorithms: bool = False,
    ) -> None:
        self._sig = sig_provider or MLDSA65()
        self._allow_benchmark_algorithms = allow_benchmark_algorithms
        self._ed25519 = Ed25519() if allow_benchmark_algorithms else None
        self._kem_providers: dict[str, KEM] = {
            name: MLKEMProvider(name) for name in SUPPORTED_MLKEM_ALGORITHMS
        }
        if allow_benchmark_algorithms:
            for name in SUPPORTED_RSA_ALGORITHMS:
                self._kem_providers[name] = RSAKEM(name)
            for name in SUPPORTED_ECDH_ALGORITHMS:
                self._kem_providers[name] = ECDHKEM(name)

    def _select_verifier(self, dsa_pk: bytes) -> Signature:
        if (
            self._ed25519 is not None
            and len(dsa_pk) == self._ed25519.public_key_length
        ):
            return self._ed25519
        return self._sig

    def _validate_dsa_pk(self, dsa_pk: bytes) -> tuple[bytes, Signature]:
        verifier = self._select_verifier(dsa_pk)
        try:
            return verifier.export_public_key(dsa_pk), verifier
        except CryptoError as exc:
            raise RegistrationError(
                f"Malformed {verifier.name} public key.",
                code=ERR_MALFORMED_FRAME,
            ) from exc

    def _validate_prekey_public_key(self, provider: KEM, kem_pk: bytes) -> None:
        if isinstance(provider, RSAKEM):
            try:
                loaded = serialization.load_der_public_key(bytes(kem_pk))
            except Exception as exc:
                raise RegistrationError(
                    f"Malformed {provider.name} DER public key.",
                    code=ERR_MALFORMED_FRAME,
                ) from exc
            if not isinstance(loaded, rsa.RSAPublicKey) or loaded.key_size != provider.key_size:
                raise RegistrationError(
                    f"Malformed {provider.name} public key ({provider.key_size} bits expected).",
                    code=ERR_MALFORMED_FRAME,
                )
            return

        expected_len = getattr(provider, "public_key_length")
        if len(kem_pk) != expected_len:
            raise RegistrationError(
                f"Malformed {provider.name} public key length: expected {expected_len}, got {len(kem_pk)}.",
                code=ERR_MALFORMED_FRAME,
            )

    def _validate_prekeys(
        self,
        dsa_pk: bytes,
        verifier: Signature,
        prekeys: list[dict[str, Any]],
    ) -> None:
        if not prekeys:
            raise RegistrationError(
                "At least one signed KEM prekey bundle is required.",
                code=ERR_MALFORMED_FRAME,
            )

        seen_key_ids: set[str] = set()
        for entry in prekeys:
            key_id = entry["key_id"]
            if key_id in seen_key_ids:
                raise RegistrationError(
                    f"Duplicate key_id '{key_id}' in registration payload.",
                    code=ERR_MALFORMED_FRAME,
                )
            seen_key_ids.add(key_id)

            kem_name = entry["kem_name"]
            provider = self._kem_providers.get(kem_name)
            if provider is None:
                raise RegistrationError(
                    f"Unsupported KEM algorithm '{kem_name}'.",
                    code=ERR_MALFORMED_FRAME,
                )

            kem_pk = entry["kem_pk"]
            self._validate_prekey_public_key(provider, kem_pk)

            try:
                sig_valid = verifier.verify(dsa_pk, kem_pk, entry["signature"])
            except CryptoError as exc:
                raise RegistrationError(
                    f"Signature verification error for key_id '{key_id}'.",
                    code=ERR_INVALID_SIGNATURE,
                ) from exc

            if not sig_valid:
                raise RegistrationError(
                    f"Invalid {verifier.name} signature on prekey '{key_id}'.",
                    code=ERR_INVALID_SIGNATURE,
                )

    def register_or_replenish(
        self,
        db: Session,
        msg: dict[str, Any],
        *,
        authenticated_user_id: str | None = None,
    ) -> int:
        """Register a new user or replenish prekeys for an authenticated user.

        Returns the number of prekeys stored in this operation.
        All database changes execute in a single transaction and roll back on any error.
        """
        user_id: str = msg["user_id"]
        display_name: str = msg["display_name"]
        dsa_pk, verifier = self._validate_dsa_pk(msg["dsa_pk"])
        prekeys: list[dict[str, Any]] = msg["prekeys"]

        if authenticated_user_id is not None and authenticated_user_id != user_id:
            raise RegistrationError(
                "Authenticated user cannot register or replenish keys for another user_id.",
                code=ERR_SENDER_MISMATCH,
            )

        self._validate_prekeys(dsa_pk, verifier, prekeys)

        try:
            existing_user = db.scalar(select(User).where(User.user_id == user_id))
            if existing_user is None:
                user = User(
                    user_id=user_id,
                    display_name=display_name,
                    dsa_pk=dsa_pk,
                )
                db.add(user)
                db.flush()
            else:
                if existing_user.dsa_pk != dsa_pk:
                    raise RegistrationError(
                        "Identity public key does not match existing registered user.",
                        code=ERR_INVALID_SIGNATURE,
                    )
                if authenticated_user_id is None:
                    raise RegistrationError(
                        f"User '{user_id}' is already registered.",
                        code=ERR_MALFORMED_FRAME,
                    )

            submitted_ids = [entry["key_id"] for entry in prekeys]
            existing_key_id = db.scalar(
                select(OneTimeKey.key_id).where(
                    OneTimeKey.user_id == user_id,
                    OneTimeKey.key_id.in_(submitted_ids),
                )
            )
            if existing_key_id is not None:
                raise RegistrationError(
                    f"Duplicate key_id '{existing_key_id}' already exists for user '{user_id}'.",
                    code=ERR_MALFORMED_FRAME,
                )

            for entry in prekeys:
                db.add(
                    OneTimeKey(
                        user_id=user_id,
                        key_id=entry["key_id"],
                        kem_name=entry["kem_name"],
                        kem_pk=entry["kem_pk"],
                        kem_pk_signature=entry["signature"],
                        consumed=False,
                    )
                )

            db.commit()
            logger.info("Stored %d prekey(s) for user_id=%r", len(prekeys), user_id)
            return len(prekeys)
        except RegistrationError:
            db.rollback()
            raise
        except IntegrityError as exc:
            db.rollback()
            raise RegistrationError(
                "Registration failed due to conflicting user or key identifier.",
                code=ERR_MALFORMED_FRAME,
            ) from exc
        except Exception:
            db.rollback()
            raise
