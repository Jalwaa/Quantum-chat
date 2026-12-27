"""User registration and signed KEM prekey validation service."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from crypto.base import CryptoError
from crypto.kem.mlkem import MLKEMProvider, SUPPORTED_MLKEM_ALGORITHMS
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
    """Validates ML-DSA-65 identity keys, prekey signatures, and persists them atomically."""

    def __init__(self, sig_provider: MLDSA65 | None = None) -> None:
        self._sig = sig_provider or MLDSA65()
        self._kem_providers: dict[str, MLKEMProvider] = {
            name: MLKEMProvider(name) for name in SUPPORTED_MLKEM_ALGORITHMS
        }

    def _validate_dsa_pk(self, dsa_pk: bytes) -> bytes:
        try:
            return self._sig.export_public_key(dsa_pk)
        except CryptoError as exc:
            raise RegistrationError(
                "Malformed ML-DSA-65 public key.",
                code=ERR_MALFORMED_FRAME,
            ) from exc

    def _validate_prekeys(self, dsa_pk: bytes, prekeys: list[dict[str, Any]]) -> None:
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
            if len(kem_pk) != provider.public_key_length:
                raise RegistrationError(
                    f"Malformed {kem_name} public key length: expected {provider.public_key_length}, got {len(kem_pk)}.",
                    code=ERR_MALFORMED_FRAME,
                )

            try:
                sig_valid = self._sig.verify(dsa_pk, kem_pk, entry["signature"])
            except CryptoError as exc:
                raise RegistrationError(
                    f"Signature verification error for key_id '{key_id}'.",
                    code=ERR_INVALID_SIGNATURE,
                ) from exc

            if not sig_valid:
                raise RegistrationError(
                    f"Invalid ML-DSA-65 signature on prekey '{key_id}'.",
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
        dsa_pk: bytes = self._validate_dsa_pk(msg["dsa_pk"])
        prekeys: list[dict[str, Any]] = msg["prekeys"]

        if authenticated_user_id is not None and authenticated_user_id != user_id:
            raise RegistrationError(
                "Authenticated user cannot register or replenish keys for another user_id.",
                code=ERR_SENDER_MISMATCH,
            )

        self._validate_prekeys(dsa_pk, prekeys)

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
