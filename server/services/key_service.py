"""Atomic one-time KEM public key directory service."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from protocol.errors import ERR_KEY_CONSUMED_OR_MISSING, ProtocolError
from protocol.messages import build_bundle, build_identity
from server.models import OneTimeKey, User, utc_now


class KeyDirectoryError(ProtocolError):
    """Raised when a requested one-time key bundle cannot be served."""

    def __init__(self, message: str, code: str = ERR_KEY_CONSUMED_OR_MISSING) -> None:
        super().__init__(message, code=code)


@dataclass(frozen=True, slots=True)
class FetchedBundleResult:
    """Result of an atomic one-time key fetch."""

    bundle: dict[str, Any]
    remaining_keys: int


class KeyService:
    """Manages atomic consumption of one-time KEM public key bundles."""

    def fetch_and_consume_bundle(self, db: Session, target_user_id: str) -> FetchedBundleResult:
        """Atomically select, mark consumed, and return one unconsumed key bundle.

        Uses a single atomic ``UPDATE ... WHERE id = (SELECT ... LIMIT 1) RETURNING ...``
        statement so concurrent requesters can never receive the same one-time key.
        """
        try:
            user = db.scalar(select(User).where(User.user_id == target_user_id))
            if user is None:
                raise KeyDirectoryError(f"Unknown user '{target_user_id}'.")

            now = utc_now()
            row = db.execute(
                text(
                    """
                    UPDATE one_time_keys
                    SET consumed = 1, consumed_at = :consumed_at
                    WHERE id = (
                        SELECT id
                        FROM one_time_keys
                        WHERE user_id = :user_id AND consumed = 0
                        ORDER BY id ASC
                        LIMIT 1
                    )
                    RETURNING key_id, kem_name, kem_pk, kem_pk_signature
                    """
                ),
                {"user_id": target_user_id, "consumed_at": now},
            ).first()

            if row is None:
                db.rollback()
                raise KeyDirectoryError(
                    f"No unconsumed one-time keys available for '{target_user_id}'."
                )

            remaining = db.scalar(
                select(func.count(OneTimeKey.id)).where(
                    OneTimeKey.user_id == target_user_id,
                    OneTimeKey.consumed.is_(False),
                )
            )
            db.commit()

            bundle = build_bundle(
                user_id=target_user_id,
                dsa_pk=user.dsa_pk,
                key_id=row.key_id,
                kem_name=row.kem_name,
                kem_pk=bytes(row.kem_pk),
                signature=bytes(row.kem_pk_signature),
            )
            return FetchedBundleResult(bundle=bundle, remaining_keys=int(remaining or 0))
        except KeyDirectoryError:
            raise
        except Exception:
            db.rollback()
            raise

    def fetch_identity(self, db: Session, target_user_id: str) -> dict[str, Any]:
        """Return a user's public identity (``dsa_pk``) without consuming any one-time key."""
        user = db.scalar(select(User).where(User.user_id == target_user_id))
        if user is None:
            raise KeyDirectoryError(f"Unknown user '{target_user_id}'.")
        return build_identity(
            user_id=user.user_id,
            display_name=user.display_name,
            dsa_pk=bytes(user.dsa_pk),
        )
