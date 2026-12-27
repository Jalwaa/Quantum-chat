"""WebSocket authentication helpers."""

from __future__ import annotations

from sqlalchemy.orm import sessionmaker, Session

from server.models import User
from server.services.auth_service import AuthService


def authenticate_client_sync(
    session_factory: sessionmaker[Session],
    auth_service: AuthService,
    user_id: str,
    nonce: bytes,
    signature: bytes,
) -> User:
    """Run synchronous DB lookup and ML-DSA-65 verification inside a short-lived session."""
    with session_factory() as db:
        return auth_service.verify_auth_response(db, user_id=user_id, nonce=nonce, signature=signature)
