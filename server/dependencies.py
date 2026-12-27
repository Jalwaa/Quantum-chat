"""FastAPI dependency helpers for accessing server state."""

from __future__ import annotations

from collections.abc import Generator

from fastapi import Request
from sqlalchemy.orm import Session


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session from ``app.state.session_factory``."""
    session_factory = request.app.state.session_factory
    with session_factory() as session:
        yield session
