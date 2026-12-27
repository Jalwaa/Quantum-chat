"""Key directory helpers: per-user rate limiter and synchronous DB wrappers."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from server.services.key_service import FetchedBundleResult, KeyService
from server.services.registration_service import RegistrationService


class SlidingWindowRateLimiter:
    """Thread-safe per-user sliding-window rate limiter."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0.")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, user_id: str) -> bool:
        """Return ``True`` and record the request if within quota, else ``False``."""
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._events[user_id]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True


def register_user_sync(
    session_factory: sessionmaker[Session],
    registration_service: RegistrationService,
    msg: dict[str, Any],
    *,
    authenticated_user_id: str | None,
) -> int:
    """Execute registration/replenishment inside a short-lived DB session."""
    with session_factory() as db:
        return registration_service.register_or_replenish(
            db,
            msg,
            authenticated_user_id=authenticated_user_id,
        )


def fetch_bundle_sync(
    session_factory: sessionmaker[Session],
    key_service: KeyService,
    target_user_id: str,
) -> FetchedBundleResult:
    """Execute atomic key fetch & consume inside a short-lived DB session."""
    with session_factory() as db:
        return key_service.fetch_and_consume_bundle(db, target_user_id)


def fetch_identity_sync(
    session_factory: sessionmaker[Session],
    key_service: KeyService,
    target_user_id: str,
) -> dict[str, Any]:
    """Fetch a user's public identity inside a short-lived DB session."""
    with session_factory() as db:
        return key_service.fetch_identity(db, target_user_id)
