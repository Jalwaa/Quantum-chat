"""In-memory WebSocket connection manager for authenticated online users."""

from __future__ import annotations

import asyncio
from fastapi import WebSocket


class ConnectionManager:
    """Tracks authenticated online WebSocket sessions (no unauthenticated users)."""

    def __init__(self) -> None:
        self.online_sessions: dict[str, WebSocket] = {}
        self._lock = asyncio.Lock()

    async def add_connection(self, user_id: str, websocket: WebSocket) -> WebSocket | None:
        """Register an authenticated WebSocket for ``user_id``.

        Returns any previously active WebSocket for ``user_id`` so the caller can
        close the stale connection cleanly on reconnect.
        """
        async with self._lock:
            previous = self.online_sessions.get(user_id)
            self.online_sessions[user_id] = websocket
            return previous if previous is not websocket else None

    async def remove_connection(self, user_id: str, websocket: WebSocket | None = None) -> bool:
        """Remove ``user_id`` from ``online_sessions`` if it matches ``websocket``."""
        async with self._lock:
            current = self.online_sessions.get(user_id)
            if current is None:
                return False
            if websocket is not None and current is not websocket:
                return False
            del self.online_sessions[user_id]
            return True

    def get_connection(self, user_id: str) -> WebSocket | None:
        """Return the active authenticated WebSocket for ``user_id``, or ``None``."""
        return self.online_sessions.get(user_id)

    def is_online(self, user_id: str) -> bool:
        """Return ``True`` if ``user_id`` currently has an active authenticated session."""
        return user_id in self.online_sessions

    def online_users(self) -> list[str]:
        """Return a snapshot list of currently authenticated user IDs."""
        return list(self.online_sessions.keys())
