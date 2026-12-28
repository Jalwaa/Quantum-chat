"""FastAPI relay server application factory and HTTP health endpoint."""

from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, WebSocket
from sqlalchemy import text
from sqlalchemy.orm import Session

from server.config import ServerConfig
from server.connection_manager import ConnectionManager
from server.database import create_db_engine, create_session_factory, init_db
from server.dependencies import get_db
from server.forwarder import MessageForwarder
from server.key_directory import SlidingWindowRateLimiter
from server.relay_view import RELAY_VIEW_BANNER
from server.services.auth_service import AuthService
from server.services.group_service import GroupService
from server.services.key_service import KeyService
from server.services.registration_service import RegistrationService
from server.websocket import websocket_endpoint


def create_app(config: ServerConfig | None = None) -> FastAPI:
    """Create and configure the QuantumChat FastAPI relay application."""
    cfg = config or ServerConfig()
    engine = create_db_engine(cfg.database_url)
    init_db(engine)
    session_factory = create_session_factory(engine)

    if cfg.relay_view:
        print(RELAY_VIEW_BANNER, flush=True)

    app = FastAPI(title="QuantumChat Relay Server", version="0.1.0")
    app.state.config = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.connection_manager = ConnectionManager()
    app.state.forwarder = MessageForwarder(app.state.connection_manager)
    app.state.auth_service = AuthService(
        nonce_bytes=cfg.auth_nonce_bytes,
        allow_benchmark_algorithms=cfg.allow_benchmark_algorithms,
    )
    app.state.registration_service = RegistrationService(
        allow_benchmark_algorithms=cfg.allow_benchmark_algorithms,
    )
    app.state.key_service = KeyService()
    app.state.group_service = GroupService(
        allow_benchmark_algorithms=cfg.allow_benchmark_algorithms,
    )
    app.state.fetch_rate_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.fetch_rate_limit_max,
        window_seconds=cfg.fetch_rate_limit_window_seconds,
    )

    @app.get("/health")
    def health_check(db: Session = Depends(get_db)) -> dict[str, str]:
        """Verify service liveness and database connectivity without exposing secrets."""
        try:
            db.execute(text("SELECT 1"))
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Database unavailable") from exc
        return {"status": "ok", "database": "connected"}

    @app.websocket("/ws")
    async def ws_route(websocket: WebSocket) -> None:
        await websocket_endpoint(websocket)

    return app


app = create_app()
