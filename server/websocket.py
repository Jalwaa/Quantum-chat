"""Binary CBOR WebSocket endpoint and challenge-response authentication flow."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

from protocol.errors import (
    ERR_AUTH_FAILED,
    ERR_FRAME_TOO_LARGE,
    ERR_MALFORMED_FRAME,
    ERR_UNAUTHORIZED_GROUP_OP,
    FramingError,
    ProtocolError,
)
from protocol.group import GROUP_OP_TYPES
from protocol.messages import build_auth_challenge, build_auth_ok, build_error, decode_frame, encode_frame
from server.authentication import authenticate_client_sync
from server.forwarder import FORWARDABLE_MESSAGE_TYPES
from server.key_directory import fetch_bundle_sync, fetch_identity_sync, register_user_sync
from server.relay_view import print_relay_view
from server.services.group_service import apply_group_op_sync, is_group_route_allowed_sync

logger = logging.getLogger(__name__)
ERR_RATE_LIMITED = "ERR_RATE_LIMITED"
LOW_KEY_WARNING = "LOW_KEY_WARNING"


async def _send_error(websocket: WebSocket, code: str, message: str, max_frame_size: int) -> None:
    """Send a CBOR-encoded ERROR frame over the WebSocket."""
    try:
        frame = encode_frame(build_error(code, message), max_frame_size=max_frame_size)
        await websocket.send_bytes(frame)
    except Exception:
        # Connection may already be closed.
        pass


async def websocket_endpoint(websocket: WebSocket) -> None:
    """Authenticated binary CBOR WebSocket endpoint."""
    app_state = websocket.app.state
    config = app_state.config
    manager = app_state.connection_manager
    forwarder = app_state.forwarder
    auth_service = app_state.auth_service
    registration_service = app_state.registration_service
    key_service = app_state.key_service
    group_service = app_state.group_service
    rate_limiter = app_state.fetch_rate_limiter
    session_factory = app_state.session_factory

    await websocket.accept()

    nonce = auth_service.generate_challenge()
    nonce_used = False
    authenticated_user_id: str | None = None

    try:
        challenge_frame = encode_frame(
            build_auth_challenge(nonce),
            max_frame_size=config.max_frame_size,
        )
        await websocket.send_bytes(challenge_frame)

        while True:
            event = await websocket.receive()
            if event.get("type") == "websocket.disconnect":
                break

            raw_bytes: bytes | None = event.get("bytes")
            if raw_bytes is None:
                # Reject non-binary (text) WebSocket frames.
                await _send_error(
                    websocket,
                    ERR_MALFORMED_FRAME,
                    "Binary CBOR frames are required.",
                    config.max_frame_size,
                )
                if authenticated_user_id is None:
                    await websocket.close(code=1003)
                    break
                continue

            if len(raw_bytes) > config.max_frame_size:
                await _send_error(
                    websocket,
                    ERR_FRAME_TOO_LARGE,
                    f"Frame size {len(raw_bytes)} exceeds maximum {config.max_frame_size} bytes.",
                    config.max_frame_size,
                )
                if authenticated_user_id is None:
                    await websocket.close(code=1009)
                    break
                continue

            try:
                msg: dict[str, Any] = decode_frame(raw_bytes, max_frame_size=config.max_frame_size)
            except FramingError as exc:
                await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                if authenticated_user_id is None:
                    await websocket.close(code=1008)
                    break
                continue

            msg_type = msg["type"]

            if msg_type == "AUTH_RESPONSE":
                if authenticated_user_id is not None:
                    await _send_error(
                        websocket,
                        ERR_AUTH_FAILED,
                        "Connection is already authenticated.",
                        config.max_frame_size,
                    )
                    continue
                if nonce_used:
                    await _send_error(
                        websocket,
                        ERR_AUTH_FAILED,
                        "Authentication challenge already used.",
                        config.max_frame_size,
                    )
                    await websocket.close(code=1008)
                    break

                nonce_used = True
                try:
                    user = await asyncio.to_thread(
                        authenticate_client_sync,
                        session_factory,
                        auth_service,
                        msg["user_id"],
                        nonce,
                        msg["signature"],
                    )
                except ProtocolError as exc:
                    await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                    await websocket.close(code=1008)
                    break

                authenticated_user_id = user.user_id
                stale_ws = await manager.add_connection(authenticated_user_id, websocket)
                if stale_ws is not None:
                    try:
                        await stale_ws.close(code=1000)
                    except Exception:
                        pass
                auth_ok_frame = encode_frame(
                    build_auth_ok(authenticated_user_id),
                    max_frame_size=config.max_frame_size,
                )
                await websocket.send_bytes(auth_ok_frame)
                logger.info("User authenticated: user_id=%r", authenticated_user_id)
                continue

            if msg_type == "REGISTER":
                try:
                    await asyncio.to_thread(
                        register_user_sync,
                        session_factory,
                        registration_service,
                        msg,
                        authenticated_user_id=authenticated_user_id,
                    )
                except ProtocolError as exc:
                    await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                    if authenticated_user_id is None:
                        await websocket.close(code=1008)
                        break
                continue

            if authenticated_user_id is None:
                await _send_error(
                    websocket,
                    ERR_AUTH_FAILED,
                    "Authentication required before sending protocol messages.",
                    config.max_frame_size,
                )
                await websocket.close(code=1008)
                break

            if msg_type == "FETCH_BUNDLE":
                if not config.disable_fetch_rate_limit and not rate_limiter.allow(authenticated_user_id):
                    await _send_error(
                        websocket,
                        ERR_RATE_LIMITED,
                        "FETCH_BUNDLE rate limit exceeded; try again later.",
                        config.max_frame_size,
                    )
                    continue

                target_user_id = msg["target_user_id"]
                try:
                    result = await asyncio.to_thread(
                        fetch_bundle_sync,
                        session_factory,
                        key_service,
                        target_user_id,
                    )
                except ProtocolError as exc:
                    await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                    continue

                bundle_frame = encode_frame(result.bundle, max_frame_size=config.max_frame_size)
                await websocket.send_bytes(bundle_frame)

                if result.remaining_keys < config.low_key_threshold:
                    target_ws = manager.get_connection(target_user_id)
                    if target_ws is not None:
                        await _send_error(
                            target_ws,
                            LOW_KEY_WARNING,
                            (
                                f"Low one-time key pool: {result.remaining_keys} key(s) remaining "
                                f"(threshold {config.low_key_threshold}). Please replenish."
                            ),
                            config.max_frame_size,
                        )
                continue

            if msg_type == "FETCH_IDENTITY":
                if not config.disable_fetch_rate_limit and not rate_limiter.allow(authenticated_user_id):
                    await _send_error(
                        websocket,
                        ERR_RATE_LIMITED,
                        "FETCH_IDENTITY rate limit exceeded; try again later.",
                        config.max_frame_size,
                    )
                    continue

                target_user_id = msg["target_user_id"]
                try:
                    identity = await asyncio.to_thread(
                        fetch_identity_sync,
                        session_factory,
                        key_service,
                        target_user_id,
                    )
                except ProtocolError as exc:
                    await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                    continue

                identity_frame = encode_frame(identity, max_frame_size=config.max_frame_size)
                await websocket.send_bytes(identity_frame)
                continue

            if msg_type in GROUP_OP_TYPES:
                try:
                    recipients = await asyncio.to_thread(
                        apply_group_op_sync,
                        session_factory,
                        group_service,
                        msg,
                        authenticated_user_id=authenticated_user_id,
                    )
                except ProtocolError as exc:
                    await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                    continue
                # Forward the admin-signed frame unchanged; each member verifies the
                # signature itself. The admin receives it too, as the relay's confirmation.
                # Offline members miss the update (offline delivery is out of scope).
                for member_id in recipients:
                    member_ws = manager.get_connection(member_id)
                    if member_ws is None:
                        continue
                    try:
                        await member_ws.send_bytes(raw_bytes)
                    except Exception:
                        await manager.remove_connection(member_id, member_ws)
                logger.info(
                    "Group op applied: type=%s group_id=%r epoch=%d",
                    msg_type,
                    msg["group_id"],
                    msg["epoch"],
                )
                continue

            if msg_type == "DATA" and msg["group_id"] is not None:
                # Group traffic is only relayed between current members of that group.
                allowed = await asyncio.to_thread(
                    is_group_route_allowed_sync,
                    session_factory,
                    group_service,
                    msg["group_id"],
                    authenticated_user_id,
                    msg["receiver"],
                )
                if not allowed:
                    await _send_error(
                        websocket,
                        ERR_UNAUTHORIZED_GROUP_OP,
                        f"Sender and receiver must both be members of group '{msg['group_id']}'.",
                        config.max_frame_size,
                    )
                    continue

            if msg_type in FORWARDABLE_MESSAGE_TYPES:
                try:
                    await forwarder.forward(authenticated_user_id, msg, raw_bytes)
                except ProtocolError as exc:
                    await _send_error(websocket, exc.code, str(exc), config.max_frame_size)
                    continue
                if config.relay_view:
                    print_relay_view(msg)
                continue

            await _send_error(
                websocket,
                ERR_MALFORMED_FRAME,
                f"Unsupported message type '{msg_type}'.",
                config.max_frame_size,
            )

    except WebSocketDisconnect:
        pass
    finally:
        if authenticated_user_id is not None:
            await manager.remove_connection(authenticated_user_id, websocket)
            logger.info("User disconnected: user_id=%r", authenticated_user_id)
