"""Async binary CBOR WebSocket transport client for QuantumChat (Day 15)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass
from typing import Any

from websockets.asyncio.client import ClientConnection, connect as ws_connect
from websockets.exceptions import ConnectionClosed

from crypto.signatures.base import Signature
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_AUTH_FAILED,
    ERR_MALFORMED_FRAME,
    ERR_SESSION_CLOSED,
    ProtocolError,
)
from protocol.messages import (
    DEFAULT_MAX_FRAME_SIZE,
    build_auth_response,
    decode_frame,
    encode_frame,
)

logger = logging.getLogger(__name__)
_DEFAULT_TIMEOUT = object()

# Matches server/config.py AUTH_DOMAIN_SEPARATOR without importing server/.
AUTH_DOMAIN_SEPARATOR = b"QuantumChat-auth"


class ClientError(ProtocolError):
    """Raised on transport, timeout, connection, or authentication failures."""


@dataclass(slots=True)
class ClientConfig:
    """Runtime configuration for :class:`RelayClient`."""

    url: str
    connect_timeout: float = 10.0
    auth_timeout: float = 10.0
    io_timeout: float = 10.0
    close_timeout: float = 5.0
    queue_maxsize: int = 128
    max_frame_size: int = DEFAULT_MAX_FRAME_SIZE


class RelayClient:
    """Async WebSocket client with challenge-response auth and CBOR send/receive queues.

    Day 15 scope: transport only (no registration flow, handshake, session crypto, or CLI).
    Never logs private keys, signatures, or message payloads.
    """

    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        self.user_id: str | None = None
        self.authenticated: bool = False

        self.send_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(
            maxsize=config.queue_maxsize
        )
        self.recv_queue: asyncio.Queue[dict[str, Any] | BaseException] = asyncio.Queue(
            maxsize=config.queue_maxsize
        )

        self._ws: ClientConnection | None = None
        self._sender_task: asyncio.Task[None] | None = None
        self._receiver_task: asyncio.Task[None] | None = None
        self._closing: bool = False
        self._closed: bool = False

        # Wire-byte instrumentation (counts CBOR frame sizes only; never stores secrets/plaintext).
        self.bytes_sent: int = 0
        self.bytes_received: int = 0
        self.bytes_sent_by_type: dict[str, int] = {}
        self.bytes_received_by_type: dict[str, int] = {}

    def reset_wire_counters(self) -> None:
        """Reset transport byte counters (used between benchmark runs)."""
        self.bytes_sent = 0
        self.bytes_received = 0
        self.bytes_sent_by_type.clear()
        self.bytes_received_by_type.clear()

    def wire_snapshot(self) -> dict[str, Any]:
        """Return a snapshot of total and per-message-type CBOR wire bytes."""
        return {
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "bytes_sent_by_type": dict(self.bytes_sent_by_type),
            "bytes_received_by_type": dict(self.bytes_received_by_type),
        }

    def _record_sent_bytes(self, msg_type: str, size: int) -> None:
        self.bytes_sent += size
        self.bytes_sent_by_type[msg_type] = self.bytes_sent_by_type.get(msg_type, 0) + size

    def _record_received_bytes(self, msg_type: str, size: int) -> None:
        self.bytes_received += size
        self.bytes_received_by_type[msg_type] = self.bytes_received_by_type.get(msg_type, 0) + size

    async def __aenter__(self) -> RelayClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    @property
    def is_connected(self) -> bool:
        return self._ws is not None and not self._closed

    async def _recv_protocol_frame(self, timeout: float) -> dict[str, Any]:
        if self._ws is None:
            raise ClientError("WebSocket is not connected.", code=ERR_SESSION_CLOSED)
        try:
            raw = await asyncio.wait_for(self._ws.recv(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise ClientError("Timed out waiting for server frame.", code=ERR_AUTH_FAILED) from exc
        except ConnectionClosed as exc:
            raise ClientError("Connection closed by server.", code=ERR_AUTH_FAILED) from exc

        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise ClientError(
                "Expected binary CBOR frame from server.",
                code=ERR_MALFORMED_FRAME,
            )
        raw_bytes = bytes(raw)
        msg = decode_frame(raw_bytes, max_frame_size=self.config.max_frame_size)
        self._record_received_bytes(msg["type"], len(raw_bytes))
        return msg

    async def _send_protocol_frame(self, msg: dict[str, Any], timeout: float) -> None:
        if self._ws is None:
            raise ClientError("WebSocket is not connected.", code=ERR_SESSION_CLOSED)
        frame = encode_frame(msg, max_frame_size=self.config.max_frame_size)
        try:
            await asyncio.wait_for(self._ws.send(frame), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise ClientError("Timed out sending frame to server.", code=ERR_SESSION_CLOSED) from exc
        except ConnectionClosed as exc:
            raise ClientError("Connection closed while sending frame.", code=ERR_SESSION_CLOSED) from exc
        self._record_sent_bytes(msg["type"], len(frame))

    async def connect_and_auth(
        self,
        user_id: str,
        dsa_sk: bytes,
        *,
        sig: Signature | None = None,
        initial_register: dict[str, Any] | None = None,
    ) -> None:
        """Connect to the relay, optionally register, complete ML-DSA-65 auth, and wait for AUTH_OK."""
        if self._ws is not None:
            raise ClientError("Client is already connected.", code=ERR_MALFORMED_FRAME)
        if not user_id:
            raise ClientError("user_id must be non-empty.", code=ERR_MALFORMED_FRAME)

        signer = sig or MLDSA65()
        self._closing = False
        self._closed = False

        try:
            self._ws = await asyncio.wait_for(
                ws_connect(
                    self.config.url,
                    open_timeout=self.config.connect_timeout,
                    close_timeout=self.config.close_timeout,
                    max_size=self.config.max_frame_size,
                ),
                timeout=self.config.connect_timeout,
            )

            challenge = await self._recv_protocol_frame(timeout=self.config.auth_timeout)
            if challenge["type"] != "AUTH_CHALLENGE":
                if challenge["type"] == "ERROR":
                    raise ClientError(challenge["message"], code=challenge["code"])
                raise ClientError(
                    f"Expected AUTH_CHALLENGE, got {challenge['type']}.",
                    code=ERR_AUTH_FAILED,
                )

            if initial_register is not None:
                await self._send_protocol_frame(initial_register, timeout=self.config.auth_timeout)

            payload = challenge["nonce"] + AUTH_DOMAIN_SEPARATOR
            signature = signer.sign(bytes(dsa_sk), payload)
            auth_msg = build_auth_response(user_id, signature)
            await self._send_protocol_frame(auth_msg, timeout=self.config.auth_timeout)

            reply = await self._recv_protocol_frame(timeout=self.config.auth_timeout)
            if reply["type"] == "ERROR":
                logger.warning("Authentication rejected: user_id=%r code=%s", user_id, reply["code"])
                raise ClientError(reply["message"], code=reply["code"])
            if reply["type"] != "AUTH_OK" or reply["user_id"] != user_id:
                raise ClientError(
                    f"Expected AUTH_OK for {user_id!r}, got {reply['type']}.",
                    code=ERR_AUTH_FAILED,
                )

            self.user_id = user_id
            self.authenticated = True
            self._sender_task = asyncio.create_task(self._sender_loop(), name=f"qc-send-{user_id}")
            self._receiver_task = asyncio.create_task(self._receiver_loop(), name=f"qc-recv-{user_id}")
            logger.info("Authenticated with relay: user_id=%r", user_id)
        except asyncio.TimeoutError as exc:
            await self.close()
            raise ClientError("Timed out connecting to relay server.", code=ERR_AUTH_FAILED) from exc
        except Exception:
            await self.close()
            raise

    async def _sender_loop(self) -> None:
        try:
            while not self._closing:
                msg = await self.send_queue.get()
                try:
                    await self._send_protocol_frame(msg, timeout=self.config.io_timeout)
                    logger.debug("Sent frame type=%s", msg.get("type"))
                finally:
                    self.send_queue.task_done()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not self._closing:
                logger.warning("Sender loop terminated: %s", type(exc).__name__)
                self._notify_recv_error(exc)

    async def _receiver_loop(self) -> None:
        try:
            while not self._closing:
                if self._ws is None:
                    break
                raw = await self._ws.recv()
                if not isinstance(raw, (bytes, bytearray, memoryview)):
                    raise ClientError(
                        "Received non-binary frame from server.",
                        code=ERR_MALFORMED_FRAME,
                    )
                raw_bytes = bytes(raw)
                msg = decode_frame(raw_bytes, max_frame_size=self.config.max_frame_size)
                self._record_received_bytes(msg["type"], len(raw_bytes))
                logger.debug("Received frame type=%s", msg.get("type"))
                await self.recv_queue.put(msg)
        except asyncio.CancelledError:
            raise
        except ConnectionClosed:
            if not self._closing:
                self._notify_recv_error(
                    ClientError("Connection closed by server.", code=ERR_SESSION_CLOSED)
                )
        except Exception as exc:
            if not self._closing:
                logger.warning("Receiver loop terminated: %s", type(exc).__name__)
                self._notify_recv_error(exc)

    def _notify_recv_error(self, exc: BaseException) -> None:
        with contextlib.suppress(asyncio.QueueFull):
            self.recv_queue.put_nowait(exc)

    async def send(self, msg: dict[str, Any], timeout: float | None = None) -> None:
        """Validate/enqueue a protocol message for transmission."""
        if not self.authenticated or not self.is_connected:
            raise ClientError("Client is not authenticated/connected.", code=ERR_SESSION_CLOSED)
        # Validate eagerly before queueing so callers fail fast on bad frames.
        encode_frame(msg, max_frame_size=self.config.max_frame_size)
        wait_time = self.config.io_timeout if timeout is None else timeout
        try:
            await asyncio.wait_for(self.send_queue.put(msg), timeout=wait_time)
        except asyncio.TimeoutError as exc:
            raise ClientError("Timed out queueing outbound frame.", code=ERR_SESSION_CLOSED) from exc

    async def recv(self, timeout: float | None | object = _DEFAULT_TIMEOUT) -> dict[str, Any]:
        """Dequeue and return the next validated protocol message from the relay.

        Pass ``timeout=None`` to wait indefinitely until a frame or connection error arrives.
        """
        wait_time = self.config.io_timeout if timeout is _DEFAULT_TIMEOUT else timeout
        try:
            if wait_time is None:
                item = await self.recv_queue.get()
            else:
                item = await asyncio.wait_for(self.recv_queue.get(), timeout=wait_time)
        except asyncio.TimeoutError as exc:
            raise ClientError("Timed out waiting for inbound frame.", code=ERR_SESSION_CLOSED) from exc
        if isinstance(item, BaseException):
            raise item
        return item

    async def close(self) -> None:
        """Cancel background tasks and close the WebSocket cleanly."""
        if self._closed:
            return
        self._closing = True
        self.authenticated = False

        tasks = [t for t in (self._sender_task, self._receiver_task) if t is not None]
        self._sender_task = None
        self._receiver_task = None
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        ws = self._ws
        self._ws = None
        if ws is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(ws.close(), timeout=self.config.close_timeout)

        self._closed = True
        logger.info("Disconnected from relay: user_id=%r", self.user_id)
