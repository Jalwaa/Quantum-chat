"""High-level QuantumChat client wiring RelayClient, ClientKeyStore, handshake, and session (Days 16-17)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

from client.transport import ClientConfig, ClientError, RelayClient
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_SESSION_CLOSED,
    KeyStoreError,
    ReplayError,
    SessionError,
)
from protocol.handshake import InitiatorState, finish, initiate, respond
from protocol.keystore import ClientKeyStore
from protocol.messages import (
    build_fetch_bundle,
    build_fetch_identity,
    build_register,
    encode_frame,
)
from protocol.session import Session, wipe_bytearray

logger = logging.getLogger(__name__)

DEFAULT_INITIAL_PREKEYS = 10
DEFAULT_HANDSHAKE_TIMEOUT = 10.0
# Soft rekey thresholds slightly before SPEC hard limits (1,000 msgs / 3,600 s).
DEFAULT_REKEY_MESSAGE_THRESHOLD = 950
DEFAULT_REKEY_AGE_SECONDS = 3300.0
DEFAULT_OLD_SESSION_GRACE_SECONDS = 30.0
DEFAULT_REPLENISH_THRESHOLD = 5
DEFAULT_UNKNOWN_SESSION_COOLDOWN_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class MessageMetric:
    """Per-message wire metadata recorded without storing any plaintext or key material."""

    direction: str
    peer_id: str
    session_id_hex: str
    counter: int
    wire_bytes: int
    timestamp: float


class QuantumChatClient:
    """Connects the Phase 2 handshake/session state machines and keystore to :class:`RelayClient`.

    Supports first-run registration, TOFU contact key pinning, ACK timeout, deterministic
    glare resolution (smaller ``user_id`` wins), authenticated ``DATA`` send/receive with
    replay checks, automatic rekeying before hard limits, outbound queueing during
    handshakes/rekeys, brief decrypt-only old-session grace windows, and metadata-only
    wire-size/timestamp metrics.
    """

    def __init__(
        self,
        config: ClientConfig,
        keystore: ClientKeyStore,
        *,
        kem: MLKEMProvider | None = None,
        sig: MLDSA65 | None = None,
        handshake_timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
        initial_prekeys: int = DEFAULT_INITIAL_PREKEYS,
        rekey_message_threshold: int = DEFAULT_REKEY_MESSAGE_THRESHOLD,
        rekey_age_seconds: float = DEFAULT_REKEY_AGE_SECONDS,
        old_session_grace_seconds: float = DEFAULT_OLD_SESSION_GRACE_SECONDS,
        replenish_threshold: int = DEFAULT_REPLENISH_THRESHOLD,
        unknown_session_cooldown_seconds: float = DEFAULT_UNKNOWN_SESSION_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self.keystore = keystore
        self.kem = kem or MLKEMProvider("ML-KEM-768")
        self.sig = sig or MLDSA65()
        self.handshake_timeout = handshake_timeout
        self.initial_prekeys = initial_prekeys
        self.rekey_message_threshold = rekey_message_threshold
        self.rekey_age_seconds = rekey_age_seconds
        self.old_session_grace_seconds = old_session_grace_seconds
        self.replenish_threshold = replenish_threshold
        self.unknown_session_cooldown_seconds = unknown_session_cooldown_seconds
        self._clock = clock

        self.transport = RelayClient(config)
        self.sessions: dict[str, Session] = {}
        self.incoming_data: asyncio.Queue[dict[str, Any]] = asyncio.Queue(
            maxsize=config.queue_maxsize
        )
        self.incoming_messages: asyncio.Queue[tuple[str, bytes, str | None]] = asyncio.Queue()
        self.security_alerts: asyncio.Queue[tuple[str, str, str]] = asyncio.Queue()
        self.message_metrics: list[MessageMetric] = []
        self.rejected_messages: list[tuple[str, int, str]] = []

        self._old_sessions: dict[bytes, tuple[str, Session, float]] = {}
        self._pending_outbound: dict[str, list[tuple[bytes, str | None]]] = {}
        self._rekey_tasks: dict[str, asyncio.Task[None]] = {}
        self._unknown_session_rehandshake_at: dict[str, float] = {}
        self._replenish_task: asyncio.Task[None] | None = None
        self._pending_inits: dict[str, InitiatorState] = {}
        self._handshake_futures: dict[str, asyncio.Future[Session]] = {}
        self._bundle_futures: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._identity_futures: dict[str, asyncio.Future[dict[str, Any]]] = {}

        self._dispatch_task: asyncio.Task[None] | None = None
        self._bg_tasks: set[asyncio.Task[None]] = set()
        self._closing: bool = False
        self._low_key_warning: bool = False
        self.last_incoming_error: Exception | None = None

    @property
    def user_id(self) -> str:
        return self.keystore.user_id

    async def __aenter__(self) -> QuantumChatClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def _spawn_bg(self, coro) -> asyncio.Task[None]:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def connect(self, *, register: bool = False, prekey_count: int | None = None) -> None:
        """Connect, optionally register on first run (saving sk before upload), and await AUTH_OK."""
        self._closing = False
        register_msg: dict[str, Any] | None = None
        if register:
            count = self.initial_prekeys if prekey_count is None else prekey_count
            # Save new one-time private keys to disk BEFORE uploading public keys.
            public_prekeys = self.keystore.generate_one_time_keys(
                count,
                self.kem,
                self.sig,
                save=True,
            )
            register_msg = build_register(
                user_id=self.keystore.user_id,
                display_name=self.keystore.display_name,
                dsa_pk=self.keystore.dsa_pk,
                prekeys=public_prekeys,
            )

        await self.transport.connect_and_auth(
            self.keystore.user_id,
            bytes(self.keystore.dsa_sk),
            sig=self.sig,
            initial_register=register_msg,
        )
        self._dispatch_task = asyncio.create_task(
            self._dispatch_loop(),
            name=f"qc-dispatch-{self.user_id}",
        )

    async def reconnect(self, *, retries: int = 3, base_delay: float = 0.3) -> None:
        """Reconnect to the relay after a server restart or dropped connection."""
        if self._dispatch_task is not None:
            self._dispatch_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._dispatch_task
            self._dispatch_task = None

        await self.transport.close()
        self.transport = RelayClient(self.config)

        last_exc: Exception | None = None
        for attempt in range(max(1, retries)):
            try:
                await self.connect(register=False)
                return
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < retries:
                    await asyncio.sleep(base_delay * (2**attempt))

        assert last_exc is not None
        raise last_exc

    async def replenish_prekeys(self, count: int | None = None) -> int:
        """Generate and save new one-time private keys, then upload public prekeys."""
        if not self.transport.authenticated:
            raise ClientError("Cannot replenish keys while disconnected.", code=ERR_SESSION_CLOSED)
        batch_size = self.initial_prekeys if count is None else count
        prekeys = self.keystore.generate_one_time_keys(
            batch_size,
            self.kem,
            self.sig,
            save=True,
        )
        reg_msg = build_register(
            user_id=self.keystore.user_id,
            display_name=self.keystore.display_name,
            dsa_pk=self.keystore.dsa_pk,
            prekeys=prekeys,
        )
        await self.transport.send(reg_msg)
        logger.info("Replenished %d one-time prekeys for user_id=%r", len(prekeys), self.user_id)
        return len(prekeys)

    def _schedule_replenish(self) -> None:
        if self._replenish_task is not None and not self._replenish_task.done():
            return
        if not self.transport.authenticated:
            return

        async def _run() -> None:
            try:
                await self.replenish_prekeys()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Automatic prekey replenishment failed: %s", type(exc).__name__)
            finally:
                if self._replenish_task is asyncio.current_task():
                    self._replenish_task = None

        self._replenish_task = self._spawn_bg(_run())

    def _wipe_pending_init(self, peer_id: str) -> None:
        state = self._pending_inits.pop(peer_id, None)
        if state is not None:
            wipe_bytearray(state.k_a2b)
            wipe_bytearray(state.k_b2a)

    def _prune_old_sessions(self) -> None:
        now = self._clock()
        expired = [sid for sid, (_, _, exp) in self._old_sessions.items() if now >= exp]
        for sid in expired:
            _, session, _ = self._old_sessions.pop(sid)
            session.close()

    def _replace_session(self, peer_id: str, session: Session) -> None:
        old = self.sessions.get(peer_id)
        if old is not None and old is not session and not old.closed:
            # Keep the old session briefly for decrypting in-flight frames only.
            self._old_sessions[old.session_id] = (
                peer_id,
                old,
                self._clock() + self.old_session_grace_seconds,
            )
        self.sessions[peer_id] = session
        self._prune_old_sessions()

    def _should_soft_rekey(self, session: Session) -> bool:
        if session.needsRekey():
            return True
        if session.message_count >= self.rekey_message_threshold:
            return True
        return (self._clock() - session.created_at) >= self.rekey_age_seconds

    def _record_metric(
        self,
        direction: str,
        peer_id: str,
        data_msg: dict[str, Any],
        wire_bytes: int,
    ) -> None:
        self.message_metrics.append(
            MessageMetric(
                direction=direction,
                peer_id=peer_id,
                session_id_hex=data_msg["session_id"].hex(),
                counter=int(data_msg["counter"]),
                wire_bytes=wire_bytes,
                timestamp=time.time(),
            )
        )

    async def _flush_pending_outbound(self, peer_id: str) -> None:
        session = self.sessions.get(peer_id)
        if session is None or session.closed:
            return
        queued = self._pending_outbound.pop(peer_id, [])
        for plaintext, group_id in queued:
            await self._send_on_session(peer_id, session, plaintext, group_id)

    async def _send_on_session(
        self,
        peer_id: str,
        session: Session,
        plaintext: bytes,
        group_id: str | None,
    ) -> dict[str, Any]:
        data_msg = session.encrypt(plaintext, group_id=group_id)
        wire_bytes = len(encode_frame(data_msg, max_frame_size=self.config.max_frame_size))
        await self.transport.send(data_msg)
        self._record_metric("sent", peer_id, data_msg, wire_bytes)
        return data_msg

    def _start_rekey_if_needed(self, peer_id: str) -> None:
        existing = self._rekey_tasks.get(peer_id)
        if existing is not None and not existing.done():
            return
        if peer_id in self._pending_inits:
            return

        async def _run_rekey() -> None:
            try:
                await self.initiate_handshake(peer_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_incoming_error = exc
                logger.warning("Automatic rekey failed for peer=%r: %s", peer_id, type(exc).__name__)
            finally:
                if self._rekey_tasks.get(peer_id) is asyncio.current_task():
                    self._rekey_tasks.pop(peer_id, None)

        task = self._spawn_bg(_run_rekey())
        self._rekey_tasks[peer_id] = task

    async def send_message(
        self,
        peer_id: str,
        plaintext: bytes,
        *,
        group_id: str | None = None,
    ) -> bool:
        """Encrypt and send ``plaintext`` to ``peer_id``, queueing during handshake/rekey.

        Returns ``True`` if sent immediately on an active session, ``False`` if queued
        while a handshake or rekey completes.
        """
        self._prune_old_sessions()
        session = self.sessions.get(peer_id)
        rekey_in_flight = (
            peer_id in self._pending_inits
            or (peer_id in self._rekey_tasks and not self._rekey_tasks[peer_id].done())
        )

        if session is None or session.needsRekey() or rekey_in_flight:
            self._pending_outbound.setdefault(peer_id, []).append((bytes(plaintext), group_id))
            self._start_rekey_if_needed(peer_id)
            return False

        await self._send_on_session(peer_id, session, bytes(plaintext), group_id)

        if self._should_soft_rekey(session):
            self._start_rekey_if_needed(peer_id)
        return True

    async def receive_message(
        self,
        timeout: float | None = None,
    ) -> tuple[str, bytes, str | None]:
        """Dequeue and return the next authenticated ``(peer_id, plaintext, group_id)``."""
        wait_time = self.config.io_timeout if timeout is None else timeout
        try:
            return await asyncio.wait_for(self.incoming_messages.get(), timeout=wait_time)
        except asyncio.TimeoutError as exc:
            raise ClientError("Timed out waiting for incoming message.", code=ERR_SESSION_CLOSED) from exc

    async def fetch_bundle(self, peer_id: str, timeout: float | None = None) -> dict[str, Any]:
        """Request and return a one-time key bundle for ``peer_id``."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._bundle_futures[peer_id] = fut
        try:
            await self.transport.send(build_fetch_bundle(peer_id))
            wait_time = self.config.io_timeout if timeout is None else timeout
            return await asyncio.wait_for(fut, timeout=wait_time)
        except asyncio.TimeoutError as exc:
            raise ClientError(f"Timed out fetching bundle for {peer_id!r}.", code=ERR_SESSION_CLOSED) from exc
        finally:
            if self._bundle_futures.get(peer_id) is fut:
                self._bundle_futures.pop(peer_id, None)

    async def fetch_identity(self, peer_id: str, timeout: float | None = None) -> dict[str, Any]:
        """Request and return ``peer_id``'s public signing key without consuming a prekey."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._identity_futures[peer_id] = fut
        try:
            await self.transport.send(build_fetch_identity(peer_id))
            wait_time = self.config.io_timeout if timeout is None else timeout
            return await asyncio.wait_for(fut, timeout=wait_time)
        except asyncio.TimeoutError as exc:
            raise ClientError(
                f"Timed out fetching identity for {peer_id!r}.",
                code=ERR_SESSION_CLOSED,
            ) from exc
        finally:
            if self._identity_futures.get(peer_id) is fut:
                self._identity_futures.pop(peer_id, None)

    async def initiate_handshake(
        self,
        peer_id: str,
        *,
        timeout: float | None = None,
    ) -> Session:
        """Fetch bundle, verify/pin peer key, send HANDSHAKE_INIT, and await HANDSHAKE_ACK."""
        prev_session_id = self.sessions[peer_id].session_id if peer_id in self.sessions else None
        bundle = await self.fetch_bundle(peer_id, timeout=timeout)
        # TOFU verify/pin peer signing key; raises KeyStoreError on key change.
        self.keystore.pin_or_verify_contact(peer_id, bundle["dsa_pk"])

        # If an incoming handshake already established a newer session while we were
        # fetching the bundle, don't send a redundant HANDSHAKE_INIT.
        current_session = self.sessions.get(peer_id)
        if current_session is not None and current_session.session_id != prev_session_id:
            await self._flush_pending_outbound(peer_id)
            return current_session

        init_msg, state = initiate(
            initiator_id=self.user_id,
            initiator_dsa_sk=bytes(self.keystore.dsa_sk),
            bundle=bundle,
            kem=self.kem,
            sig=self.sig,
        )

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Session] = loop.create_future()
        self._pending_inits[peer_id] = state
        self._handshake_futures[peer_id] = fut

        wait_time = self.handshake_timeout if timeout is None else timeout
        try:
            await self.transport.send(init_msg)
            session = await asyncio.wait_for(fut, timeout=wait_time)
            await self._flush_pending_outbound(peer_id)
            return session
        except asyncio.TimeoutError as exc:
            self._wipe_pending_init(peer_id)
            raise ClientError(
                f"Timed out waiting for HANDSHAKE_ACK from {peer_id!r}.",
                code=ERR_SESSION_CLOSED,
            ) from exc
        except Exception:
            self._wipe_pending_init(peer_id)
            raise
        finally:
            if self._handshake_futures.get(peer_id) is fut:
                self._handshake_futures.pop(peer_id, None)

    async def _handle_incoming_init(self, msg: dict[str, Any]) -> None:
        peer_id = msg["from"]

        # Deterministic glare resolution: smaller user_id wins.
        if peer_id in self._pending_inits:
            if self.user_id < peer_id:
                logger.info(
                    "Glare resolved: keeping outbound handshake with peer=%r (local wins)",
                    peer_id,
                )
                return
            logger.info(
                "Glare resolved: yielding outbound handshake to peer=%r (peer wins)",
                peer_id,
            )
            self._wipe_pending_init(peer_id)

        try:
            # Always fetch identity for incoming handshakes and verify/pin against TOFU store.
            identity = await self.fetch_identity(peer_id)
            if peer_id in self._pending_inits:
                if self.user_id < peer_id:
                    logger.info(
                        "Glare resolved after identity fetch: keeping outbound handshake with peer=%r",
                        peer_id,
                    )
                    return
                self._wipe_pending_init(peer_id)
            self.keystore.pin_or_verify_contact(peer_id, identity["dsa_pk"])

            ack_msg, session = respond(
                responder_id=self.user_id,
                init_msg=msg,
                peer_dsa_pk=identity["dsa_pk"],
                local_prekeys=self.keystore.prekey_pool(),
                kem=self.kem,
                sig=self.sig,
                session_clock=self._clock,
            )
            self._replace_session(peer_id, session)
            await self.transport.send(ack_msg)
            await self._flush_pending_outbound(peer_id)

            if self.keystore.needs_replenish(self.replenish_threshold):
                self._schedule_replenish()

            # If we yielded a concurrent outbound initiation, unblock caller with winning session.
            fut = self._handshake_futures.pop(peer_id, None)
            if fut is not None and not fut.done():
                fut.set_result(session)
            logger.info("Completed incoming handshake with peer=%r", peer_id)
        except KeyStoreError as exc:
            self.last_incoming_error = exc
            self.security_alerts.put_nowait((peer_id, exc.code, str(exc)))
            logger.warning(
                "Incoming handshake rejected for peer=%r code=%s",
                peer_id,
                exc.code,
            )
            fut = self._handshake_futures.pop(peer_id, None)
            if fut is not None and not fut.done():
                fut.set_exception(exc)
        except Exception as exc:
            self.last_incoming_error = exc
            logger.warning(
                "Incoming handshake failed for peer=%r: %s",
                peer_id,
                type(exc).__name__,
            )
            fut = self._handshake_futures.pop(peer_id, None)
            if fut is not None and not fut.done():
                fut.set_exception(exc)

    def _handle_incoming_ack(self, msg: dict[str, Any]) -> None:
        peer_id = msg["from"]
        state = self._pending_inits.get(peer_id)
        if state is None:
            logger.warning("Ignoring unexpected HANDSHAKE_ACK from peer=%r", peer_id)
            return

        # Drop stale ACKs whose session_id does not match our current outbound init.
        if msg["session_id"] != state.session_id:
            logger.warning("Ignoring mismatched HANDSHAKE_ACK session_id from peer=%r", peer_id)
            return

        self._pending_inits.pop(peer_id, None)
        fut = self._handshake_futures.pop(peer_id, None)
        try:
            session = finish(state, msg, session_clock=self._clock)
        except Exception as exc:
            wipe_bytearray(state.k_a2b)
            wipe_bytearray(state.k_b2a)
            if fut is not None and not fut.done():
                fut.set_exception(exc)
            return

        self._replace_session(peer_id, session)
        if fut is not None and not fut.done():
            fut.set_result(session)
        logger.info("Completed outgoing handshake with peer=%r", peer_id)

    async def _handle_incoming_data(self, msg: dict[str, Any]) -> None:
        if self.incoming_data.full():
            with contextlib.suppress(asyncio.QueueEmpty):
                self.incoming_data.get_nowait()
        self.incoming_data.put_nowait(msg)
        self._prune_old_sessions()

        peer_id = msg["sender"]
        sid = msg["session_id"]
        counter = int(msg["counter"])

        target_session: Session | None = None
        active = self.sessions.get(peer_id)
        if active is not None and active.session_id == sid:
            target_session = active
        else:
            old_entry = self._old_sessions.get(sid)
            if old_entry is not None and old_entry[0] == peer_id:
                target_session = old_entry[1]

        if target_session is None:
            self.rejected_messages.append((peer_id, counter, "ERR_UNKNOWN_SESSION"))
            logger.warning(
                "Dropped DATA for unknown/expired session: peer=%r counter=%d",
                peer_id,
                counter,
            )
            now = self._clock()
            last_attempt = self._unknown_session_rehandshake_at.get(peer_id)
            if last_attempt is None or (now - last_attempt) >= self.unknown_session_cooldown_seconds:
                self._unknown_session_rehandshake_at[peer_id] = now
                self._start_rekey_if_needed(peer_id)
            return

        try:
            plaintext = target_session.decrypt(msg, expected_group_id=msg["group_id"])
        except (ReplayError, SessionError) as exc:
            self.rejected_messages.append((peer_id, counter, exc.code))
            logger.warning(
                "Rejected DATA frame: peer=%r counter=%d code=%s",
                peer_id,
                counter,
                exc.code,
            )
            return

        wire_bytes = len(encode_frame(msg, max_frame_size=self.config.max_frame_size))
        self._record_metric("recv", peer_id, msg, wire_bytes)
        await self.incoming_messages.put((peer_id, plaintext, msg["group_id"]))

        if target_session is active and self._should_soft_rekey(active):
            self._start_rekey_if_needed(peer_id)

    def _fail_all_waiters(self, exc: BaseException) -> None:
        for mapping in (
            self._bundle_futures,
            self._identity_futures,
            self._handshake_futures,
        ):
            for fut in list(mapping.values()):
                if not fut.done():
                    fut.set_exception(exc)
            mapping.clear()

    async def _dispatch_loop(self) -> None:
        try:
            while not self._closing:
                msg = await self.transport.recv(timeout=None)
                msg_type = msg["type"]

                if msg_type == "BUNDLE":
                    fut = self._bundle_futures.pop(msg["user_id"], None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
                    continue

                if msg_type == "IDENTITY":
                    fut = self._identity_futures.pop(msg["user_id"], None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
                    continue

                if msg_type == "HANDSHAKE_INIT":
                    self._spawn_bg(self._handle_incoming_init(msg))
                    continue

                if msg_type == "HANDSHAKE_ACK":
                    self._handle_incoming_ack(msg)
                    continue

                if msg_type == "DATA":
                    await self._handle_incoming_data(msg)
                    continue

                if msg_type == "ERROR":
                    code = msg["code"]
                    if code == "LOW_KEY_WARNING":
                        self._low_key_warning = True
                        logger.warning("Low one-time key pool warning from relay.")
                        self._schedule_replenish()
                        continue
                    err = ClientError(msg["message"], code=code)
                    logger.warning("Relay error frame: code=%s", code)
                    if not self._bundle_futures and not self._identity_futures and not self._handshake_futures:
                        self.security_alerts.put_nowait(("relay", code, msg["message"]))
                    self._fail_all_waiters(err)
                    continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not self._closing:
                if isinstance(exc, ClientError) and exc.code == ERR_SESSION_CLOSED:
                    self.security_alerts.put_nowait(("relay", exc.code, str(exc)))
                self._fail_all_waiters(exc)

    async def close(self) -> None:
        """Close dispatch/background tasks, wipe pending secrets, close sessions and transport."""
        if self._closing:
            return
        self._closing = True

        if self._dispatch_task is not None:
            self._dispatch_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._dispatch_task
            self._dispatch_task = None

        bg = list(self._bg_tasks)
        self._bg_tasks.clear()
        for task in bg:
            task.cancel()
        if bg:
            await asyncio.gather(*bg, return_exceptions=True)

        for peer_id in list(self._pending_inits.keys()):
            self._wipe_pending_init(peer_id)

        self._fail_all_waiters(ClientError("Client closed.", code=ERR_SESSION_CLOSED))

        for _, old_session, _ in self._old_sessions.values():
            old_session.close()
        self._old_sessions.clear()

        for session in self.sessions.values():
            session.close()
        self.sessions.clear()

        await self.transport.close()
