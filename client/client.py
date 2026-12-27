"""High-level QuantumChat client wiring RelayClient, ClientKeyStore, and handshake (Day 16)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from client.transport import ClientConfig, ClientError, RelayClient
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_KEY_PINNING_VIOLATION, ERR_SESSION_CLOSED, KeyStoreError
from protocol.handshake import InitiatorState, finish, initiate, respond
from protocol.keystore import ClientKeyStore
from protocol.messages import build_fetch_bundle, build_fetch_identity, build_register
from protocol.session import Session, wipe_bytearray

logger = logging.getLogger(__name__)

DEFAULT_INITIAL_PREKEYS = 10
DEFAULT_HANDSHAKE_TIMEOUT = 10.0


class QuantumChatClient:
    """Connects the Phase 2 handshake state machine and keystore to :class:`RelayClient`.

    Day 16 scope: registration on first run, authenticated login, TOFU contact key
    pinning (using ``FETCH_IDENTITY`` for incoming handshakes), ACK timeout, and
    deterministic glare resolution (smaller ``user_id`` wins).
    Never logs private keys, signatures, session keys, or plaintext.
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
    ) -> None:
        self.config = config
        self.keystore = keystore
        self.kem = kem or MLKEMProvider("ML-KEM-768")
        self.sig = sig or MLDSA65()
        self.handshake_timeout = handshake_timeout
        self.initial_prekeys = initial_prekeys

        self.transport = RelayClient(config)
        self.sessions: dict[str, Session] = {}
        self.incoming_data: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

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

    def _wipe_pending_init(self, peer_id: str) -> None:
        state = self._pending_inits.pop(peer_id, None)
        if state is not None:
            wipe_bytearray(state.k_a2b)
            wipe_bytearray(state.k_b2a)

    def _replace_session(self, peer_id: str, session: Session) -> None:
        old = self.sessions.get(peer_id)
        if old is not None and old is not session:
            old.close()
        self.sessions[peer_id] = session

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
        bundle = await self.fetch_bundle(peer_id, timeout=timeout)
        # TOFU verify/pin peer signing key; raises KeyStoreError on key change.
        self.keystore.pin_or_verify_contact(peer_id, bundle["dsa_pk"])

        init_msg, state = initiate(
            initiator_id=self.user_id,
            initiator_dsa_sk=bytes(self.keystore.dsa_sk),
            bundle=bundle,
            kem=self.kem,
            sig=self.sig,
        )

        # If an incoming handshake from a smaller user_id already won while fetching
        # the bundle, discard our outbound state and return the winning session.
        if self.user_id > peer_id and peer_id in self.sessions:
            wipe_bytearray(state.k_a2b)
            wipe_bytearray(state.k_b2a)
            return self.sessions[peer_id]

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Session] = loop.create_future()
        self._pending_inits[peer_id] = state
        self._handshake_futures[peer_id] = fut

        wait_time = self.handshake_timeout if timeout is None else timeout
        try:
            await self.transport.send(init_msg)
            return await asyncio.wait_for(fut, timeout=wait_time)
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
            self.keystore.pin_or_verify_contact(peer_id, identity["dsa_pk"])

            ack_msg, session = respond(
                responder_id=self.user_id,
                init_msg=msg,
                peer_dsa_pk=identity["dsa_pk"],
                local_prekeys=self.keystore.prekey_pool(),
                kem=self.kem,
                sig=self.sig,
            )
            self._replace_session(peer_id, session)
            await self.transport.send(ack_msg)

            # If we yielded a concurrent outbound initiation, unblock caller with winning session.
            fut = self._handshake_futures.pop(peer_id, None)
            if fut is not None and not fut.done():
                fut.set_result(session)
            logger.info("Completed incoming handshake with peer=%r", peer_id)
        except KeyStoreError as exc:
            self.last_incoming_error = exc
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
            session = finish(state, msg)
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
                msg = await self.transport.recv()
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
                    await self.incoming_data.put(msg)
                    continue

                if msg_type == "ERROR":
                    code = msg["code"]
                    if code == "LOW_KEY_WARNING":
                        self._low_key_warning = True
                        logger.warning("Low one-time key pool warning from relay.")
                        continue
                    err = ClientError(msg["message"], code=code)
                    logger.warning("Relay error frame: code=%s", code)
                    self._fail_all_waiters(err)
                    continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not self._closing:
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

        for session in self.sessions.values():
            session.close()
        self.sessions.clear()

        await self.transport.close()
