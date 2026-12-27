"""Interactive prompt_toolkit CLI for QuantumChat (Day 18)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
from pathlib import Path
from typing import Callable

from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout

from client.client import GroupEvent, QuantumChatClient
from client.transport import ClientConfig, ClientError
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_KEY_CONSUMED_OR_MISSING,
    ERR_KEY_PINNING_VIOLATION,
    ERR_SESSION_CLOSED,
    KeyStoreError,
    ProtocolError,
)
from protocol.keystore import ClientKeyStore
from protocol.messages import MAX_ID_LENGTH, build_register


def is_valid_user_arg(arg: str) -> bool:
    """Return True if ``arg`` can be a user_id typed after /chat or /fingerprint.

    Rejects empty or over-long values and any whitespace or control character,
    so a multi-line paste such as "alice\\nhello" is caught locally instead of
    being sent to the relay as a nonexistent user_id.
    """
    if not arg or len(arg.encode("utf-8")) > MAX_ID_LENGTH:
        return False
    return all(ch.isprintable() and not ch.isspace() for ch in arg)


def load_or_create_keystore(
    keystore_path: Path,
    passphrase: str,
    user_id: str,
    display_name: str,
    sig: MLDSA65,
) -> tuple[ClientKeyStore, bool]:
    """Load an existing encrypted keystore or create a new one.

    Returns ``(keystore, created_new)``.
    """
    if keystore_path.is_file():
        return ClientKeyStore.load(keystore_path, passphrase), False
    store = ClientKeyStore.create(
        path=keystore_path,
        passphrase=passphrase,
        user_id=user_id,
        display_name=display_name,
        sig=sig,
    )
    return store, True


class QuantumChatCLI:
    """Interactive terminal chat interface backed by :class:`QuantumChatClient`."""

    def __init__(
        self,
        client: QuantumChatClient,
        *,
        output_fn: Callable[[str], None] = print,
    ) -> None:
        self.client = client
        self.output = output_fn
        self.active_peer: str | None = None
        self.active_group: str | None = None
        self.running: bool = False

    def _emit_key_change_warning(self, peer_id: str, detail: str) -> None:
        self.output(
            f"\n[SECURITY WARNING] Contact '{peer_id}' signing key changed! "
            f"Possible MitM or key-substitution attack ({detail}). "
            f"Verify with /fingerprint {peer_id}."
        )

    async def handle_line(self, raw_line: str) -> bool:
        """Process one user input line. Returns ``False`` when the CLI should exit."""
        line = raw_line.strip()
        if not line:
            return True

        if not line.startswith("/") and self.active_group is not None:
            await self._send_to_active_group(line)
            return True

        if not line.startswith("/"):
            if self.active_peer is None:
                self.output("No active chat. Use /chat <user> or /group open <group> first.")
                return True
            if not self.client.transport.authenticated:
                try:
                    await self.client.reconnect(retries=1)
                    self.output(f"Reconnected as '{self.client.user_id}'.")
                except Exception:
                    self.output("Not connected. Run /reconnect or /register first.")
                    return True
            try:
                sent_now = await self.client.send_message(self.active_peer, line.encode("utf-8"))
                if not sent_now:
                    self.output(f"[queued for {self.active_peer} while handshake completes]")
            except KeyStoreError as exc:
                if exc.code == ERR_KEY_PINNING_VIOLATION:
                    self._emit_key_change_warning(self.active_peer, str(exc))
                else:
                    self.output(f"[error] {exc}")
            except ClientError as exc:
                self.output(f"[error] {exc}")
            return True

        parts = line.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "/quit":
            self.running = False
            return False

        if cmd == "/register":
            await self._cmd_register()
            return True

        if cmd == "/reconnect":
            await self._cmd_reconnect()
            return True

        if cmd == "/chat":
            if not is_valid_user_arg(arg):
                self.output(
                    "Usage: /chat <user>  (one username, no spaces; "
                    "type your message on the next line)"
                )
                return True
            await self._cmd_chat(arg)
            return True

        if cmd == "/fingerprint":
            if not is_valid_user_arg(arg):
                self.output("Usage: /fingerprint <user>  (one username, no spaces)")
                return True
            await self._cmd_fingerprint(arg)
            return True

        if cmd == "/group":
            await self._cmd_group(arg)
            return True

        if cmd == "/help":
            self.output(
                "Commands: /register | /reconnect | /chat <user> | /fingerprint <user> | "
                "/group create|add|remove|open|list|members ... | /quit"
            )
            return True

        self.output(f"Unknown command '{cmd}'. Type /help for available commands.")
        return True

    async def _cmd_register(self) -> None:
        if not self.client.transport.authenticated:
            try:
                await self.client.connect(register=True)
                self.output(
                    f"Registered and authenticated as '{self.client.user_id}' "
                    f"({len(self.client.keystore.one_time_keys)} one-time keys)."
                )
            except Exception as exc:
                self.output(f"[register error] {exc}")
            return

        # Already connected: replenish one-time keys (saving sk locally before upload).
        try:
            prekeys = self.client.keystore.generate_one_time_keys(
                self.client.initial_prekeys,
                self.client.kem,
                self.client.sig,
                save=True,
            )
            reg_msg = build_register(
                user_id=self.client.keystore.user_id,
                display_name=self.client.keystore.display_name,
                dsa_pk=self.client.keystore.dsa_pk,
                prekeys=prekeys,
            )
            await self.client.transport.send(reg_msg)
            self.output(
                f"Replenished {len(prekeys)} one-time keys for '{self.client.user_id}'."
            )
        except Exception as exc:
            self.output(f"[replenish error] {exc}")

    async def _cmd_reconnect(self) -> None:
        try:
            await self.client.reconnect(retries=3)
            self.output(f"Reconnected as '{self.client.user_id}'.")
        except Exception as exc:
            self.output(f"[reconnect error] {exc}")

    async def _cmd_chat(self, peer_id: str) -> None:
        if peer_id == self.client.user_id:
            self.output("Cannot start a chat with yourself.")
            return
        if not self.client.transport.authenticated:
            try:
                await self.client.reconnect(retries=1)
                self.output(f"Reconnected as '{self.client.user_id}'.")
            except Exception:
                self.output("Not connected. Run /reconnect or /register first.")
                return

        if peer_id not in self.client.sessions:
            try:
                await self.client.initiate_handshake(peer_id)
            except KeyStoreError as exc:
                if exc.code == ERR_KEY_PINNING_VIOLATION:
                    self._emit_key_change_warning(peer_id, str(exc))
                else:
                    self.output(f"[chat error] {exc}")
                return
            except ClientError as exc:
                if exc.code == ERR_KEY_CONSUMED_OR_MISSING:
                    self.output(
                        f"[chat error] '{peer_id}' has no available one-time keys (or is unknown). "
                        f"Ask '{peer_id}' to reconnect/replenish."
                    )
                elif exc.code == "ERR_RECIPIENT_OFFLINE":
                    self.output(f"[chat error] '{peer_id}' is currently offline.")
                else:
                    self.output(f"[chat error] {exc}")
                return
            except Exception as exc:
                self.output(f"[chat error] {exc}")
                return

        self.active_peer = peer_id
        self.active_group = None
        self.output(f"Active chat set to '{peer_id}'. Type a message to send.")

    async def _cmd_group(self, arg: str) -> None:
        usage = (
            "Usage: /group create <group> <user> [user ...] | /group add <group> <user> | "
            "/group remove <group> <user> | /group open <group> | /group members <group> | /group list"
        )
        parts = arg.split()
        if not parts:
            self.output(usage)
            return
        sub, rest = parts[0].lower(), parts[1:]

        if sub == "list":
            if not self.client.groups:
                self.output("You are not in any groups.")
            for gid, state in sorted(self.client.groups.items()):
                role = "admin" if state.admin_id == self.client.user_id else f"admin: {state.admin_id}"
                self.output(f"  {gid} ({len(state.members)} members, epoch {state.epoch}, {role})")
            return

        if not rest or not all(is_valid_user_arg(p) for p in rest):
            self.output(usage)
            return
        group_id = rest[0]

        if sub == "members":
            state = self.client.groups.get(group_id)
            if state is None:
                self.output(f"[group error] Unknown group '{group_id}'.")
                return
            self.output(
                f"'{group_id}' (epoch {state.epoch}, admin {state.admin_id}): "
                + ", ".join(sorted(state.members))
            )
            return

        if sub == "open":
            if group_id not in self.client.groups:
                self.output(f"[group error] Unknown group '{group_id}'. Use /group list.")
                return
            self.active_group = group_id
            self.active_peer = None
            self.output(f"Active group set to '{group_id}'. Type a message to send to all members.")
            return

        try:
            if sub == "create" and len(rest) >= 2:
                state = await self.client.create_group(group_id, rest[1:])
                self.active_group, self.active_peer = group_id, None
                self.output(
                    f"Created group '{group_id}' with {', '.join(sorted(state.members))}. "
                    "Type a message to send to the group."
                )
            elif sub == "add" and len(rest) == 2:
                await self.client.add_group_member(group_id, rest[1])
            elif sub == "remove" and len(rest) == 2:
                await self.client.remove_group_member(group_id, rest[1])
            else:
                self.output(usage)
        except (ProtocolError, ClientError) as exc:
            self.output(f"[group error] {exc}")

    async def _send_to_active_group(self, line: str) -> None:
        group_id = self.active_group
        assert group_id is not None
        if group_id not in self.client.groups:
            self.output(f"[group] You are no longer in '{group_id}'.")
            self.active_group = None
            return
        try:
            report = await self.client.send_group_message(group_id, line.encode("utf-8"))
        except (ProtocolError, ClientError) as exc:
            self.output(f"[group error] {exc}")
            return
        # Echo our own message in the same format members see, so every pane reads
        # like one group log (the typed prompt line is erased in run()).
        self.output(f"[{group_id}] you: {line}")
        if report.queued:
            self.output(f"[queued for {', '.join(report.queued)} while handshakes complete]")
        if report.failed:
            self.output(f"[group] could not send to {', '.join(sorted(report.failed))}")

    def _format_group_event(self, event: GroupEvent) -> str:
        members = ", ".join(event.members)
        if event.op_type == "GROUP_CREATE":
            return f"[group] {event.admin_id} created '{event.group_id}' with {members}."
        if event.op_type == "GROUP_ADD":
            return f"[group] {event.admin_id} added {event.member_id} to '{event.group_id}' (epoch {event.epoch})."
        if not event.local_is_member:
            return f"[group] {event.admin_id} removed you from '{event.group_id}'."
        return f"[group] {event.admin_id} removed {event.member_id} from '{event.group_id}' (epoch {event.epoch})."

    async def _cmd_fingerprint(self, peer_id: str) -> None:
        peer_pk = self.client.keystore.pinned_contacts.get(peer_id)
        if peer_pk is None:
            if not self.client.transport.authenticated:
                self.output(f"No pinned key for '{peer_id}' and not connected.")
                return
            try:
                identity = await self.client.fetch_identity(peer_id)
                peer_pk = identity["dsa_pk"]
            except Exception as exc:
                self.output(f"[fingerprint error] {exc}")
                return

        fp = self.client.keystore.safety_number_for(peer_id, peer_dsa_pk=peer_pk)
        status = "pinned" if peer_id in self.client.keystore.pinned_contacts else "unpinned"
        self.output(f"Safety number with '{peer_id}' ({status}): {fp}")

    async def _incoming_loop(self) -> None:
        try:
            while self.running:
                peer_id, plaintext, group_id = await self.client.incoming_messages.get()
                text = plaintext.decode("utf-8", errors="replace")
                if group_id is None:
                    self.output(f"[{peer_id}] {text}")
                else:
                    self.output(f"[{group_id}] {peer_id}: {text}")
        except asyncio.CancelledError:
            raise

    async def _group_events_loop(self) -> None:
        try:
            while self.running:
                event = await self.client.group_events.get()
                if not event.local_is_member and self.active_group == event.group_id:
                    self.active_group = None
                if event.op_type == "GROUP_CREATE" and event.admin_id == self.client.user_id:
                    # /group create already printed its own confirmation; this is the
                    # relay echo of our own op, so don't announce it a second time.
                    continue
                self.output(self._format_group_event(event))
        except asyncio.CancelledError:
            raise

    async def _alerts_loop(self) -> None:
        try:
            while self.running:
                peer_id, code, detail = await self.client.security_alerts.get()
                if code == ERR_KEY_PINNING_VIOLATION:
                    self._emit_key_change_warning(peer_id, detail)
                elif code == ERR_SESSION_CLOSED:
                    self.output("\n[relay] Disconnected from server. Use /reconnect once server is back.")
                elif code == "ERR_RECIPIENT_OFFLINE":
                    self.output(f"\n[relay] {detail}")
                else:
                    self.output(f"\n[ALERT:{code}] ({peer_id}) {detail}")
        except asyncio.CancelledError:
            raise

    async def run(
        self,
        *,
        auto_connect: bool = True,
        register_on_connect: bool = False,
    ) -> None:
        """Run the interactive prompt_toolkit event loop."""
        self.running = True
        if auto_connect and not self.client.transport.authenticated:
            await self.client.connect(register=register_on_connect)
            self.output(
                f"Connected as '{self.client.user_id}' "
                f"({'registered' if register_on_connect else 'authenticated'})."
            )

        session: PromptSession[str] = PromptSession()
        incoming_task = asyncio.create_task(self._incoming_loop(), name="qc-cli-incoming")
        alerts_task = asyncio.create_task(self._alerts_loop(), name="qc-cli-alerts")
        group_task = asyncio.create_task(self._group_events_loop(), name="qc-cli-groups")
        try:
            with patch_stdout(raw=True):
                while self.running:
                    if self.active_group:
                        prompt_label = f"{self.client.user_id}#{self.active_group}> "
                    elif self.active_peer:
                        prompt_label = f"{self.client.user_id}->{self.active_peer}> "
                    else:
                        prompt_label = f"{self.client.user_id}> "
                    # In a group, erase the typed line: messages are echoed back as
                    # "[group] you: ..." and commands are re-printed below.
                    in_group = self.active_group is not None
                    session.app.erase_when_done = in_group
                    try:
                        line = await session.prompt_async(prompt_label)
                    except (EOFError, KeyboardInterrupt):
                        break
                    if in_group and line.strip().startswith("/"):
                        self.output(f"{prompt_label}{line.strip()}")
                    if not await self.handle_line(line):
                        break
        finally:
            self.running = False
            for task in (incoming_task, alerts_task, group_task):
                task.cancel()
            await asyncio.gather(incoming_task, alerts_task, group_task, return_exceptions=True)
            await self.client.close()


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="QuantumChat Post-Quantum E2EE CLI")
    parser.add_argument("--user", required=True, help="Local user_id (e.g. alice)")
    parser.add_argument("--display-name", default=None, help="Display name (defaults to --user)")
    parser.add_argument(
        "--url",
        default="ws://127.0.0.1:8000/ws",
        help="Relay WebSocket URL (default: ws://127.0.0.1:8000/ws)",
    )
    parser.add_argument(
        "--keystore",
        default=None,
        help="Path to encrypted local keystore (default: ~/.quantumchat/<user>.keystore)",
    )
    parser.add_argument(
        "--passphrase",
        default=None,
        help="Keystore passphrase (prompted securely if omitted)",
    )
    parser.add_argument(
        "--register",
        action="store_true",
        help="Register user and upload initial one-time keys on startup",
    )
    parser.add_argument(
        "--kem",
        default="ML-KEM-768",
        choices=("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"),
        help="ML-KEM parameter set (default: ML-KEM-768)",
    )
    return parser.parse_args(argv)


async def _async_main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    display_name = args.display_name or args.user
    ks_path = (
        Path(args.keystore)
        if args.keystore
        else Path.home() / ".quantumchat" / f"{args.user}.keystore"
    )
    passphrase = args.passphrase if args.passphrase is not None else getpass.getpass("Keystore passphrase: ")

    sig = MLDSA65()
    kem = MLKEMProvider(args.kem)
    try:
        keystore, created = load_or_create_keystore(
            ks_path,
            passphrase,
            args.user,
            display_name,
            sig,
        )
    except KeyStoreError as exc:
        print(f"Keystore error: {exc}")
        raise SystemExit(1) from exc

    client = QuantumChatClient(ClientConfig(url=args.url), keystore, kem=kem, sig=sig)
    cli = QuantumChatCLI(client)
    try:
        await cli.run(
            auto_connect=True,
            register_on_connect=bool(args.register or created),
        )
    except ClientError as exc:
        print(f"Connection error: {exc}")
        raise SystemExit(1) from exc
    finally:
        keystore.close()


def main(argv: list[str] | None = None) -> None:
    """Entry point for ``python -m client.cli``."""
    asyncio.run(_async_main(argv))


if __name__ == "__main__":
    main()
