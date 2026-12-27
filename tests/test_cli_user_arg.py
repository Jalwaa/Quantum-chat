"""Tests for /chat and /fingerprint username validation in the CLI."""

from __future__ import annotations

import asyncio

import pytest

from client.cli import QuantumChatCLI, is_valid_user_arg
from protocol.messages import MAX_ID_LENGTH


@pytest.mark.parametrize("arg", ["alice", "bob_2", "user.name", "a" * MAX_ID_LENGTH])
def test_valid_user_args(arg: str) -> None:
    assert is_valid_user_arg(arg)


@pytest.mark.parametrize(
    "arg",
    [
        "",
        "alice\nHi Alice! Received securely with ML-KEM-768.",  # multi-line paste
        "alice\r\nhello",
        "alice hello",
        "alice\thello",
        "alice\x00",
        "a" * (MAX_ID_LENGTH + 1),
    ],
)
def test_invalid_user_args(arg: str) -> None:
    assert not is_valid_user_arg(arg)


class _ClientMustNotBeUsed:
    """Any attribute access fails the test: invalid input must not reach the client."""

    def __getattr__(self, name: str):
        raise AssertionError(f"client.{name} accessed for invalid input")


@pytest.mark.parametrize("cmd", ["/chat", "/fingerprint"])
def test_multiline_paste_is_rejected_locally(cmd: str) -> None:
    out: list[str] = []
    cli = QuantumChatCLI(_ClientMustNotBeUsed(), output_fn=out.append)

    keep_running = asyncio.run(cli.handle_line(f"{cmd} alice\nHi Alice!"))

    assert keep_running is True
    assert cli.active_peer is None
    assert len(out) == 1 and out[0].startswith(f"Usage: {cmd} <user>")
