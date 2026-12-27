"""Admin-signed group membership operations (SPEC Section 11.2, Phase 5).

Every membership change (``GROUP_CREATE`` / ``GROUP_ADD`` / ``GROUP_REMOVE``) carries the
complete resulting member list and the admin's ML-DSA-65 signature over a canonical,
length-prefixed encoding of the operation. The relay verifies the signature before storing
membership, and every client verifies it again before trusting the member list, so a
malicious relay cannot add or remove group members on its own.

``epoch`` is 0 at creation and increases by exactly 1 on every add/remove, which lets
clients and the relay reject stale or replayed membership operations.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Protocol

from protocol.encoding import enc
from protocol.errors import ERR_INVALID_SIGNATURE, ProtocolError
from protocol.messages import MAX_GROUP_MEMBERS

GROUP_OP_DOMAIN = "QuantumChat-group-v1"
GROUP_OP_TYPES: frozenset[str] = frozenset({"GROUP_CREATE", "GROUP_ADD", "GROUP_REMOVE"})
MIN_GROUP_MEMBERS = 2

ERR_INVALID_GROUP_OP = "ERR_INVALID_GROUP_OP"
ERR_UNKNOWN_GROUP = "ERR_UNKNOWN_GROUP"


class GroupError(ProtocolError):
    """Raised when a group membership operation is malformed, stale, or unauthorized."""

    def __init__(self, message: str, code: str = ERR_INVALID_GROUP_OP) -> None:
        super().__init__(message, code=code)


class _Signer(Protocol):
    def sign(self, sk: bytes, msg: bytes) -> bytes: ...

    def verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool: ...


@dataclass(frozen=True, slots=True)
class GroupState:
    """A verified view of one group's membership at a given epoch."""

    group_id: str
    admin_id: str
    epoch: int
    members: frozenset[str]

    def others(self, local_id: str) -> list[str]:
        """Return the members other than ``local_id`` in a stable order (fan-out targets)."""
        return sorted(m for m in self.members if m != local_id)


def canonical_members(members: Iterable[str]) -> list[str]:
    """Return members as a sorted list; raises on duplicates."""
    member_list = list(members)
    if len(set(member_list)) != len(member_list):
        raise GroupError("Group member list contains duplicates.")
    return sorted(member_list)


def group_op_signing_payload(
    op_type: str,
    group_id: str,
    epoch: int,
    admin_id: str,
    members: Iterable[str],
    member_id: str | None = None,
) -> bytes:
    """Canonical bytes the admin signs for a membership operation.

    Fields are length-prefixed (SPEC Section 7) and the member list is sorted, so the
    payload is unambiguous and independent of list order.
    """
    if op_type not in GROUP_OP_TYPES:
        raise GroupError(f"Unsupported group operation type {op_type!r}.")
    ordered = canonical_members(members)
    return enc(
        GROUP_OP_DOMAIN,
        op_type,
        group_id,
        epoch,
        admin_id,
        member_id or "",
        len(ordered),
        *ordered,
    )


def check_group_op_structure(msg: dict[str, Any]) -> None:
    """Check the semantic invariants of a validated GROUP_CREATE/ADD/REMOVE message.

    Structural typing is done by :func:`protocol.messages.validate_message`; this checks the
    relationships between fields that both the relay and clients rely on.
    """
    op_type = msg["type"]
    if op_type not in GROUP_OP_TYPES:
        raise GroupError(f"Unsupported group operation type {op_type!r}.")

    members = set(canonical_members(msg["members"]))
    if not MIN_GROUP_MEMBERS <= len(members) <= MAX_GROUP_MEMBERS:
        raise GroupError(
            f"A group must have between {MIN_GROUP_MEMBERS} and {MAX_GROUP_MEMBERS} members."
        )
    if msg["admin_id"] not in members:
        raise GroupError("The group admin must be a member of the group.")

    if op_type == "GROUP_CREATE":
        if msg["epoch"] != 0:
            raise GroupError("GROUP_CREATE must use epoch 0.")
        return

    if msg["epoch"] < 1:
        raise GroupError(f"{op_type} must use an epoch of at least 1.")
    member_id = msg["member_id"]
    if member_id == msg["admin_id"]:
        raise GroupError("The admin cannot add or remove themselves.")
    if op_type == "GROUP_ADD" and member_id not in members:
        raise GroupError("GROUP_ADD member list must include the added member.")
    if op_type == "GROUP_REMOVE" and member_id in members:
        raise GroupError("GROUP_REMOVE member list must not include the removed member.")


def _payload_for(msg: dict[str, Any]) -> bytes:
    return group_op_signing_payload(
        msg["type"],
        msg["group_id"],
        msg["epoch"],
        msg["admin_id"],
        msg["members"],
        msg.get("member_id"),
    )


def sign_group_op(msg: dict[str, Any], admin_dsa_sk: bytes, sig: _Signer) -> bytes:
    """Return the admin's signature over ``msg`` (any existing ``signature`` is ignored)."""
    return sig.sign(bytes(admin_dsa_sk), _payload_for(msg))


def verify_group_op(msg: dict[str, Any], admin_dsa_pk: bytes, sig: _Signer) -> None:
    """Raise :class:`GroupError` unless ``msg['signature']`` is the admin's valid signature."""
    if not sig.verify(bytes(admin_dsa_pk), _payload_for(msg), msg["signature"]):
        raise GroupError(
            f"Invalid admin signature on {msg['type']} for group '{msg['group_id']}'.",
            code=ERR_INVALID_SIGNATURE,
        )


def apply_group_op(current: GroupState | None, msg: dict[str, Any]) -> GroupState:
    """Return the new :class:`GroupState` after a *verified* membership operation.

    Rejects operations whose admin differs from the known admin and operations that do
    not move the epoch forward (stale or replayed). The member list in ``msg`` is a full
    snapshot, so a client that missed earlier operations still converges.
    """
    check_group_op_structure(msg)
    if current is not None:
        if current.group_id != msg["group_id"]:
            raise GroupError("Group operation applied to the wrong group.")
        if msg["admin_id"] != current.admin_id:
            raise GroupError(
                f"Group '{current.group_id}' admin is '{current.admin_id}', "
                f"not '{msg['admin_id']}'."
            )
        if msg["epoch"] <= current.epoch:
            raise GroupError(
                f"Stale group operation: epoch {msg['epoch']} <= current epoch {current.epoch}."
            )
    return GroupState(
        group_id=msg["group_id"],
        admin_id=msg["admin_id"],
        epoch=msg["epoch"],
        members=frozenset(msg["members"]),
    )
