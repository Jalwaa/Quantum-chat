"""Group membership service for the relay (Phase 5, Day 20).

The relay stores group membership for routing only. It never sees group keys or plaintext:
pairwise fan-out reuses each pair's existing end-to-end session. Membership operations are
admin-signed (see :mod:`protocol.group`); the relay verifies the signature, enforces that
only the group's admin may change membership, and requires the epoch to advance by exactly
one so stale or replayed operations are rejected.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from crypto.signatures.base import Signature
from crypto.signatures.ed25519 import Ed25519
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_UNAUTHORIZED_GROUP_OP
from protocol.group import (
    ERR_INVALID_GROUP_OP,
    ERR_UNKNOWN_GROUP,
    GroupError,
    check_group_op_structure,
    verify_group_op,
)
from server.models import Group, GroupMember, User


class GroupService:
    """Applies verified membership operations and answers routing questions."""

    def __init__(
        self,
        sig_provider: Signature | None = None,
        *,
        allow_benchmark_algorithms: bool = False,
    ) -> None:
        self._sig = sig_provider or MLDSA65()
        self._ed25519 = Ed25519() if allow_benchmark_algorithms else None

    def apply_op(self, db: Session, msg: dict[str, Any], *, authenticated_user_id: str) -> list[str]:
        """Validate and persist a GROUP_CREATE/ADD/REMOVE message.

        Returns the user_ids that must be notified: every member after the change, plus the
        removed member for GROUP_REMOVE. Raises :class:`GroupError` on any violation.
        """
        if msg["admin_id"] != authenticated_user_id:
            raise GroupError(
                "Only the group admin may send group membership operations.",
                code=ERR_UNAUTHORIZED_GROUP_OP,
            )
        check_group_op_structure(msg)

        admin = db.scalar(select(User).where(User.user_id == msg["admin_id"]))
        if admin is None:
            raise GroupError(f"Unknown admin '{msg['admin_id']}'.")
        verifier: Signature = self._sig
        if (
            self._ed25519 is not None
            and len(admin.dsa_pk) == self._ed25519.public_key_length
        ):
            verifier = self._ed25519
        verify_group_op(msg, bytes(admin.dsa_pk), verifier)

        try:
            if msg["type"] == "GROUP_CREATE":
                recipients = self._create(db, msg)
            else:
                recipients = self._change(db, msg)
            db.commit()
            return recipients
        except IntegrityError as exc:
            # e.g. two concurrent GROUP_CREATEs for the same name: report it as a rejected
            # op instead of letting a database error drop the sender's connection.
            db.rollback()
            raise GroupError(
                f"Group '{msg['group_id']}' conflicts with existing group data.",
                code=ERR_INVALID_GROUP_OP,
            ) from exc
        except Exception:
            db.rollback()
            raise

    def _require_registered(self, db: Session, user_ids: set[str]) -> None:
        found = set(db.scalars(select(User.user_id).where(User.user_id.in_(user_ids))))
        missing = sorted(user_ids - found)
        if missing:
            raise GroupError(f"Unknown user(s) in group: {', '.join(missing)}.")

    def _create(self, db: Session, msg: dict[str, Any]) -> list[str]:
        group_id = msg["group_id"]
        if db.scalar(select(Group.id).where(Group.group_id == group_id)) is not None:
            raise GroupError(f"Group '{group_id}' already exists.")
        members = set(msg["members"])
        self._require_registered(db, members)

        db.add(Group(group_id=group_id, admin_id=msg["admin_id"], epoch=0))
        db.flush()
        for user_id in sorted(members):
            db.add(GroupMember(group_id=group_id, user_id=user_id, joined_epoch=0))
        return sorted(members)

    def _change(self, db: Session, msg: dict[str, Any]) -> list[str]:
        group_id = msg["group_id"]
        group = db.scalar(select(Group).where(Group.group_id == group_id))
        if group is None:
            raise GroupError(f"Unknown group '{group_id}'.", code=ERR_UNKNOWN_GROUP)
        if group.admin_id != msg["admin_id"]:
            raise GroupError(
                f"Only the admin of '{group_id}' may change its membership.",
                code=ERR_UNAUTHORIZED_GROUP_OP,
            )

        current_epoch = group.epoch
        if msg["epoch"] != current_epoch + 1:
            raise GroupError(
                f"Group '{group_id}' is at epoch {current_epoch}; "
                f"expected epoch {current_epoch + 1}, got {msg['epoch']}."
            )

        current = set(db.scalars(select(GroupMember.user_id).where(GroupMember.group_id == group_id)))
        member_id = msg["member_id"]
        new_members = set(msg["members"])

        if msg["type"] == "GROUP_ADD":
            if member_id in current:
                raise GroupError(f"'{member_id}' is already a member of '{group_id}'.")
            self._require_registered(db, {member_id})
            expected = current | {member_id}
        else:
            if member_id not in current:
                raise GroupError(f"'{member_id}' is not a member of '{group_id}'.")
            expected = current - {member_id}

        if new_members != expected:
            raise GroupError(
                "Signed member list does not match the relay's membership for this change.",
                code=ERR_INVALID_GROUP_OP,
            )

        # Optimistic concurrency: only advance if nobody else changed the epoch meanwhile.
        result = db.execute(
            update(Group)
            .where(Group.group_id == group_id, Group.epoch == current_epoch)
            .values(epoch=msg["epoch"])
        )
        if result.rowcount != 1:
            raise GroupError(f"Concurrent membership change on '{group_id}'; retry.")

        if msg["type"] == "GROUP_ADD":
            db.add(GroupMember(group_id=group_id, user_id=member_id, joined_epoch=msg["epoch"]))
            return sorted(new_members)

        member_row = db.scalar(
            select(GroupMember).where(
                GroupMember.group_id == group_id, GroupMember.user_id == member_id
            )
        )
        db.delete(member_row)
        return sorted(new_members | {member_id})

    def is_route_allowed(self, db: Session, group_id: str, sender: str, receiver: str) -> bool:
        """Return True only if both ``sender`` and ``receiver`` are current members of the group."""
        rows = set(
            db.scalars(
                select(GroupMember.user_id).where(
                    GroupMember.group_id == group_id,
                    GroupMember.user_id.in_({sender, receiver}),
                )
            )
        )
        return sender in rows and receiver in rows


def apply_group_op_sync(
    session_factory: sessionmaker[Session],
    group_service: GroupService,
    msg: dict[str, Any],
    *,
    authenticated_user_id: str,
) -> list[str]:
    """Run :meth:`GroupService.apply_op` inside a short-lived DB session."""
    with session_factory() as db:
        return group_service.apply_op(db, msg, authenticated_user_id=authenticated_user_id)


def is_group_route_allowed_sync(
    session_factory: sessionmaker[Session],
    group_service: GroupService,
    group_id: str,
    sender: str,
    receiver: str,
) -> bool:
    """Run :meth:`GroupService.is_route_allowed` inside a short-lived DB session."""
    with session_factory() as db:
        return group_service.is_route_allowed(db, group_id, sender, receiver)
