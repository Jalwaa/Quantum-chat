"""Phase 5 (Day 20) tests for the relay's GroupService: admin-only, signed, epoch-ordered."""

from __future__ import annotations

from pathlib import Path

import pytest

from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_INVALID_SIGNATURE, ERR_UNAUTHORIZED_GROUP_OP
from protocol.group import ERR_INVALID_GROUP_OP, ERR_UNKNOWN_GROUP, GroupError, sign_group_op
from protocol.messages import build_group_change, build_group_create
from server.database import create_db_engine, create_session_factory, init_db
from server.models import Group, GroupMember, User
from server.services.group_service import GroupService

USERS = ("alice", "bob", "carol", "dave", "mallory")


@pytest.fixture(scope="module")
def sig() -> MLDSA65:
    return MLDSA65()


@pytest.fixture(scope="module")
def keys(sig: MLDSA65) -> dict[str, tuple[bytes, bytes]]:
    return {u: sig.keygen() for u in USERS}


@pytest.fixture()
def db(tmp_path: Path, keys):
    engine = create_db_engine(f"sqlite:///{tmp_path / 'groups.db'}")
    init_db(engine)
    factory = create_session_factory(engine)
    with factory() as session:
        for user_id, (pk, _) in keys.items():
            session.add(User(user_id=user_id, display_name=user_id, dsa_pk=pk))
        session.commit()
        yield session
    engine.dispose()


def _create(sig, keys, members, admin="alice", group_id="g1"):
    unsigned = {"type": "GROUP_CREATE", "group_id": group_id, "epoch": 0, "admin_id": admin, "members": sorted(members)}
    return build_group_create(group_id, admin, sorted(members), sign_group_op(unsigned, keys[admin][1], sig))


def _change(sig, keys, op, epoch, member, members, admin="alice", signer=None):
    unsigned = {
        "type": op,
        "group_id": "g1",
        "epoch": epoch,
        "admin_id": admin,
        "member_id": member,
        "members": sorted(members),
    }
    signature = sign_group_op(unsigned, keys[signer or admin][1], sig)
    return build_group_change(op, "g1", epoch, admin, member, sorted(members), signature)


def test_create_stores_membership_and_notifies_all_members(db, sig, keys) -> None:
    service = GroupService(sig)
    recipients = service.apply_op(db, _create(sig, keys, ["alice", "bob", "carol"]), authenticated_user_id="alice")
    assert recipients == ["alice", "bob", "carol"]
    group = db.query(Group).filter_by(group_id="g1").one()
    assert group.admin_id == "alice" and group.epoch == 0
    assert {m.user_id for m in db.query(GroupMember).filter_by(group_id="g1")} == {"alice", "bob", "carol"}


def test_only_the_authenticated_admin_can_send_ops(db, sig, keys) -> None:
    service = GroupService(sig)
    msg = _create(sig, keys, ["alice", "bob", "carol"])
    with pytest.raises(GroupError) as exc:
        service.apply_op(db, msg, authenticated_user_id="bob")
    assert exc.value.code == ERR_UNAUTHORIZED_GROUP_OP


def test_forged_signature_is_rejected(db, sig, keys) -> None:
    service = GroupService(sig)
    forged = _create(sig, keys, ["alice", "bob"], admin="mallory")
    forged = dict(forged, admin_id="alice", members=["alice", "bob", "mallory"])
    with pytest.raises(GroupError) as exc:
        service.apply_op(db, forged, authenticated_user_id="alice")
    assert exc.value.code == ERR_INVALID_SIGNATURE


def test_unknown_member_and_duplicate_group_rejected(db, sig, keys) -> None:
    service = GroupService(sig)
    with pytest.raises(GroupError, match="Unknown user"):
        service.apply_op(db, _create(sig, keys, ["alice", "nobody"]), authenticated_user_id="alice")
    service.apply_op(db, _create(sig, keys, ["alice", "bob"]), authenticated_user_id="alice")
    with pytest.raises(GroupError, match="already exists"):
        service.apply_op(db, _create(sig, keys, ["alice", "carol"]), authenticated_user_id="alice")


def test_concurrent_create_of_same_group_is_a_rejected_op_not_a_crash(db, sig, keys) -> None:
    """A competing GROUP_CREATE lands between the existence check and the insert."""

    class RacingService(GroupService):
        def _require_registered(self, session, user_ids):
            super()._require_registered(session, user_ids)
            with create_session_factory(session.get_bind())() as other:
                other.add(Group(group_id="g1", admin_id="bob", epoch=0))
                other.commit()

    with pytest.raises(GroupError) as exc:
        RacingService(sig).apply_op(db, _create(sig, keys, ["alice", "bob"]), authenticated_user_id="alice")
    assert exc.value.code == ERR_INVALID_GROUP_OP
    # The losing create was rolled back; the session is still usable.
    assert db.query(Group).filter_by(group_id="g1").one().admin_id == "bob"


def test_non_admin_member_cannot_change_someone_elses_group(db, sig, keys) -> None:
    service = GroupService(sig)
    service.apply_op(db, _create(sig, keys, ["alice", "bob", "mallory"]), authenticated_user_id="alice")
    # mallory is a member and signs a valid op as herself, but she is not the group's admin.
    hijack = _change(sig, keys, "GROUP_ADD", 1, "dave", ["alice", "bob", "mallory", "dave"], admin="mallory")
    with pytest.raises(GroupError) as exc:
        service.apply_op(db, hijack, authenticated_user_id="mallory")
    assert exc.value.code == ERR_UNAUTHORIZED_GROUP_OP


def test_add_and_remove_advance_epoch_and_check_member_list(db, sig, keys) -> None:
    service = GroupService(sig)
    service.apply_op(db, _create(sig, keys, ["alice", "bob", "carol"]), authenticated_user_id="alice")

    # Wrong epoch (replayed or skipped) is rejected.
    with pytest.raises(GroupError, match="expected epoch 1"):
        service.apply_op(
            db, _change(sig, keys, "GROUP_ADD", 2, "dave", ["alice", "bob", "carol", "dave"]), authenticated_user_id="alice"
        )
    # A signed list that disagrees with the relay's view is rejected.
    with pytest.raises(GroupError) as exc:
        service.apply_op(db, _change(sig, keys, "GROUP_ADD", 1, "dave", ["alice", "dave"]), authenticated_user_id="alice")
    assert exc.value.code == ERR_INVALID_GROUP_OP

    added = service.apply_op(
        db, _change(sig, keys, "GROUP_ADD", 1, "dave", ["alice", "bob", "carol", "dave"]), authenticated_user_id="alice"
    )
    assert added == ["alice", "bob", "carol", "dave"]

    removed = service.apply_op(
        db, _change(sig, keys, "GROUP_REMOVE", 2, "carol", ["alice", "bob", "dave"]), authenticated_user_id="alice"
    )
    # The removed member is notified too, so their client drops the group.
    assert removed == ["alice", "bob", "carol", "dave"]
    assert db.query(Group).filter_by(group_id="g1").one().epoch == 2

    # Replaying the epoch-1 ADD after the removal is rejected.
    with pytest.raises(GroupError, match="expected epoch 3"):
        service.apply_op(
            db, _change(sig, keys, "GROUP_ADD", 1, "dave", ["alice", "bob", "carol", "dave"]), authenticated_user_id="alice"
        )


def test_change_to_unknown_group(db, sig, keys) -> None:
    with pytest.raises(GroupError) as exc:
        GroupService(sig).apply_op(
            db, _change(sig, keys, "GROUP_ADD", 1, "bob", ["alice", "bob"]), authenticated_user_id="alice"
        )
    assert exc.value.code == ERR_UNKNOWN_GROUP


def test_routing_allowed_only_between_current_members(db, sig, keys) -> None:
    service = GroupService(sig)
    service.apply_op(db, _create(sig, keys, ["alice", "bob", "carol"]), authenticated_user_id="alice")
    assert service.is_route_allowed(db, "g1", "alice", "carol")
    assert not service.is_route_allowed(db, "g1", "alice", "dave")
    assert not service.is_route_allowed(db, "g1", "dave", "alice")
    assert not service.is_route_allowed(db, "nope", "alice", "bob")

    service.apply_op(db, _change(sig, keys, "GROUP_REMOVE", 1, "carol", ["alice", "bob"]), authenticated_user_id="alice")
    assert not service.is_route_allowed(db, "g1", "alice", "carol")
    assert not service.is_route_allowed(db, "g1", "carol", "bob")
