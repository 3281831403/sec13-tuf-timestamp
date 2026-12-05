"""Public smoke tests for TUF metadata admission."""

from __future__ import annotations

import hashlib
import json

import pytest

from tufstamp import (
    STAGES,
    check_snapshot,
    check_targets,
    check_timestamp,
    judge_policy,
    metadata_digest,
    parse_root,
    profile,
    role_name,
    run_update,
)

D1 = "a" * 64
D2 = "b" * 64
D3 = "c" * 64
TAR = "dist/app.tar"


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def declared(document):
    body = canonical(document)
    return {"version": document["version"], "length": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def root_doc(version=3, expires=5000, thresholds=None):
    roles = {"root": 2, "timestamp": 2, "snapshot": 2, "targets": 2}
    roles.update(thresholds or {})
    return {"_type": "root", "version": version, "expires": expires, "roles": roles}


def targets_doc(entries=None, version=6, expires=900):
    if entries is None:
        entries = {TAR: {"length": 11, "sha256": D1}}
    return {"_type": "targets", "version": version, "expires": expires, "targets": entries}


def snapshot_doc(targets=None, version=4, expires=900):
    if targets is None:
        targets = targets_doc()
    return {"_type": "snapshot", "version": version, "expires": expires, "meta": {"targets.json": declared(targets)}}


def timestamp_doc(snapshot=None, version=5, expires=900):
    if snapshot is None:
        snapshot = snapshot_doc()
    return {"_type": "timestamp", "version": version, "expires": expires, "meta": {"snapshot.json": declared(snapshot)}}


def bundle():
    targets = targets_doc()
    snapshot = snapshot_doc(targets)
    timestamp = timestamp_doc(snapshot)
    return root_doc(), timestamp, snapshot, targets


def updater():
    root, timestamp, snapshot, targets = bundle()
    state = check_timestamp(parse_root(root), timestamp, now=0)
    state = check_snapshot(state, snapshot, now=0)
    return check_targets(state, targets, now=0)


def chain_of(now=0):
    root, timestamp, snapshot, targets = bundle()
    return run_update(root, timestamp, snapshot, targets, "relaxed", now=now)


def test_profile_roles_and_root_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["roles"] == ["root", "timestamp", "snapshot", "targets"]
    assert front["max_targets"] == 16

    assert role_name("snapshot") == "snapshot"
    for bad in ("Snapshot", "TIMESTAMP", "targets.json", "delegated", ""):
        with pytest.raises(ValueError):
            role_name(bad)

    parsed = parse_root(root_doc())
    assert parsed["state"] == "root" and parsed["stages"] == list(STAGES[:1])
    assert parsed["thresholds"] == {"root": 2, "timestamp": 2, "snapshot": 2, "targets": 2}
    assert parsed["version"] == 3 and parsed["expires"] == 5000

    for bad in (
        dict(root_doc(), _type="Root"),
        dict(root_doc(), version=0),
        dict(root_doc(), roles={"root": 2}),
        dict(root_doc(), roles={"root": 2, "timestamp": 2, "snapshot": 2, "targets": 0}),
        dict(root_doc(), roles={"root": 2, "timestamp": 2, "snapshot": 2, "targets": 4}),
        dict(root_doc(), extra="x"),
    ):
        with pytest.raises(ValueError):
            parse_root(bad)


def test_timestamp_lock_and_expiry():
    root = parse_root(root_doc())
    timestamp = timestamp_doc()
    state = check_timestamp(root, timestamp, now=0, locked=4)
    assert state["state"] == "timestamp" and state["stages"] == list(STAGES[:2])
    assert state["versions"] == {"timestamp": 5}
    assert state["snapshotDeclared"]["version"] == 4

    with pytest.raises(ValueError):
        check_timestamp(root, timestamp, now=0, locked=5)
    with pytest.raises(ValueError):
        check_timestamp(root, timestamp, now=900)
    assert check_timestamp(root, timestamp, now=899)["versions"] == {"timestamp": 5}
    with pytest.raises(ValueError):
        check_timestamp(root, dict(timestamp, meta={"targets.json": timestamp["meta"]["snapshot.json"]}), now=0)
    with pytest.raises(ValueError):
        check_timestamp(root, dict(timestamp, meta={}), now=0)
    with pytest.raises(ValueError):
        check_timestamp(root, dict(timestamp, _type="snapshot"), now=0)


def test_snapshot_declaration_and_metadata_bytes():
    state = check_timestamp(parse_root(root_doc()), timestamp_doc(), now=0)
    snapshot = snapshot_doc()
    checked = check_snapshot(state, snapshot, now=0)
    assert checked["state"] == "snapshot" and checked["stages"] == list(STAGES[:3])
    assert checked["versions"] == {"timestamp": 5, "snapshot": 4}
    assert metadata_digest(snapshot) == hashlib.sha256(canonical(snapshot)).hexdigest()

    wrong_version = timestamp_doc(snapshot)
    wrong_version["meta"]["snapshot.json"]["version"] = 9
    with pytest.raises(ValueError):
        check_snapshot(check_timestamp(parse_root(root_doc()), wrong_version, now=0), snapshot, now=0)

    longer = timestamp_doc(snapshot)
    longer["meta"]["snapshot.json"]["length"] = longer["meta"]["snapshot.json"]["length"] + 1
    with pytest.raises(ValueError):
        check_snapshot(check_timestamp(parse_root(root_doc()), longer, now=0), snapshot, now=0)

    tail = timestamp_doc(snapshot)
    digest = tail["meta"]["snapshot.json"]["sha256"]
    tail["meta"]["snapshot.json"]["sha256"] = digest[:-8] + ("00000000" if digest[-8:] != "00000000" else "11111111")
    with pytest.raises(ValueError):
        check_snapshot(check_timestamp(parse_root(root_doc()), tail, now=0), snapshot, now=0)

    with pytest.raises(ValueError):
        check_snapshot(state, dict(snapshot, meta={"snapshot.json": snapshot["meta"]["targets.json"]}), now=0)
    with pytest.raises(ValueError):
        check_snapshot(state, snapshot, now=900)


def test_targets_declaration_and_entries():
    root, timestamp, snapshot, targets = bundle()
    base = check_snapshot(check_timestamp(parse_root(root), timestamp, now=0), snapshot, now=0)
    state = check_targets(base, targets, now=0)
    assert state["state"] == "targets" and state["stages"] == list(STAGES[:4])
    assert state["targets"] == {TAR: {"length": 11, "sha256": D1}}
    assert state["versions"] == {"timestamp": 5, "snapshot": 4, "targets": 6}

    mismatch = declared(targets)
    mismatch["version"] = 8
    skewed_snapshot = {"_type": "snapshot", "version": 4, "expires": 900, "meta": {"targets.json": mismatch}}
    skewed = check_snapshot(
        check_timestamp(parse_root(root), timestamp_doc(skewed_snapshot), now=0), skewed_snapshot, now=0
    )
    with pytest.raises(ValueError):
        check_targets(skewed, targets, now=0)

    with pytest.raises(ValueError):
        check_targets(base, dict(targets, targets={TAR: {"length": 11, "sha256": D1.upper()}}), now=0)
    with pytest.raises(ValueError):
        check_targets(base, dict(targets, targets={"../escape": {"length": 11, "sha256": D1}}), now=0)
    with pytest.raises(ValueError):
        check_targets(base, targets, now=0, locked=6)


def test_policy_and_accepted_verdict():
    state = updater()
    judged = judge_policy(state, "relaxed", now=0)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:5])
    assert judged["weak"] == []

    weak = updater()
    weak["thresholds"]["snapshot"] = 1
    loose = judge_policy(weak, "relaxed", now=0)
    assert loose["weak"] == ["snapshot"]
    with pytest.raises(ValueError):
        judge_policy(weak, "strict", now=0)
    with pytest.raises(ValueError):
        judge_policy(state, "relaxed", now=0, floor=4)
    with pytest.raises(ValueError):
        judge_policy(state, "loose", now=0)

    accepted = chain_of()
    assert accepted["state"] == "accepted" and accepted["stages"] == list(STAGES)
    assert accepted["versions"] == {"timestamp": 5, "snapshot": 4, "targets": 6}
    assert accepted["targets"] == [{"path": TAR, "sha256": D1}]
    expected = "|".join(
        f"{role}={version}={digest}"
        for role, version, digest in (
            ("root", 3, ""),
            ("timestamp", 5, hashlib.sha256(canonical(bundle()[1])).hexdigest()),
            ("snapshot", 4, hashlib.sha256(canonical(bundle()[2])).hexdigest()),
            ("targets", 6, hashlib.sha256(canonical(bundle()[3])).hexdigest()),
        )
    )
    assert accepted["digest"] == hashlib.sha256(expected.encode("ascii")).hexdigest()

    refused = run_update(*bundle(), "relaxed", now=900)
    assert refused["state"] == "rejected" and refused["stage"] == "timestamp"
    assert refused["stages"] == list(STAGES[:2])
    assert refused["roles"] == [] and refused["targets"] == [] and refused["digest"] == ""