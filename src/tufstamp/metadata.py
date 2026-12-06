"""TUF metadata admission: timestamp, snapshot, targets and rollback limits."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid tuf metadata"
STAGES = ("root", "timestamp", "snapshot", "targets", "policy", "verdict")
POLICIES = ("strict", "relaxed")
ROLES = ("root", "timestamp", "snapshot", "targets")
META_NAMES = ("snapshot.json", "targets.json")
DEFAULT_POLICY = "strict"
MAX_TARGETS = 16
MAX_CLOCK = 10**10
MAX_VERSION = 10**6
MAX_PATH = 96
HASH = "sha256"
ROOT_FIELDS = ("_type", "version", "expires", "roles")
META_FIELDS = ("_type", "version", "expires", "meta")
TARGETS_FIELDS = ("_type", "version", "expires", "targets")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width=64):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in value):
        raise ValueError(ERROR)
    return value


def _path(value):
    text = _text(value, MAX_PATH)
    if text.startswith(("/", "\\")) or "\\" in text or ".." in text:
        raise ValueError(ERROR)
    return text


def _metadata_bytes(document):
    """Serialize one metadata document into its canonical bytes.

    Canonical normalization: object keys sorted lexicographically and no
    whitespace anywhere between separators.  Digests and byte lengths are
    computed over these exact bytes so that key writing order cannot change
    the verdict.
    """
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def metadata_digest(document):
    """Digest one metadata document over its canonical bytes."""
    return hashlib.sha256(_metadata_bytes(document)).hexdigest()


def profile():
    """Report the accepted roles and metadata budgets."""
    return {
        "policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "roles": list(ROLES),
        "hash_alg": HASH,
        "max_targets": MAX_TARGETS,
        "stages": list(STAGES),
    }


def role_name(value):
    """Validate one role name against the exact four-role table."""
    text = _text(value, MAX_PATH)
    if text not in ROLES:
        raise ValueError(ERROR)
    return text


def parse_root(document):
    """Validate the root metadata and its per role thresholds."""
    if not isinstance(document, dict) or set(document) != set(ROOT_FIELDS):
        raise ValueError(ERROR)
    if document["_type"] != "root":
        raise ValueError(ERROR)
    version = _count(document["version"], 1, MAX_VERSION)
    expires = _count(document["expires"], 0, MAX_CLOCK)
    roles = document["roles"]
    if not isinstance(roles, dict) or set(roles) != set(ROLES):
        raise ValueError(ERROR)
    thresholds = {}
    for role in ROLES:
        thresholds[role] = _count(roles[role], 1, 3)
    return {
        "state": "root",
        "stage": "root",
        "stages": list(STAGES[:1]),
        "version": version,
        "expires": expires,
        "thresholds": thresholds,
        "locked": {"timestamp": 0, "snapshot": 0, "targets": 0},
        "versions": {},
        "digests": {},
        "targets": {},
    }


def _locked(value):
    if value is None:
        return {"timestamp": 0, "snapshot": 0, "targets": 0}
    if not isinstance(value, dict):
        raise ValueError(ERROR)
    return {role: _count(value.get(role, 0), 0, MAX_VERSION) for role in ("timestamp", "snapshot", "targets")}


def _meta_entry(raw):
    if not isinstance(raw, dict) or set(raw) != {"version", "length", "sha256"}:
        raise ValueError(ERROR)
    return {
        "version": _count(raw["version"], 1, MAX_VERSION),
        "length": _count(raw["length"], 1, 10**9),
        "sha256": _hexid(raw["sha256"], 64),
    }


def _self_check(state, document, role, fields, now):
    if not isinstance(document, dict) or set(document) != set(fields):
        raise ValueError(ERROR)
    if document["_type"] != role:
        raise ValueError(ERROR)
    version = _count(document["version"], 1, MAX_VERSION)
    expires = _count(document["expires"], 0, MAX_CLOCK)
    # The new version must be strictly greater than the locked one; equality
    # means the same metadata is being replayed and must be refused.
    if version <= state["locked"][role]:
        raise ValueError(ERROR)
    if expires <= now:
        raise ValueError(ERROR)
    meta = document["meta"]
    if not isinstance(meta, dict) or len(meta) != 1:
        raise ValueError(ERROR)
    name = list(meta)[0]
    if name not in META_NAMES:
        raise ValueError(ERROR)
    return version, name, _meta_entry(meta[name])


def _declared(declared, document):
    """Match a version/length/digest declaration against the real document.

    All three fields must agree exactly: version equality, byte length over
    the canonical bytes (a declaration either larger or smaller is rejected)
    and a full 64-hex digest compared bit for bit.
    """
    body = _metadata_bytes(document)
    if declared["version"] != document["version"]:
        raise ValueError(ERROR)
    if declared["length"] != len(body):
        raise ValueError(ERROR)
    if declared["sha256"] != hashlib.sha256(body).hexdigest():
        raise ValueError(ERROR)


def check_timestamp(state, document, now=0, locked=0):
    """Check the timestamp metadata against its lock and its expiry."""
    if state.get("state") != "root":
        return state
    state = dict(state, locked=dict(state["locked"], timestamp=_count(locked, 0, MAX_VERSION)))
    now = _count(now, 0, MAX_CLOCK)
    version, name, declared = _self_check(state, document, "timestamp", META_FIELDS, now)
    if name != "snapshot.json":
        raise ValueError(ERROR)
    return {
        "state": "timestamp",
        "stage": "timestamp",
        "stages": list(STAGES[:2]),
        "version": state["version"],
        "expires": state["expires"],
        "thresholds": dict(state["thresholds"]),
        "locked": dict(state["locked"]),
        "snapshotDeclared": declared,
        "versions": {"timestamp": version},
        "digests": {"timestamp": metadata_digest(document)},
        "targets": {},
    }


def check_snapshot(state, document, now=0, locked=0):
    """Check snapshot metadata against the timestamp declaration."""
    if state.get("state") != "timestamp":
        return state
    state = dict(state, locked=dict(state["locked"], snapshot=_count(locked, 0, MAX_VERSION)))
    now = _count(now, 0, MAX_CLOCK)
    version, name, declared = _self_check(state, document, "snapshot", META_FIELDS, now)
    if name != "targets.json":
        raise ValueError(ERROR)
    _declared(state["snapshotDeclared"], document)
    return {
        "state": "snapshot",
        "stage": "snapshot",
        "stages": list(STAGES[:3]),
        "version": state["version"],
        "expires": state["expires"],
        "thresholds": dict(state["thresholds"]),
        "locked": dict(state["locked"]),
        "targetsDeclared": declared,
        "versions": dict(state["versions"], snapshot=version),
        "digests": dict(state["digests"], snapshot=metadata_digest(document)),
        "targets": {},
    }


def check_targets(state, document, now=0, locked=0):
    """Check targets metadata against the snapshot declaration."""
    if state.get("state") != "snapshot":
        return state
    state = dict(state, locked=dict(state["locked"], targets=_count(locked, 0, MAX_VERSION)))
    now = _count(now, 0, MAX_CLOCK)
    if not isinstance(document, dict) or set(document) != set(TARGETS_FIELDS):
        raise ValueError(ERROR)
    if document["_type"] != "targets":
        raise ValueError(ERROR)
    version = _count(document["version"], 1, MAX_VERSION)
    expires = _count(document["expires"], 0, MAX_CLOCK)
    if version <= state["locked"]["targets"]:
        raise ValueError(ERROR)
    if expires <= now:
        raise ValueError(ERROR)
    _declared(state["targetsDeclared"], document)
    entries = document["targets"]
    if not isinstance(entries, dict) or not 1 <= len(entries) <= MAX_TARGETS:
        raise ValueError(ERROR)
    hashes = {}
    for path, raw in entries.items():
        name = _path(path)
        if not isinstance(raw, dict) or set(raw) != {"length", "sha256"}:
            raise ValueError(ERROR)
        hashes[name] = {
            "length": _count(raw["length"], 1, 10**9),
            "sha256": _hexid(raw["sha256"], 64),
        }
    return {
        "state": "targets",
        "stage": "targets",
        "stages": list(STAGES[:4]),
        "version": state["version"],
        "expires": state["expires"],
        "thresholds": dict(state["thresholds"]),
        "locked": dict(state["locked"]),
        "versions": dict(state["versions"], targets=version),
        "digests": dict(state["digests"], targets=metadata_digest(document)),
        "targets": {path: hashes[path] for path in sorted(hashes)},
    }


def judge_policy(state, policy=DEFAULT_POLICY, now=0, floor=1):
    """Judge root rollback and the hardening thresholds per role."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "targets":
        return state
    now = _count(now, 0, MAX_CLOCK)
    floor = _count(floor, 1, MAX_VERSION)
    if state["version"] < floor:
        raise ValueError(ERROR)
    # Root expiry at or before the current clock is expired (equality counts).
    if state["expires"] <= now:
        raise ValueError(ERROR)
    weak = sorted(role for role in ROLES if state["thresholds"][role] < 2)
    if policy == "strict" and weak:
        raise ValueError(ERROR)
    return {
        "state": "judged",
        "stage": "policy",
        "stages": list(STAGES[:5]),
        "policy": policy,
        "thresholds": dict(state["thresholds"]),
        "versions": dict(state["versions"]),
        "digests": dict(state["digests"]),
        "weak": weak,
        "targets": dict(state["targets"]),
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "roles": [],
        "weak": [],
        "targets": [],
        "digest": "",
    }


def run_update(root, timestamp, snapshot, targets, policy=DEFAULT_POLICY, now=0, floor=1, locked=None):
    """Walk root, timestamp, snapshot, targets, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_root(root)
    except ValueError:
        return _reject("root", "malformed_root")
    try:
        bases = _locked(locked)
    except ValueError:
        return _reject("root", "malformed_lock")
    state["locked"] = bases
    try:
        state = check_timestamp(state, timestamp, now, bases["timestamp"])
    except ValueError:
        return _reject("timestamp", "timestamp_denied")
    try:
        state = check_snapshot(state, snapshot, now, bases["snapshot"])
    except ValueError:
        return _reject("snapshot", "snapshot_denied")
    try:
        state = check_targets(state, targets, now, bases["targets"])
    except ValueError:
        return _reject("targets", "targets_denied")
    try:
        judged = judge_policy(state, policy, now, floor)
    except ValueError:
        return _reject("policy", "policy_denied")
    joined = "|".join(
        "{}={}={}".format(
            role,
            state["version"] if role == "root" else judged["versions"].get(role, 0),
            judged["digests"].get(role, ""),
        )
        for role in ROLES
    )
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "versions": dict(judged["versions"]),
        "weak": list(judged["weak"]),
        "targets": [{"path": path, "sha256": judged["targets"][path]["sha256"]} for path in judged["targets"]],
        "digest": hashlib.sha256(joined.encode("ascii")).hexdigest(),
    }