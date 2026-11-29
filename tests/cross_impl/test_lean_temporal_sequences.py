# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Replay the Lean F8d boundary and generated traces against signed SDK records.

See lean-temporal-sequences.PROVENANCE.md for the generator, pin and byte digest.
SDK behaviour covers verification, revocation storage, the handle gate and ledger
operations. Reservation association and dispatch admission are harness rules that
the SDK does not enforce. Assertions label the layer being compared.

The model represents verifier identity with two verifiers and binds the ledger to
verifier 0. Structural failures compare only the invalid state, since the model
abstracts their specific code and index. Observation times belong to the trace
and clock queue, not to a session field. Stored revocations name their target,
with broken signatures representing records that do not verify. Sessions follow
chain order and only store events interleave. One registry is signed for the file.

This is correspondence over the listed traces, not a refinement proof.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal, TypedDict, cast

import pytest

from agent_passport.crypto import generate_key_pair
from agent_passport.v2.authority_delegation import (
    AUTHORITY_DELEGATION_RECORD_TYPE,
    AUTHORITY_DELEGATION_VERSION,
    REPUTATION_PROFILE_V1,
    REVERSIBILITY_PROFILE_V1,
    SCOPE_PROFILE_V1,
    VALUES_PROFILE_V1,
    AuthorityVerifierConfig,
    InMemoryAuthorityBudgetLedger,
    VerifiedAuthorityChain,
    create_authority_chain_verifier,
    issue_authority_delegation,
    issue_sub_authority_delegation,
    verify_authority_chain_for_budget,
)
from agent_passport.v2.authority_revocation import (
    InMemoryAuthorityRevocationStore,
    create_authority_revocation_resolver,
    issue_authority_revocation,
)


class _Unbounded(TypedDict):
    mode: Literal["unbounded"]


class _Bounded(TypedDict):
    mode: Literal["bounded"]
    unit: str
    per_action: int
    cumulative: int


class _Member(TypedDict):
    id: int
    parent: int | None
    depth: int
    not_before_ms: int
    not_after_ms: int
    spend: _Unbounded | _Bounded


class _Track(TypedDict):
    kind: Literal["track"]
    delegation: int


class _Accept(TypedDict):
    kind: Literal["accept"]
    delegation: int
    revoked_at: int
    signed: bool


class _Begin(TypedDict):
    kind: Literal["begin"]
    session: int
    verifier: int
    chain: list[int]


class _Observe(TypedDict):
    kind: Literal["observe"]
    session: int
    member: int


class _Complete(TypedDict):
    kind: Literal["complete"]
    session: int


class _Reserve(TypedDict):
    kind: Literal["reserve"]
    handle: int
    verifier: int
    ref: int
    unit: str
    amount: int


class _Dispatch(TypedDict):
    kind: Literal["dispatch"]
    ref: int
    session: int


class _Transition(TypedDict):
    kind: Literal["commit", "cancel"]
    ref: int


_StoreOp = _Track | _Accept
_Op = _StoreOp | _Begin | _Observe | _Complete | _Reserve | _Dispatch | _Transition


class _OutcomeBase(TypedDict):
    state: str


class _Outcome(_OutcomeBase, total=False):
    code: str | None
    index: int | None


class _Association(TypedDict):
    chain: list[int]
    pos: int
    verifier: int


class _Reservation(TypedDict):
    state: str
    unit: str
    amount: int
    ids: list[int]


class _LedgerState(TypedDict):
    counters: dict[str, list[int]]
    reservations: dict[str, _Reservation | None]


class _Expected(_LedgerState):
    status: dict[str, str]
    sessions: dict[str, _Outcome]
    assoc: dict[str, _Association | None]


class _Step(TypedDict):
    at: int
    do: _Op
    expect: str
    state: _Expected


class _Config(TypedDict):
    max_age_ms: int | None
    max_session_age_ms: int | None


class _Trace(TypedDict):
    config: _Config
    events: list[_Step]


class _Corpus(TypedDict):
    comment: str
    epoch: str
    registry: list[_Member]
    boundary: list[_Trace]
    generated: list[_Trace]


@dataclass
class _Buffered:
    at: int
    op: _StoreOp | _Observe
    state: _Expected
    index: int


@dataclass
class _Pending:
    begin: _Begin
    at: int
    pos: int
    buffered: list[_Buffered] = field(default_factory=list)


@dataclass
class _Session:
    outcome: _Outcome
    handle: VerifiedAuthorityChain | None
    verifier: int
    chain: list[int]
    begin_index: int
    verified_at: int


@dataclass
class _Registry:
    root_key: dict[str, str]
    keys: dict[str, str]
    subject_keys: dict[int, dict[str, str]]
    records: dict[int, dict[str, object]]
    lean_id: dict[str, int]
    bounded: set[int]
    nonce: int = 0

    def resolve_key(self, _issuer: str, method: str, _issued_at: str) -> str | None:
        return self.keys.get(method)


@dataclass
class _ReplayRun:
    disagreement: bool = False
    coverage: set[str] = field(default_factory=set)


_RAW = Path(__file__).with_name("lean-temporal-sequences.json").read_bytes()
_SHA256 = "7c26fbb5a99c0b357ef2c9e2bb7bd48b6c36f1b6a352e657e2d733263a860d04"
_CORPUS = cast(_Corpus, json.loads(_RAW))
_EPOCH = datetime.fromisoformat(_CORPUS["epoch"].replace("Z", "+00:00"))
_UNIT = {"usd": "iso4217:USD:minor"}
_UNIT_BACK = {value: key for key, value in _UNIT.items()}


def _instant(ms: int) -> str:
    return (_EPOCH + timedelta(milliseconds=ms)).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")


def _action_ref(ref: int) -> str:
    return f"{ref:064x}"


def _check_digest() -> None:
    actual = hashlib.sha256(_RAW).hexdigest()
    assert actual == _SHA256, f"[harness] corpus digest {actual!r} != {_SHA256!r}"


@pytest.fixture(scope="module")
def registry() -> _Registry:
    """Sign once, with each parent's subject issuing its children."""
    _check_digest()
    root_key = generate_key_pair()
    result = _Registry(
        root_key, {"did:example:root#key": root_key["publicKey"]}, {}, {}, {},
        {m["id"] for m in _CORPUS["registry"] if m["spend"]["mode"] == "bounded"},
    )
    for member in _CORPUS["registry"]:
        mid, parent_id = member["id"], member["parent"]
        subject = f"did:example:m{mid}"
        key = generate_key_pair()
        result.subject_keys[mid] = key
        result.keys[f"{subject}#key"] = key["publicKey"]
        parent = None if parent_id is None else result.records[parent_id]
        model_spend = member["spend"]
        spend = {"mode": "unbounded"}
        if model_spend["mode"] == "bounded":
            spend = {
                "mode": "bounded", "unit": _UNIT[model_spend["unit"]],
                "per_action": str(model_spend["per_action"]),
                "cumulative": str(model_spend["cumulative"]),
            }
        body = {
            "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
            "version": AUTHORITY_DELEGATION_VERSION,
            "parent_delegation_id": None if parent is None else parent["delegation_id"],
            "issuer": "did:example:root" if parent is None else parent["subject"],
            "subject": subject,
            "verification_method": "did:example:root#key"
            if parent is None else f"{parent['subject']}#key",
            "issued_at": _CORPUS["epoch"],
            "nonce": f"{mid:032x}",
            "authority": {
                "scope": {"profile": SCOPE_PROFILE_V1,
                          "grants": ["*" if parent is None else "commerce:*"]},
                "spend": spend,
                "depth": {"remaining": member["depth"]},
                "time": {"not_before": _instant(member["not_before_ms"]),
                         "not_after": _instant(member["not_after_ms"])},
                "reputation": {"profile": REPUTATION_PROFILE_V1, "ceiling": 100},
                "values": {"profile": VALUES_PROFILE_V1, "required": []},
                "reversibility": {"profile": REVERSIBILITY_PROFILE_V1,
                                  "ceiling": "irreversible"},
            },
        }
        if parent is None:
            record = issue_authority_delegation(body, root_key["privateKey"])
        else:
            assert parent_id is not None, "[harness] parent id"
            record = issue_sub_authority_delegation(
                parent, body, result.subject_keys[parent_id]["privateKey"],
                now=_CORPUS["epoch"], resolve_verification_key=result.resolve_key,
                resolve_revocation=lambda _record: "active",
            )
        result.records[mid] = record
        result.lean_id[cast(str, record["delegation_id"])] = mid
    return result


@pytest.fixture(scope="module")
def replay_run() -> _ReplayRun:
    return _ReplayRun()


def _observed(
    ledger: InMemoryAuthorityBudgetLedger, refs: list[str], registry: _Registry,
) -> _LedgerState:
    counters = {}
    for mid in registry.bounded:
        counter = ledger.counter(cast(str, registry.records[mid]["delegation_id"]))
        counters[str(mid)] = [int(counter["reserved"]), int(counter["committed"])]
    reservations: dict[str, _Reservation | None] = {}
    for ref in refs:
        record = ledger._reservations.get(_action_ref(int(ref)))
        reservations[ref] = None if record is None else {
            "state": record.state,
            "unit": _UNIT_BACK.get(record.unit, record.unit),
            "amount": record.amount,
            "ids": [registry.lean_id[did] for did in record.delegation_ids],
        }
    return {"counters": counters, "reservations": reservations}


def _compare_outcome(actual: _Outcome, expected: _Outcome, where: str) -> None:
    if expected["state"] != "valid" and expected.get("code") == "STRUCTURAL":
        assert actual["state"] == "invalid", (
            f"{where} [sdk] structural session outcome {actual!r} != invalid"
        )
    else:
        assert actual == expected, (
            f"{where} [sdk] session outcome {actual!r} != {expected!r}"
        )


def _replay(trace: _Trace, name: str, registry: _Registry) -> set[str]:
    """Use fresh SDK objects and retain only SDK-produced valid handles."""
    store = InMemoryAuthorityRevocationStore()
    current = _instant(0)
    queue: deque[str] = deque()
    reads: list[str] = []

    past_queue = 0

    def now() -> str:
        nonlocal past_queue
        if not queue:
            past_queue += 1
        value = queue.popleft() if queue else current
        reads.append(value)
        return value

    def plain(delegation: dict[str, object]) -> str:
        return cast(str, create_authority_revocation_resolver(
            store, resolve_verification_key=registry.resolve_key,
        )(delegation))

    sessions: dict[int, _Session] = {}
    assoc: dict[str, _Association | None] = {
        ref: None for ref in trace["events"][0]["state"]["assoc"]
    }
    pending: _Pending | None = None
    query_calls: list[tuple[int, int]] = []
    callback_failure: AssertionError | None = None
    cursor = 0

    def apply_store(op: _StoreOp) -> None:
        target = registry.records[op["delegation"]]
        if op["kind"] == "track":
            store.track(cast(str, target["delegation_id"]))
            return
        member = next(m for m in _CORPUS["registry"] if m["id"] == op["delegation"])
        registry.nonce += 1
        revocation = issue_authority_revocation(
            target, now=_instant(op["revoked_at"]),
            revoker=cast(str, target["issuer"]),
            verification_method=cast(str, target["verification_method"]),
            reason_code="lean-temporal-test", nonce=f"{registry.nonce:032x}",
            private_key=registry.root_key["privateKey"] if member["parent"] is None
            else registry.subject_keys[member["parent"]]["privateKey"],
        )
        store.insert_verified_revocation(
            revocation if op["signed"] else {**revocation, "signature": "0" * 128}
        )

    def resolve_revocation(delegation: dict[str, object]) -> str:
        nonlocal cursor, callback_failure
        # SDK callbacks catch exceptions, so rethrow assertion failures afterwards.
        try:
            assert pending is not None, f"{name} [sdk] revocation query outside session"
            mid = registry.lean_id[cast(str, delegation["delegation_id"])]
            member = pending.begin["chain"].index(mid)
            query_calls.append((member, len(reads)))
            while cursor < len(pending.buffered):
                item = pending.buffered[cursor]
                cursor += 1
                inside = f"{name} event {item.index} inside session {pending.begin['session']}"
                if item.op["kind"] == "observe":
                    assert member == item.op["member"], (
                        f"{name} session {pending.begin['session']} [sdk] next observed "
                        f"member {member!r} != {item.op['member']!r}"
                    )
                    compare_state(item.state, inside)
                    return plain(delegation)
                apply_store(item.op)
                compare_state(item.state, inside)
            return "unknown"
        except AssertionError as error:
            callback_failure = error
            raise

    def compare_state(expected_state: _Expected, where: str) -> None:
        status = {str(m["id"]): plain(registry.records[m["id"]]) for m in _CORPUS["registry"]}
        assert status == expected_state["status"], (
            f"{where} [sdk] revocation status {status!r} != {step['state']['status']!r}"
        )
        assert sorted(map(str, sessions)) == sorted(expected_state["sessions"]), (
            f"{where} [sdk] completed session ids"
        )
        for sid, session in sessions.items():
            _compare_outcome(session.outcome, expected_state["sessions"][str(sid)], f"{where} session {sid}")
        assert assoc == expected_state["assoc"], (
            f"{where} [harness] association {assoc!r} != {step['state']['assoc']!r}"
        )
        got = _observed(ledger, list(expected_state["reservations"]), registry)
        for key in ledger._counters:
            assert registry.lean_id.get(key) in registry.bounded, (
                f"{where} [sdk] unexpected counter {key}"
            )
        ref_keys = {_action_ref(int(ref)) for ref in expected_state["reservations"]}
        for key in ledger._reservations:
            assert key in ref_keys, f"{where} [sdk] unexpected reservation {key}"
        assert got["counters"] == expected_state["counters"], (
            f"{where} [sdk] counters {got['counters']!r} != {step['state']['counters']!r}"
        )
        for ref, expected in expected_state["reservations"].items():
            actual = got["reservations"][ref]
            if expected is None:
                assert actual is None, f"{where} [sdk] reservation {ref}: {actual!r} != None"
                continue
            assert actual is not None, f"{where} [sdk] missing reservation {ref}"
            assert actual == expected, (
                f"{where} [sdk] reservation {ref} (ids in chain order): {actual!r} != {expected!r}"
            )

    verifiers = [create_authority_chain_verifier(AuthorityVerifierConfig(
        f"lean-temporal-verifier-{vid}", "lean-temporal-store", now,
        registry.resolve_key, lambda _root: True, resolve_revocation,
    )) for vid in (0, 1)]
    ledger = InMemoryAuthorityBudgetLedger(
        verifiers[0], now=now, max_verification_age_ms=trace["config"]["max_age_ms"],
    )
    coverage: set[str] = set()

    for index, step in enumerate(trace["events"]):
        op = step["do"]
        where = f"{name} event {index} {json.dumps(op, sort_keys=True)}"
        # Several harness checks are implied only for time-ordered traces, so the order is asserted.
        assert index == 0 or trace["events"][index - 1]["at"] <= step["at"], (
            f"{where} [harness] trace times go down"
        )
        current = _instant(step["at"])
        queue.clear()
        code, layer = "NONE", "[sdk]"
        if op["kind"] == "begin":
            assert pending is None, f"{where} [harness] overlapping sessions"
            pending = _Pending(op, step["at"], index)
            # The state after Begin is compared here, since the session is open from now on.
            compare_state(step["state"], where)
        elif op["kind"] == "observe":
            assert pending is not None, f"{where} [harness] observation without begin"
            assert op["session"] == pending.begin["session"], (
                f"{where} [harness] observation session"
            )
            pending.buffered.append(_Buffered(step["at"], op, step["state"], index))
        elif op["kind"] in ("track", "accept"):
            if pending is not None:
                pending.buffered.append(_Buffered(step["at"], op, step["state"], index))
            else:
                apply_store(op)
        elif op["kind"] == "complete":
            assert pending is not None, f"{where} [harness] completion without begin"
            assert op["session"] == pending.begin["session"], (
                f"{where} [harness] completion session"
            )
            active = pending
            observations = [item for item in active.buffered if item.op["kind"] == "observe"]
            queue = deque([_instant(active.at), *[
                _instant(item.at) for item in observations for _ in range(2)
            ], current])
            queued = len(queue)
            past_queue = 0
            reads = []
            query_calls = []
            callback_failure = None
            cursor = 0
            checked = verify_authority_chain_for_budget(
                [registry.records[mid] for mid in active.begin["chain"]],
                verifiers[active.begin["verifier"]],
            )
            if callback_failure is not None:
                raise callback_failure
            assert len(query_calls) == len(observations), (
                f"{where} [sdk] resolver call count {len(query_calls)} != {len(observations)}"
            )
            for i, item in enumerate(observations):
                observation = cast(_Observe, item.op)
                member, read_count = query_calls[i]
                assert member == observation["member"], (
                    f"{where} [sdk] observed member {i}: {member} != {observation['member']}"
                )
                assert read_count == 2 + i * 2, (
                    f"{where} [sdk] query clock order {i}: {read_count} != {2 + i * 2}"
                )
                expected_reads = [_instant(item.at), _instant(item.at)]
                assert reads[1 + i * 2:3 + i * 2] == expected_reads, (
                    f"{where} [sdk] query start and end {i}: "
                    f"{reads[1 + i * 2:3 + i * 2]!r} != {expected_reads!r}"
                )
            while cursor < len(active.buffered):
                item = active.buffered[cursor]
                cursor += 1
                assert item.op["kind"] != "observe", f"{where} [sdk] unconsumed observation"
                apply_store(item.op)
                compare_state(
                    item.state, f"{name} event {item.index} inside session {active.begin['session']}"
                )
            failure = checked.result.failures[0] if checked.result.failures else None
            outcome: _Outcome = {"state": "valid"} if checked.result.state == "valid" else {
                "state": checked.result.state,
                "code": failure.code if failure is not None else None,
                "index": failure.index if failure is not None else None,
            }
            _compare_outcome(outcome, step["state"]["sessions"][str(op["session"])], where)
            if outcome["state"] != "valid":
                coverage.add(cast(str, outcome["code"]))
            assert past_queue == 0, f"{where} [sdk] clock read beyond the trace times"
            # The SDK reads the evaluation time, the start and end of each revocation query,
            # and the completion time only when every phase passed, so a failed
            # verification reads exactly one time fewer than was queued.
            assert len(reads) == (queued if checked.ok else queued - 1), (
                f"{where} [sdk] clock reads {len(reads)} of {queued} queued"
            )
            if checked.ok:
                context = checked.chain.context
                assert context.evaluated_at == _instant(active.at), (
                    f"{where} [sdk] evaluatedAt {context.evaluated_at!r} != {_instant(active.at)!r}"
                )
                assert context.verified_at == current, (
                    f"{where} [sdk] verifiedAt {context.verified_at!r} != {current!r}"
                )
            sessions[op["session"]] = _Session(
                outcome, checked.chain if checked.ok else None, active.begin["verifier"],
                list(active.begin["chain"]), active.pos, step["at"],
            )
            pending = None
            queue.clear()
        elif op["kind"] == "reserve":
            assert op["verifier"] == 0, f"{where} [harness] corpus ledger verifier"
            session = sessions.get(op["handle"])
            candidate = session.handle if session is not None and session.handle is not None else {}
            code = ledger.reserve(
                cast(VerifiedAuthorityChain, candidate), _action_ref(op["ref"]),
                _UNIT.get(op["unit"], op["unit"]), str(op["amount"]),
            ).code
            if code == "RESERVED":
                assert session is not None and session.handle is not None, (
                    f"{where} [sdk] reserve needs a verified handle"
                )
                assoc[str(op["ref"])] = {
                    "chain": list(session.chain), "pos": index, "verifier": session.verifier,
                }
        elif op["kind"] == "dispatch":
            reservation = _observed(ledger, [str(op["ref"])], registry)["reservations"][str(op["ref"])]
            # The model checks F7 state before the harness authority gate.
            if reservation is None or reservation["state"] != "reserved":
                code = ledger.mark_dispatched(_action_ref(op["ref"])).code
            else:
                session = sessions.get(op["session"])
                association = assoc[str(op["ref"])]
                context = session.handle.context if session is not None and session.handle is not None else None
                max_age = trace["config"]["max_session_age_ms"]
                admitted = bool(
                    session is not None and session.handle is not None and context is not None
                    and association is not None and session.verifier == association["verifier"]
                    and session.chain == association["chain"]
                    and session.begin_index > association["pos"]
                    and session.verified_at <= step["at"]
                    and context.valid_from <= current < context.valid_until
                    and (max_age is None or step["at"] - session.verified_at <= max_age)
                )
                assert admitted == (step["expect"] == "DISPATCHED"), (
                    f"{where} [harness] dispatch admission {admitted} != "
                    f"{step['expect'] == 'DISPATCHED'}"
                )
                if admitted:
                    code = ledger.mark_dispatched(_action_ref(op["ref"])).code
                else:
                    code, layer = "DISPATCH_REFUSED", "[harness]"
        elif op["kind"] == "commit":
            code = ledger.commit(_action_ref(op["ref"])).code
        else:
            assert op["kind"] == "cancel", f"{where} [harness] unknown operation"
            code = ledger.cancel(_action_ref(op["ref"])).code
        assert code == step["expect"], (
            f"{where} {layer} result code {code!r} != {step['expect']!r}"
        )
        coverage.add(code)
        if pending is not None:
            continue

        compare_state(step["state"], where)
    assert pending is None, f"{name} [harness] unfinished session"
    return coverage


def test_vendored_corpus_matches_recorded_digest() -> None:
    _check_digest()


@pytest.mark.parametrize("part", ["boundary", "generated"])
def test_every_f8_trace_matches_sdk_and_harness(
    registry: _Registry, replay_run: _ReplayRun, part: Literal["boundary", "generated"],
) -> None:
    if replay_run.disagreement:
        pytest.skip("stopped after the first disagreement")
    try:
        coverage: set[str] = set()
        for index, trace in enumerate(_CORPUS[part]):
            coverage.update(_replay(trace, f"{part} trace {index}", registry))
        replay_run.coverage.update(coverage)
        if True:
            for code in ("REVOKED", "REVOCATION_UNKNOWN", "AUTHORITY_STALE",
                         "AUTHORITY_CONTEXT_MISMATCH", "DISPATCHED", "DISPATCH_REFUSED"):
                assert code in coverage, f"[harness] {part} replay coverage missing {code}"
    except Exception:
        replay_run.disagreement = True
        raise


@pytest.mark.parametrize("corruption", ["counter", "code", "session", "association", "begin", "unknown_session"])
def test_negative_controls_reject_corrupted_expectations(
    registry: _Registry, replay_run: _ReplayRun, corruption: str,
) -> None:
    if replay_run.disagreement:
        pytest.skip("stopped after the first disagreement")
    index = next(i for i, trace in enumerate(_CORPUS["boundary"])
                 if any(step["expect"] == "RESERVED" for step in trace["events"]))
    trace = copy.deepcopy(_CORPUS["boundary"][index])
    reserved = next(step for step in trace["events"] if step["expect"] == "RESERVED")
    if corruption == "counter":
        mid = next(mid for mid, counter in reserved["state"]["counters"].items() if counter[0] > 0)
        reserved["state"]["counters"][mid][0] += 1
        message = r"\[sdk\] counters"
    elif corruption == "code":
        reserved["expect"] = "CUMULATIVE_EXCEEDED"
        message = r"\[sdk\] result code"
    elif corruption == "session":
        complete = next(step for step in trace["events"] if step["do"]["kind"] == "complete")
        complete_op = cast(_Complete, complete["do"])
        complete["state"]["sessions"][str(complete_op["session"])] = {
            "state": "invalid", "code": "REVOKED", "index": 0,
        }
        message = r"\[sdk\] session outcome"
    elif corruption == "begin":
        begin = next(step for step in trace["events"] if step["do"]["kind"] == "begin")
        begin["state"]["status"]["1"] = "unknown" if begin["state"]["status"]["1"] == "active" else "active"
        message = r"\[sdk\] revocation status"
    elif corruption == "unknown_session":
        # Inside a session that legitimately ends REVOCATION_UNKNOWN: a failure raised
        # inside the SDK's revocation callback must still fail the replay, not turn into
        # the unknown verdict the session expects anyway.
        def ends_unknown(step: _Step) -> bool:
            if step["do"]["kind"] != "complete":
                return False
            outcome = step["state"]["sessions"][str(cast(_Complete, step["do"])["session"])]
            return outcome.get("code") == "REVOCATION_UNKNOWN"
        index = next(i for i, t in enumerate(_CORPUS["boundary"]) if any(ends_unknown(e) for e in t["events"]))
        trace = copy.deepcopy(_CORPUS["boundary"][index])
        done = next(i for i, e in enumerate(trace["events"]) if ends_unknown(e))
        at = done - 1
        while trace["events"][at]["do"]["kind"] != "observe":
            at -= 1
        counters = trace["events"][at]["state"]["counters"]
        counters[next(iter(counters))][1] += 1
        message = r"inside session.*\[sdk\] counters"
    else:
        reserve_op = cast(_Reserve, reserved["do"])
        association = reserved["state"]["assoc"][str(reserve_op["ref"])]
        assert association is not None, "[harness] negative association fixture"
        association["pos"] += 1
        message = r"\[harness\] association"
    with pytest.raises(AssertionError, match=message):
        _replay(trace, f"negative {corruption} trace {index}", registry)
