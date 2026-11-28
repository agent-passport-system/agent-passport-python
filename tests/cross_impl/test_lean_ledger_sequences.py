# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Replay the Lean F7 corpus using the TypeScript test's operation mapping.

See lean-ledger-sequences.PROVENANCE.md for the source commit and byte digest.
Sign the same registry shape, encode refs as 64-digit lowercase hex, translate
usd/eur to APS units, and pass decimal quantities to reserve. Dispatch, commit
and cancel call their Python counterparts. Compare results and full state after
every step, including keys outside the model's view and charged ids as sets.

Budget verification must accept every usable chain and refuse model REFUSED
chains. Raw record lists must return AUTHORITY_UNVERIFIED without state changes.
These sequences test model correspondence, not refinement or reserve authorization.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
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
    AuthorityChainVerifier,
    AuthorityVerifierConfig,
    InMemoryAuthorityBudgetLedger,
    VerifiedAuthorityChain,
    create_authority_chain_verifier,
    issue_authority_delegation,
    issue_sub_authority_delegation,
    verify_authority_chain_for_budget,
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
    spend: _Unbounded | _Bounded


class _Reserve(TypedDict):
    op: Literal["reserve"]
    ref: int
    unit: str
    amount: int
    chain: list[int]


class _Transition(TypedDict):
    op: Literal["dispatch", "commit", "cancel"]
    ref: int


class _Reservation(TypedDict):
    state: str
    unit: str
    amount: int
    ids: list[int]


class _Expected(TypedDict):
    counters: dict[str, list[int]]
    reservations: dict[str, _Reservation | None]


class _Step(TypedDict):
    do: _Reserve | _Transition
    expect: str
    state: _Expected


class _Corpus(TypedDict):
    registry: list[_Member]
    sequences: list[list[_Step]]


_RAW = Path(__file__).with_name("lean-ledger-sequences.json").read_bytes()
_SHA256 = "cc275dafb10077c9a60a46c2dbbd2bef3875f331cf44180afaf6f33913634187"
_CORPUS = cast(_Corpus, json.loads(_RAW))
_UNIT = {"usd": "iso4217:USD:minor", "eur": "iso4217:EUR:minor"}
_UNIT_BACK = {value: key for key, value in _UNIT.items()}


def _action_ref(ref: int) -> str:
    return f"{ref:064x}"


def _instant(minute: int, second: int) -> str:
    return f"2026-07-18T22:{minute:02d}:{second:02d}.000Z"


@dataclass
class _Registry:
    records: dict[int, dict[str, object]]
    lean_id: dict[str, int]
    bounded: set[int]
    verifier: AuthorityChainVerifier


@pytest.fixture(scope="module")
def registry() -> _Registry:
    """Each subject signs its children, with the TypeScript time/scope mapping."""
    root_key = generate_key_pair()
    keys = {"did:example:root#key": root_key["publicKey"]}
    subject_keys: dict[int, dict[str, str]] = {}
    records: dict[int, dict[str, object]] = {}
    levels: dict[int, int] = {}

    def resolve_key(_issuer: str, method: str, _issued_at: str) -> str | None:
        return keys.get(method)

    for member in _CORPUS["registry"]:
        parent_id = member["parent"]
        level = 0 if parent_id is None else levels[parent_id] + 1
        levels[member["id"]] = level
        subject = f"did:example:m{member['id']}"
        sk = generate_key_pair()
        subject_keys[member["id"]] = sk
        keys[f"{subject}#key"] = sk["publicKey"]
        model_spend = member["spend"]
        spend: dict[str, str] = {"mode": "unbounded"}
        if model_spend["mode"] == "bounded":
            spend = {
                "mode": "bounded",
                "unit": _UNIT[model_spend["unit"]],
                "per_action": str(model_spend["per_action"]),
                "cumulative": str(model_spend["cumulative"]),
            }
        parent = None if parent_id is None else records[parent_id]
        body = {
            "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
            "version": AUTHORITY_DELEGATION_VERSION,
            "parent_delegation_id": None if parent is None else parent["delegation_id"],
            "issuer": "did:example:root" if parent is None else parent["subject"],
            "subject": subject,
            "verification_method": "did:example:root#key"
            if parent is None
            else f"{parent['subject']}#key",
            "issued_at": _instant(0, level),
            "nonce": f"{member['id']:032x}",
            "authority": {
                "scope": {
                    "profile": SCOPE_PROFILE_V1,
                    "grants": ["*" if parent is None else "commerce:*"],
                },
                "spend": spend,
                "depth": {"remaining": member["depth"]},
                "time": {
                    "not_before": _instant(0, level),
                    "not_after": _instant(59 - level, 0),
                },
                "reputation": {"profile": REPUTATION_PROFILE_V1, "ceiling": 100},
                "values": {"profile": VALUES_PROFILE_V1, "required": []},
                "reversibility": {
                    "profile": REVERSIBILITY_PROFILE_V1,
                    "ceiling": "irreversible",
                },
            },
        }
        if parent is None:
            record = issue_authority_delegation(body, root_key["privateKey"])
        else:
            assert parent_id is not None
            record = issue_sub_authority_delegation(
                parent,
                body,
                subject_keys[parent_id]["privateKey"],
                now=_instant(0, level),
                resolve_verification_key=resolve_key,
                resolve_revocation=lambda _record: "active",
            )
        records[member["id"]] = record

    verifier = create_authority_chain_verifier(AuthorityVerifierConfig(
        "lean-ledger-sequences", "test-active", lambda: _instant(30, 0),
        resolve_key, lambda _root: True, lambda _record: "active",
    ))
    return _Registry(
        verifier=verifier,
        records=records,
        lean_id={
            cast(str, record["delegation_id"]): mid for mid, record in records.items()
        },
        bounded={
            member["id"]
            for member in _CORPUS["registry"]
            if member["spend"]["mode"] == "bounded"
        },
    )


def _observed(ledger: InMemoryAuthorityBudgetLedger, registry: _Registry) -> _Expected:
    counters = {}
    for mid in registry.bounded:
        counter = ledger.counter(cast(str, registry.records[mid]["delegation_id"]))
        counters[str(mid)] = [int(counter["reserved"]), int(counter["committed"])]
    reservations: dict[str, _Reservation | None] = {}
    for ref in _CORPUS["sequences"][0][0]["state"]["reservations"]:
        record = ledger._reservations.get(_action_ref(int(ref)))
        reservations[ref] = (
            None
            if record is None
            else {
                "state": record.state,
                "unit": _UNIT_BACK.get(record.unit, record.unit),
                "amount": record.amount,
                "ids": [registry.lean_id[did] for did in record.delegation_ids],
            }
        )
    return {"counters": counters, "reservations": reservations}


def _replay(sequence: list[_Step], si: int, registry: _Registry) -> int:
    ledger = InMemoryAuthorityBudgetLedger(registry.verifier, now=lambda: _instant(30, 0))
    refused = 0
    for ti, step in enumerate(sequence):
        op = step["do"]
        where = f"sequence {si} step {ti} {json.dumps(op, sort_keys=True)}"
        if op["op"] == "reserve":
            raw = [registry.records[mid] for mid in op["chain"]]
            checked = verify_authority_chain_for_budget(raw, registry.verifier)
            if step["expect"] == "REFUSED":
                assert not checked.ok, f"{where}: verifier accepted a refused chain"
                before = copy.deepcopy((ledger._counters, ledger._reservations))
                # Deliberate negative runtime input despite the handle-only annotation.
                candidate = cast(VerifiedAuthorityChain, raw)
            else:
                assert checked.ok, f"{where}: verification failed: {checked.result}"
                candidate = checked.chain
            result = ledger.reserve(
                candidate,
                _action_ref(op["ref"]),
                _UNIT[op["unit"]],
                str(op["amount"]),
            )
            if step["expect"] == "REFUSED":
                assert (result.ok, result.code, result.state) == (
                    False,
                    "AUTHORITY_UNVERIFIED",
                    None,
                ), f"{where}: refused chain returned {result!r}"
                assert (ledger._counters, ledger._reservations) == before, where
                code = "REFUSED"
                refused += 1
            else:
                code = result.code
        elif op["op"] == "dispatch":
            code = ledger.mark_dispatched(_action_ref(op["ref"])).code
        elif op["op"] == "commit":
            code = ledger.commit(_action_ref(op["ref"])).code
        else:
            assert op["op"] == "cancel", f"{where}: unknown operation"
            code = ledger.cancel(_action_ref(op["ref"])).code
        assert code == step["expect"], (
            f"{where}: result code {code!r} != {step['expect']!r}"
        )

        # Enumerate both internal maps so state outside the model cannot hide.
        for key in ledger._counters:
            assert registry.lean_id.get(key) in registry.bounded, (
                f"{where}: unexpected counter {key}"
            )
        ref_keys = {_action_ref(int(ref)) for ref in step["state"]["reservations"]}
        for key in ledger._reservations:
            assert key in ref_keys, f"{where}: unexpected reservation {key}"
        got = _observed(ledger, registry)
        expected = step["state"]
        assert got["counters"] == expected["counters"], (
            f"{where}: counters {got['counters']} != {expected['counters']}"
        )
        for ref, exp in expected["reservations"].items():
            actual = got["reservations"][ref]
            if exp is None:
                assert actual is None, (
                    f"{where}: reservation {ref} should not exist, got {actual}"
                )
                continue
            assert actual is not None, f"{where}: reservation {ref} missing"
            fields: tuple[Literal["state", "unit", "amount"], ...] = (
                "state",
                "unit",
                "amount",
            )
            for field in fields:
                assert actual[field] == exp[field], (
                    f"{where}: reservation {ref} {field}: {actual} != {exp}"
                )
            # Sorted lists preserve multiplicity, like TypeScript's sameSet.
            assert sorted(actual["ids"]) == sorted(exp["ids"]), (
                f"{where}: reservation {ref} charged {actual['ids']} != {exp['ids']}"
            )
    return refused


def test_vendored_corpus_matches_recorded_digest() -> None:
    assert hashlib.sha256(_RAW).hexdigest() == _SHA256


def test_every_sequence_matches_the_f7_model(registry: _Registry) -> None:
    refused = sum(
        _replay(seq, si, registry) for si, seq in enumerate(_CORPUS["sequences"])
    )
    assert refused > 0, "the corpus exercises refused chains"


@pytest.mark.parametrize("corruption", ["counters", "result code"])
def test_same_replay_rejects_corrupted_expectations(
    registry: _Registry, corruption: str
) -> None:
    si = next(
        i
        for i, seq in enumerate(_CORPUS["sequences"])
        if any(s["expect"] == "RESERVED" for s in seq)
    )
    sequence = copy.deepcopy(_CORPUS["sequences"][si])
    step = next(s for s in sequence if s["expect"] == "RESERVED")
    if corruption == "counters":
        touched = next(
            key for key, counter in step["state"]["counters"].items() if counter[0] > 0
        )
        step["state"]["counters"][touched][0] += 1
    else:
        step["expect"] = "CUMULATIVE_EXCEEDED"
    with pytest.raises(AssertionError, match=corruption):
        _replay(sequence, si, registry)
