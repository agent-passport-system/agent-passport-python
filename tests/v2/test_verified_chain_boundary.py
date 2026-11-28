# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Runtime boundary cases mirrored from TypeScript 262f657 and Python copy cases."""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import json
import pickle
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

import agent_passport as aps
from agent_passport.crypto import generate_key_pair
from agent_passport.v2.authority_delegation import (
    AuthorityChainVerifier,
    AuthorityVerifierConfig,
    InMemoryAuthorityBudgetLedger,
    VerifiedAuthorityChain,
    compute_authority_delegation_id,
    consume_verified_authority_chain,
    create_authority_chain_verifier,
    issue_authority_delegation,
    sign_authority_delegation,
    verify_authority_chain_for_budget,
    verify_authority_delegation_chain,
)
from agent_passport.v2.chain_selection import (
    HeldChain,
    RequiredSpendV1,
    select_chain_for_action,
    select_with_fallback,
)

START = "2026-07-18T22:00:00.000Z"
NOW = "2026-07-18T22:10:00.000Z"
END = "2026-07-18T23:00:00.000Z"
UNIT = "iso4217:USD:minor"
REF = "a" * 64


def fixture(**overrides):
    root_key, child_key = generate_key_pair(), generate_key_pair()
    body = {
        "record_type": "aps:authority-delegation:v1",
        "version": "1.0",
        "parent_delegation_id": None,
        "issuer": "did:example:root",
        "subject": "did:example:agent",
        "verification_method": "did:example:root#key",
        "issued_at": START,
        "nonce": "1" * 32,
        "authority": {
            "scope": {"profile": "aps-hierarchical-v1", "grants": ["commerce:*"]},
            "spend": {
                "mode": "bounded",
                "unit": UNIT,
                "per_action": "100",
                "cumulative": "100",
            },
            "depth": {"remaining": 2},
            "time": {"not_before": START, "not_after": END},
            "reputation": {"profile": "aps-score-0-100-v1", "ceiling": 100},
            "values": {"profile": "aps-values-identifiers-v1", "required": []},
            "reversibility": {"profile": "aps-tci-v1", "ceiling": "irreversible"},
        },
    }
    root = issue_authority_delegation(body, root_key["privateKey"])
    child_body = copy.deepcopy(body)
    child_body.update(
        parent_delegation_id=root["delegation_id"],
        issuer=root["subject"],
        subject="did:example:leaf",
        verification_method=root["subject"] + "#key",
        nonce="2" * 32,
    )
    child_body["authority"]["depth"]["remaining"] = 1

    def signed_child(edit=lambda _: None):
        child = copy.deepcopy(child_body)
        edit(child)
        unsigned = {**child, "delegation_id": compute_authority_delegation_id(child)}
        return {
            **unsigned,
            "signature": sign_authority_delegation(unsigned, child_key["privateKey"]),
        }

    config = AuthorityVerifierConfig(
        "test-policy",
        "test-source",
        lambda: NOW,
        lambda _issuer, method, _at: (
            root_key["publicKey"]
            if method == root["verification_method"]
            else child_key["publicKey"]
        ),
        lambda candidate: candidate["delegation_id"] == root["delegation_id"],
        lambda _: "active",
    )
    config = dataclasses.replace(config, **overrides)
    return SimpleNamespace(
        root=root,
        records=[root, signed_child()],
        config=config,
        verifier=create_authority_chain_verifier(config),
        signed_child=signed_child,
    )


def handle(f, records=None, verifier=None):
    checked = verify_authority_chain_for_budget(
        f.records if records is None else records,
        f.verifier if verifier is None else verifier,
    )
    assert checked.ok, checked.result
    return checked.chain


def ledger(f, **options):
    return InMemoryAuthorityBudgetLedger(f.verifier, **{"now": lambda: NOW, **options})


def state(store):
    return copy.deepcopy((store._counters, store._reservations))


def refused(store, candidate, code="AUTHORITY_UNVERIFIED", *args):
    before = state(store)
    result = store.reserve(candidate, *(args or (REF, UNIT, "25")))
    assert (result.ok, result.code, result.state) == (False, code, None)
    assert state(store) == before


def thaw(value):
    from collections.abc import Mapping

    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw(item) for item in value]
    return value


def test_root_exports_control_counters_and_context():
    for name in (
        "AuthorityVerifierConfig",
        "AuthorityChainVerifier",
        "VerifiedAuthorityChain",
        "create_authority_chain_verifier",
        "verify_authority_chain_for_budget",
        "consume_verified_authority_chain",
    ):
        assert getattr(aps, name) is globals()[name]
    f = fixture()
    chain = handle(f)
    store = ledger(f)
    assert store.reserve(chain, REF, UNIT, "25").code == "RESERVED"
    for record in f.records:
        assert store.counter(record["delegation_id"]) == {
            "reserved": "25",
            "committed": "0",
        }
    assert dataclasses.asdict(chain.context) == {
        "policy_id": "test-policy",
        "revocation_source_id": "test-source",
        "evaluated_at": NOW,
        "verified_at": NOW,
        "valid_from": START,
        "valid_until": END,
        "revocation_check": {
            "started_at": NOW,
            "completed_at": NOW,
            "source_as_of": None,
            "source_revision": None,
        },
    }


@pytest.mark.parametrize(
    "fault,code",
    [
        ("signature", "SIGNATURE_INVALID"),
        ("trust", "ROOT_UNTRUSTED"),
        ("attenuation", "SCOPE_WIDENING"),
        ("expiry", "EXPIRED"),
        ("revoked", "REVOKED"),
        ("unknown", "REVOCATION_UNKNOWN"),
        ("profile", "UNSUPPORTED_PROFILE"),
    ],
)
def test_failed_verification_issues_no_handle_and_preserves_result(fault, code):
    f = fixture()
    config, records = f.config, f.records
    if fault == "signature":
        records = [f.root, {**records[1], "signature": "0" * 128}]
    if fault == "trust":
        config = dataclasses.replace(config, trust_root=lambda _: False)
    if fault == "attenuation":
        records = [
            f.root,
            f.signed_child(
                lambda body: body["authority"]["scope"].update(grants=["*"])
            ),
        ]
    if fault == "expiry":
        config = dataclasses.replace(config, now=lambda: END)
    if fault in ("revoked", "unknown"):
        config = dataclasses.replace(config, resolve_revocation=lambda _: fault)
    if fault == "profile":
        records = [
            f.root,
            f.signed_child(
                lambda body: body["authority"]["scope"].update(profile="other-profile")
            ),
        ]
    checked = verify_authority_chain_for_budget(
        records, create_authority_chain_verifier(config)
    )
    assert not checked.ok and not hasattr(checked, "chain")
    assert checked.result.failures[0].code == code
    assert checked.result == verify_authority_delegation_chain(
        records,
        now=config.now(),
        resolve_verification_key=config.resolve_verification_key,
        trust_root=config.trust_root,
        resolve_revocation=config.resolve_revocation,
    )


def test_membership_before_candidate_reads_hashes_equality_and_clock():
    f = fixture()

    class Hostile:
        @property
        def records(self):
            pytest.fail("candidate property was read")

        def __hash__(self):
            raise AssertionError("candidate was hashed")

        def __eq__(self, other):
            pytest.fail("candidate was compared")

    store = ledger(f, now=lambda: pytest.fail("consumer clock read before identity"))
    for candidate in (Hostile(), None, False, 1, "chain", [], {}, lambda: None):
        refused(store, candidate)

    class Wrapped(VerifiedAuthorityChain):
        def __hash__(self):
            raise AssertionError("subclass was hashed")

    refused(store, Wrapped(handle(f).records, handle(f).context))


def test_forged_copied_pickled_and_deserialized_handles_are_refused():
    f = fixture()
    chain, store = handle(f), ledger(f)
    decoded = json.loads(
        json.dumps(
            {
                "records": thaw(chain.records),
                "context": dataclasses.asdict(chain.context),
            }
        )
    )
    for candidate in (
        VerifiedAuthorityChain(chain.records, chain.context),
        object.__new__(VerifiedAuthorityChain),
        copy.copy(chain),
        copy.deepcopy(chain),
        pickle.loads(pickle.dumps(chain)),
        decoded,
        SimpleNamespace(records=chain.records, context=chain.context),
    ):
        assert candidate is not chain
        refused(store, candidate)
    assert (
        store.reserve(handle(f, decoded["records"]), REF, UNIT, "25").code == "RESERVED"
    )


@pytest.mark.parametrize(
    "edit",
    [
        lambda a: a.reverse(),
        lambda a: a.append(a[0]),
        lambda a: a.pop(),
        lambda a: a.__setitem__(0, a[1]),
    ],
)
def test_container_edits_do_not_change_snapshot(edit):
    f = fixture()
    chain = handle(f)
    before = copy.deepcopy(f.records)
    edit(f.records)
    assert thaw(chain.records) == before
    assert ledger(f).reserve(chain, REF, UNIT, "25").code == "RESERVED"


def test_nested_input_edits_and_callback_writes_are_isolated():
    f = fixture()
    before = copy.deepcopy(f.records)

    def trust(record):
        record["authority"]["scope"]["grants"].clear()
        f.root["authority"]["spend"] = {"mode": "unbounded"}
        return True

    def revocation(record):
        record["delegation_id"] = "changed"
        f.records.clear()
        return "active"

    verifier = create_authority_chain_verifier(
        dataclasses.replace(f.config, trust_root=trust, resolve_revocation=revocation)
    )
    chain = handle(f, verifier=verifier)
    assert thaw(chain.records) == before
    store = InMemoryAuthorityBudgetLedger(verifier, now=lambda: NOW)
    assert store.reserve(chain, REF, UNIT, "25").code == "RESERVED"
    for record in before:
        assert store.counter(record["delegation_id"])["reserved"] == "25"


def test_all_exposed_data_is_immutable_and_consumption_cannot_issue_handles():
    f = fixture()
    checked = verify_authority_chain_for_budget(f.records, f.verifier)
    assert checked.ok
    chain = checked.chain
    for mutate in (
        lambda: setattr(chain, "records", ()),
        lambda: chain.records[0]["authority"]["spend"].__setitem__("per_action", "0"),
        lambda: chain.records[1]["authority"]["scope"]["grants"].append("other:*"),
        lambda: setattr(chain.context, "verified_at", END),
        lambda: setattr(chain.context.revocation_check, "source_as_of", NOW),
        lambda: setattr(checked, "ok", False),
        lambda: setattr(checked.result, "state", "invalid"),
    ):
        with pytest.raises((AttributeError, TypeError)):
            mutate()
    consumed = consume_verified_authority_chain(chain, f.verifier, now=lambda: NOW)
    assert consumed.ok
    assert consumed.records == chain.records and consumed.context == chain.context
    # The handle's view, the consumed view and the registry are separate objects.
    assert consumed.records is not chain.records
    assert consumed.records[0] is not chain.records[0]
    assert consumed.context is not chain.context
    refused(ledger(f), consumed)


def test_verifier_identity_precedes_clock_arguments_footprint_and_idempotency():
    f = fixture()
    chain = handle(f)
    other = create_authority_chain_verifier(f.config)
    calls = []
    store = ledger(f, now=lambda: calls.append(True) or NOW)
    assert store.reserve(chain, REF, UNIT, "25").code == "RESERVED"
    calls.clear()
    refused(store, copy.copy(chain), "AUTHORITY_UNVERIFIED", [], [], "bad")
    refused(
        store, handle(f, verifier=other), "AUTHORITY_CONTEXT_MISMATCH", [], [], "bad"
    )
    assert calls == []
    assert store.reserve(chain, REF, UNIT, "25").code == "IDEMPOTENT"
    refused(store, f.records)


def test_separate_module_registry_requires_local_verification():
    from agent_passport.v2.authority_delegation import verify

    spec = importlib.util.spec_from_file_location(
        verify.__package__ + ".other_verify", verify.__file__
    )
    other = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(other)
    f = fixture()
    chain = handle(f)
    verifier = other.create_authority_chain_verifier(f.config)
    assert (
        other.consume_verified_authority_chain(chain, verifier, now=lambda: NOW).code
        == "AUTHORITY_UNVERIFIED"
    )
    local = other.verify_authority_chain_for_budget(thaw(chain.records), verifier)
    assert (
        local.ok
        and other.consume_verified_authority_chain(
            local.chain, verifier, now=lambda: NOW
        ).ok
    )
    refused(ledger(f), local.chain)


@pytest.mark.parametrize("at", [END, "bad-clock", "2026-07-18T22:09:59.999Z", START])
def test_staleness_precedes_bad_arguments_and_idempotency(at):
    f = fixture()
    chain = handle(f)
    current = [NOW]
    store = ledger(f, now=lambda: current[0])
    assert store.reserve(chain, REF, UNIT, "25").code == "RESERVED"
    current[0] = at
    refused(store, chain, "AUTHORITY_STALE")
    refused(store, chain, "AUTHORITY_STALE", [], [], "bad")


def test_validity_intersection_and_half_open_boundary():
    f = fixture(now=lambda: START)
    end = "2026-07-18T22:50:00.000Z"
    child = f.signed_child(lambda body: body["authority"]["time"].update(not_after=end))
    chain = handle(f, [f.root, child])
    assert chain.context.valid_from == START and chain.context.valid_until == end
    assert ledger(f, now=lambda: START).reserve(chain, REF, UNIT, "25").ok
    refused(ledger(f, now=lambda: end), chain, "AUTHORITY_STALE")
    refused(ledger(f, now=lambda: "2026-07-18T21:59:59.999Z"), chain, "AUTHORITY_STALE")


@pytest.mark.parametrize("age", [-1, float("nan"), float("inf"), True, "1000"])
def test_invalid_maximum_age_refuses_without_mutation(age):
    f = fixture()
    refused(ledger(f, max_verification_age_ms=age), handle(f), "AUTHORITY_STALE")


def test_maximum_age_inclusive_and_invalid_consumer_clock():
    f = fixture()
    chain = handle(f)
    store = ledger(
        f, now=lambda: "2026-07-18T22:10:01.000Z", max_verification_age_ms=1000
    )
    assert store.reserve(chain, REF, UNIT, "25").ok
    refused(
        ledger(f, now=lambda: "2026-07-18T22:10:01.001Z", max_verification_age_ms=1000),
        chain,
        "AUTHORITY_STALE",
    )

    def broken():
        raise RuntimeError("clock unavailable")

    refused(ledger(f, now=broken), chain, "AUTHORITY_STALE")


def test_observed_query_intervals_and_configuration_capture():
    f = fixture()
    calls = []

    def clock():
        calls.append(True)
        return (
            (
                datetime.fromisoformat(NOW.replace("Z", "+00:00"))
                + timedelta(milliseconds=len(calls) - 1)
            )
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )

    config = SimpleNamespace(
        **{
            field.name: getattr(f.config, field.name)
            for field in dataclasses.fields(f.config)
        }
    )
    config.now = clock
    verifier = create_authority_chain_verifier(config)
    config.now = lambda: END
    config.trust_root = lambda _: False
    config.resolve_verification_key = lambda *_: None
    config.resolve_revocation = lambda _: "revoked"
    config.policy_id = config.revocation_source_id = "changed"
    chain = handle(f, verifier=verifier)
    assert len(calls) == 6
    assert (
        chain.context.policy_id == "test-policy"
        and chain.context.revocation_source_id == "test-source"
    )
    assert chain.context.revocation_check.started_at == "2026-07-18T22:10:00.001Z"
    assert chain.context.revocation_check.completed_at == "2026-07-18T22:10:00.004Z"
    assert chain.context.verified_at == "2026-07-18T22:10:00.005Z"


@pytest.mark.parametrize("boundary", range(1, 6))
@pytest.mark.parametrize("fault", ["throws", "noncanonical", "rollback"])
def test_clock_fault_at_every_query_edge_and_completion_issues_no_handle(
    boundary, fault
):
    f = fixture()
    calls = []

    def clock():
        index = len(calls)
        calls.append(index)
        if index == boundary:
            if fault == "throws":
                raise RuntimeError("clock unavailable")
            return "2026-07-18T22:10:00Z" if fault == "noncanonical" else START
        return NOW[:-4] + f"{index:03d}Z"

    checked = verify_authority_chain_for_budget(
        f.records,
        create_authority_chain_verifier(dataclasses.replace(f.config, now=clock)),
    )
    assert not checked.ok and not hasattr(checked, "chain")
    assert checked.result.failures[0].code == "NONCANONICAL_VALUE"
    assert len(calls) == 6


@pytest.mark.parametrize("verifier", [None, {}, AuthorityChainVerifier()])
def test_unknown_verifier_returns_no_handle(verifier):
    checked = verify_authority_chain_for_budget(fixture().records, verifier)
    assert not checked.ok and checked.result.failures[0].code == "SCHEMA_INVALID"
    assert not hasattr(checked, "chain")


@pytest.mark.parametrize("clock", [lambda: "invalid", lambda: 1])
def test_invalid_evaluation_clock_returns_no_handle(clock):
    f = fixture(now=clock)
    checked = verify_authority_chain_for_budget(f.records, f.verifier)
    assert not checked.ok and checked.result.failures[0].code == "NONCANONICAL_VALUE"


def test_expiry_during_verification_cannot_reserve():
    f = fixture()
    child = f.signed_child(
        lambda body: body["authority"]["time"].update(
            not_after="2026-07-18T22:10:00.003Z"
        )
    )
    ticks = iter(f"2026-07-18T22:10:00.{n:03d}Z" for n in range(6))
    verifier = create_authority_chain_verifier(
        dataclasses.replace(f.config, now=lambda: next(ticks))
    )
    checked = verify_authority_chain_for_budget([f.root, child], verifier)
    assert checked.ok
    refused(
        InMemoryAuthorityBudgetLedger(
            verifier, now=lambda: checked.chain.context.verified_at
        ),
        checked.chain,
        "AUTHORITY_STALE",
    )


@pytest.mark.parametrize("fallback", [False, True])
def test_selection_without_spend_refuses_authority_that_expired_during_verification(
    fallback,
):
    f = fixture()
    child = f.signed_child(
        lambda body: body["authority"]["time"].update(
            not_after="2026-07-18T22:10:00.003Z"
        )
    )
    ticks = iter(f"2026-07-18T22:10:00.{n:03d}Z" for n in range(6))
    verifier = create_authority_chain_verifier(
        dataclasses.replace(f.config, now=lambda: next(ticks))
    )
    shared = {
        "held": [HeldChain("one", [f.root, child])],
        "required_grants": ["commerce:checkout"],
        "verifier": verifier,
    }
    result = (
        select_with_fallback(**shared, preferred_chain_id="one", fallback=None)
        if fallback
        else select_chain_for_action(**shared)
    )
    assert not result.selected and result.code == "selection_undecided"
    assert [e.code for e in result.evaluations] == ["AUTHORITY_STALE"]
    assert result.evaluations[0].outcome == "undecided"


@pytest.mark.parametrize("fallback", [False, True])
def test_selection_without_spend_authorizes_a_chain_valid_at_completion(fallback):
    f = fixture()
    shared = {
        "held": [HeldChain("one", f.records)],
        "required_grants": ["commerce:checkout"],
        "verifier": create_authority_chain_verifier(f.config),
    }
    result = (
        select_with_fallback(**shared, preferred_chain_id="one", fallback=None)
        if fallback
        else select_chain_for_action(**shared)
    )
    assert result.selected
    assert [e.code for e in result.evaluations] == ["scope_covered"]


def test_maximum_age_type_check_never_runs_caller_equality():
    f = fixture()

    class Meta(type):
        def __eq__(cls, other):
            raise RuntimeError("caller equality ran")

        __hash__ = type.__hash__

    class Age(metaclass=Meta):
        pass

    refused(ledger(f, max_verification_age_ms=Age()), handle(f), "AUTHORITY_STALE")


@pytest.mark.parametrize("fallback", [False, True])
def test_selection_reserves_exact_handle_once_and_keeps_context_refusal_undecided(
    fallback,
):
    f = fixture()
    calls, received = [], []
    verifier = create_authority_chain_verifier(
        dataclasses.replace(
            f.config, resolve_revocation=lambda _: calls.append(True) or "active"
        )
    )
    store = InMemoryAuthorityBudgetLedger(verifier, now=lambda: NOW)

    class Recorder:
        def reserve(self, chain, ref, unit, amount):
            received.append(chain)
            assert thaw(chain.records) == f.records
            return store.reserve(chain, ref, unit, amount)

    shared = {
        "held": [HeldChain("one", f.records)],
        "required_grants": ["commerce:checkout"],
        "verifier": verifier,
        "required_spend": RequiredSpendV1(UNIT, "25", REF),
        "reserve_budget": Recorder(),
    }
    result = (
        select_with_fallback(**shared, preferred_chain_id="one", fallback=None)
        if fallback
        else select_chain_for_action(**shared)
    )
    assert result.selected and len(calls) == 2 and len(received) == 1
    shared["reserve_budget"] = ledger(f)
    result = (
        select_with_fallback(**shared, preferred_chain_id="one", fallback=None)
        if fallback
        else select_chain_for_action(**shared)
    )
    assert not result.selected and result.code == "selection_undecided"
    assert (
        len(result.evaluations) == 1
        and result.evaluations[0].code == "AUTHORITY_CONTEXT_MISMATCH"
    )


def test_input_mutations_after_verification_leave_records_and_budgets_unchanged():
    f = fixture()
    chain = handle(f)
    before = copy.deepcopy(f.records)
    f.root["authority"]["spend"].update(per_action="0", cumulative="0")
    f.records[1]["authority"]["scope"]["grants"].append("other:*")
    f.root["authority"]["time"]["not_after"] = START
    f.root["delegation_id"] = "changed"
    assert thaw(chain.records) == before
    store = ledger(f)
    assert store.reserve(chain, REF, UNIT, "25").ok
    for record in before:
        assert store.counter(record["delegation_id"])["reserved"] == "25"


@pytest.mark.parametrize(
    "field,value",
    [
        ("policy_id", ""),
        ("policy_id", 1),
        ("revocation_source_id", ""),
        ("now", None),
        ("resolve_verification_key", None),
        ("trust_root", None),
        ("resolve_revocation", None),
    ],
)
def test_factory_requires_ids_and_all_callbacks(field, value):
    config = dataclasses.replace(fixture().config, **{field: value})
    with pytest.raises(TypeError):
        create_authority_chain_verifier(config)


@pytest.mark.parametrize(
    "raw,code",
    [
        ([], "SCHEMA_INVALID"),
        ([None], "SCHEMA_INVALID"),
        ([None] * 257, "RESOURCE_LIMIT"),
    ],
)
def test_unusable_chain_issues_no_handle(raw, code):
    checked = verify_authority_chain_for_budget(raw, fixture().verifier)
    assert not checked.ok and checked.result.failures[0].code == code
    assert not hasattr(checked, "chain")


def test_snapshot_does_not_invoke_copy_hooks_or_hostile_metaclasses():
    f = fixture()

    class HostileMeta(type):
        def __eq__(cls, other):
            raise AssertionError("metaclass equality called")

    class Hostile(metaclass=HostileMeta):
        def __deepcopy__(self, memo):
            raise AssertionError("copy hook called")

    records = copy.deepcopy(f.records)
    records[0]["authority"]["scope"]["grants"] = Hostile()
    checked = verify_authority_chain_for_budget(records, f.verifier)
    assert not checked.ok and checked.result.failures[0].code == "SCHEMA_INVALID"


def test_default_consumer_clock_is_canonical_and_can_be_replaced(monkeypatch):
    from agent_passport.v2.authority_delegation import verify

    f = fixture()
    assert verify.is_canonical_timestamp(verify._utc_now())
    chain = handle(f)
    monkeypatch.setattr(verify, "_utc_now", lambda: NOW)
    assert InMemoryAuthorityBudgetLedger(f.verifier).reserve(chain, REF, UNIT, "25").ok
    assert consume_verified_authority_chain(chain, f.verifier).ok


def test_shadow_properties_do_not_replace_ledger_construction_context():
    f = fixture()
    other = create_authority_chain_verifier(f.config)
    store = ledger(f, max_verification_age_ms=0)
    store.verifier = other
    store.now = lambda: END
    store.max_verification_age_ms = -1
    store.clock_options = {"now": lambda: END}
    refused(store, handle(f, verifier=other), "AUTHORITY_CONTEXT_MISMATCH")
    assert store.reserve(handle(f), REF, UNIT, "25").ok


def test_authorized_fallback_reserves_retained_handles_without_reverification():
    f = fixture()
    limited = f.signed_child(
        lambda body: body["authority"]["spend"].update(per_action="10")
    )
    calls = {"keys": 0, "trust": 0, "revocation": 0, "clock": 0, "ledger": 0}

    def count(name, callback):
        def counted(*args):
            calls[name] += 1
            return callback(*args)

        return counted

    config = dataclasses.replace(
        f.config,
        now=count("clock", f.config.now),
        resolve_verification_key=count("keys", f.config.resolve_verification_key),
        trust_root=count("trust", f.config.trust_root),
        resolve_revocation=count("revocation", f.config.resolve_revocation),
    )
    verifier = create_authority_chain_verifier(config)
    retained, reserved = [], []

    class RecordingLedger(InMemoryAuthorityBudgetLedger):
        def reserve(self, chain, ref, unit, amount):
            reserved.append(chain)
            assert chain is retained[-1]
            return super().reserve(chain, ref, unit, amount)

    store = RecordingLedger(verifier, now=count("ledger", lambda: NOW))

    class Recorder:
        def reserve(self, chain, ref, unit, amount):
            retained.append(chain)
            return store.reserve(chain, ref, unit, amount)

    result = select_with_fallback(
        [HeldChain("preferred", [f.root, limited]), HeldChain("fallback", f.records)],
        preferred_chain_id="preferred",
        fallback={"authorization_ref": "caller-approved-switch"},
        required_grants=["commerce:checkout"],
        verifier=verifier,
        required_spend=RequiredSpendV1(UNIT, "25", REF),
        reserve_budget=Recorder(),
    )
    assert (
        result.selected
        and result.chain_id == "fallback"
        and result.switched_from == "preferred"
    )
    assert (
        result.fallback_ref == "caller-approved-switch" and result.fallback_considered
    )
    assert [item.code for item in result.evaluations] == [
        "PER_ACTION_EXCEEDED",
        "RESERVED",
    ]
    assert len(retained) == len(reserved) == 2 and retained[0] is not retained[1]
    assert calls == {"keys": 4, "trust": 2, "revocation": 4, "clock": 12, "ledger": 2}
    assert store.counter(limited["delegation_id"]) == {
        "reserved": "0",
        "committed": "0",
    }
    for record in f.records:
        assert store.counter(record["delegation_id"])["reserved"] == "25"


def test_comparison_never_exposes_verified_record_storage():
    f = fixture()
    chain = handle(f)
    seen = []

    class Probe:
        def __eq__(self, other):
            seen.append(type(other).__name__)
            if isinstance(other, dict):
                other.clear()
            return False

        __hash__ = object.__hash__

    for record in chain.records:
        assert (record == Probe()) is False
        assert (record["authority"] == Probe()) is False
        assert (record["authority"]["spend"] == Probe()) is False
    assert "dict" not in seen
    assert store_reserves(f, chain)


def store_reserves(f, chain):
    return ledger(f).reserve(chain, REF, UNIT, "25").code == "RESERVED"


def test_public_view_changes_do_not_reach_consumption():
    f = fixture()
    chain = handle(f)
    object.__setattr__(chain.context, "valid_until", "2099-01-01T00:00:00.000Z")
    object.__setattr__(chain.context, "verified_at", "2000-01-01T00:00:00.000Z")
    consumed = consume_verified_authority_chain(chain, f.verifier, now=lambda: END)
    assert not consumed.ok and consumed.code == "AUTHORITY_STALE"
    first = consume_verified_authority_chain(chain, f.verifier, now=lambda: NOW)
    assert first.ok
    object.__setattr__(first.context, "valid_until", "2099-01-01T00:00:00.000Z")
    again = consume_verified_authority_chain(chain, f.verifier, now=lambda: END)
    assert not again.ok and again.code == "AUTHORITY_STALE"


@pytest.mark.parametrize("prop", ["code", "ok"])
def test_reserver_result_getter_that_raises_leaves_selection_undecided(prop):
    f = fixture()
    reads = []

    class Result:
        @property
        def code(self):
            reads.append("code")
            if prop == "code":
                raise RuntimeError("code read")
            return "RESERVED"

        @property
        def ok(self):
            reads.append("ok")
            if prop == "ok":
                raise RuntimeError("ok read")
            return True

    class Reserver:
        def reserve(self, chain, ref, unit, amount):
            return Result()

    result = select_chain_for_action(
        held=[HeldChain("one", f.records)],
        required_grants=["commerce:checkout"],
        verifier=f.verifier,
        required_spend=RequiredSpendV1(UNIT, "25", REF),
        reserve_budget=Reserver(),
    )
    # The getter that raises was reached, so the guard around it is what is tested.
    assert prop in reads
    # Unavailable, not a refusal: the reserver may have changed its own state first.
    assert not result.selected and result.code == "selection_undecided"
    assert [(e.outcome, e.code) for e in result.evaluations] == [
        ("undecided", "spend_ledger_unavailable")
    ]


def test_presentation_check_runs_no_caller_key_equality():
    f = fixture()
    ran = []
    armed = [False]

    class Key:
        def __hash__(self):
            return hash("parent_delegation_id")

        def __eq__(self, other):
            if not armed[0]:
                return False
            ran.append(True)
            raise RuntimeError("caller equality ran")

    # Without the real string key, a lookup for it reaches the colliding key.
    member = {k: v for k, v in f.records[1].items() if k != "parent_delegation_id"}
    member[Key()] = None
    armed[0] = True
    result = select_chain_for_action(
        held=[HeldChain("one", [f.records[0], member])],
        required_grants=["commerce:checkout"],
        verifier=f.verifier,
    )
    assert ran == []
    assert not result.selected
