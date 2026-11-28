# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""draft-pidlisnyi-aps-04 section 4.3: verification is phase-major, and the first
phase in which any member fails decides the returned state and reason. A child whose
not_before predates its issued_at fails in the child issuance time phase, after
signature, root trust and linkage. An earlier-phase fault in the same chain decides
first, including one whose state is indeterminate.

Mirrors the TypeScript SDK's tests/v2/authority-delegation-phase-order.test.ts.
"""

from __future__ import annotations

import secrets

from nacl.signing import SigningKey

from agent_passport.v2.authority_delegation import (
    AUTHORITY_DELEGATION_RECORD_TYPE,
    AUTHORITY_DELEGATION_VERSION,
    REPUTATION_PROFILE_V1,
    REVERSIBILITY_PROFILE_V1,
    SCOPE_PROFILE_V1,
    VALUES_PROFILE_V1,
    compute_authority_delegation_id,
    issue_authority_delegation,
    sign_authority_delegation,
    validate_authority_delegation_shape,
    verify_authority_delegation_chain,
)


def _keypair() -> tuple[str, str]:
    seed = secrets.token_bytes(32)
    return seed.hex(), SigningKey(seed).verify_key.encode().hex()


ROOT_SEED, ROOT_PUB = _keypair()
CHILD_SEED, CHILD_PUB = _keypair()


def at(minute: str) -> str:
    return f"2026-07-18T22:{minute}:00.000Z"


def _authority(not_before: str, not_after: str, remaining: int) -> dict:
    return {
        "scope": {"profile": SCOPE_PROFILE_V1, "grants": ["commerce:*"]},
        "spend": {"mode": "unbounded"},
        "depth": {"remaining": remaining},
        "time": {"not_before": not_before, "not_after": not_after},
        "reputation": {"profile": REPUTATION_PROFILE_V1, "ceiling": 80},
        "values": {"profile": VALUES_PROFILE_V1, "required": []},
        "reversibility": {"profile": REVERSIBILITY_PROFILE_V1, "ceiling": "compensable"},
    }


def _root_record(issued_at: str, not_before: str) -> dict:
    return issue_authority_delegation({
        "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
        "version": AUTHORITY_DELEGATION_VERSION,
        "parent_delegation_id": None,
        "issuer": "did:example:root",
        "subject": "did:example:a",
        "verification_method": "did:example:root#key-1",
        "issued_at": issued_at,
        "nonce": "00112233445566778899aabbccddeeff",
        "authority": _authority(not_before, at("59"), 3),
    }, ROOT_SEED)


def _child_issued_after_its_not_before(parent: dict, remaining: int = 2) -> dict:
    # Signed directly: the issuance helper refuses a child that breaks the issuance
    # time rule, and this test needs one to reach the verifier.
    body = {
        "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
        "version": AUTHORITY_DELEGATION_VERSION,
        "parent_delegation_id": parent["delegation_id"],
        "issuer": parent["subject"],
        "subject": "did:example:b",
        "verification_method": "did:example:a#key-1",
        "issued_at": at("10"),
        "nonce": "102132435465768798a9bacbdcedfe0f",
        "authority": _authority(at("05"), at("50"), remaining),
    }
    unsigned = {**body, "delegation_id": compute_authority_delegation_id(body)}
    return {**unsigned, "signature": sign_authority_delegation(unsigned, CHILD_SEED)}


ROOT = _root_record(at("00"), at("00"))
CHILD = _child_issued_after_its_not_before(ROOT)
KEYS = {ROOT["verification_method"]: ROOT_PUB, CHILD["verification_method"]: CHILD_PUB}


def _options(**overrides) -> dict:
    options = {
        "now": at("20"),
        "resolve_verification_key": lambda issuer, method, issued_at: KEYS.get(method),
        "trust_root": lambda root: True,
        "resolve_revocation": lambda delegation: "active",
    }
    options.update(overrides)
    return options


def _codes(result) -> list:
    return [(item.code, item.index) for item in result.failures]


def test_a_child_not_before_before_its_issued_at_alone_is_invalid_in_the_child_issuance_time_phase():
    result = verify_authority_delegation_chain([ROOT, CHILD], **_options())
    assert result.state == "invalid"
    assert _codes(result) == [("SCHEMA_INVALID", 1)]
    assert result.failures[0].message == "time.not_before cannot predate issued_at"


def test_an_unreachable_signing_key_in_an_earlier_phase_decides_first_indeterminate_not_invalid():
    def resolve(issuer, method, issued_at):
        return {"outcome": "unreachable"} if method == ROOT["verification_method"] else KEYS.get(method)

    result = verify_authority_delegation_chain([ROOT, CHILD], **_options(resolve_verification_key=resolve))
    assert result.state == "indeterminate"
    assert _codes(result) == [("KEY_UNREACHABLE", 0)]


def test_an_untrusted_root_in_an_earlier_phase_decides_first():
    result = verify_authority_delegation_chain([ROOT, CHILD], **_options(trust_root=lambda root: False))
    assert result.state == "invalid"
    assert _codes(result) == [("ROOT_UNTRUSTED", 0)]


def test_a_trust_policy_that_cannot_decide_in_an_earlier_phase_decides_first_indeterminate():
    def raising(root):
        raise RuntimeError("policy store down")

    result = verify_authority_delegation_chain([ROOT, CHILD], **_options(trust_root=raising))
    assert result.state == "indeterminate"
    assert _codes(result) == [("ROOT_UNTRUSTED", 0)]


def test_a_later_phase_attenuation_fault_does_not_decide_first_the_issuance_time_rule_does():
    # Child depth 3 under a parent with 3 remaining widens depth (phase 9).
    widened = _child_issued_after_its_not_before(ROOT, remaining=3)
    result = verify_authority_delegation_chain([ROOT, widened], **_options())
    assert result.state == "invalid"
    assert _codes(result) == [("SCHEMA_INVALID", 1)]


def test_a_later_phase_expiry_does_not_decide_first_the_issuance_time_rule_does():
    # now 22:55 is after the child's not_after 22:50 (phase 10).
    result = verify_authority_delegation_chain([ROOT, CHILD], **_options(now=at("55")))
    assert result.state == "invalid"
    assert _codes(result) == [("SCHEMA_INVALID", 1)]


def test_a_root_may_take_effect_before_its_own_issued_at():
    early = _root_record(at("10"), at("00"))
    result = verify_authority_delegation_chain([early], **_options(now=at("05")))
    assert result.state == "valid"


def test_standalone_shape_validation_still_reports_the_rule_unless_the_caller_defers_it():
    assert [item.code for item in validate_authority_delegation_shape(CHILD)] == ["SCHEMA_INVALID"]
    assert validate_authority_delegation_shape(CHILD, child_issuance_time=False) == []
