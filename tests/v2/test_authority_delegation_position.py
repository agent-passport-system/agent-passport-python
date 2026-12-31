# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Every per-record check in the chain verifier, with one fault placed at each position
of a five-record chain. A chain of two records cannot tell a verifier that checks every
record from one that stops after the first step, looks only at the last one, or compares
every grant with the root. Positions 2 and 3 are the ones only a longer chain can reach.
Prompted by cosai-oasis/ws4-secure-design-agentic-systems#410.

Mirrors the TypeScript SDK's tests/v2/authority-delegation-position.test.ts.
"""

from __future__ import annotations

import pytest
from nacl.signing import SigningKey

from agent_passport.v2.authority_delegation import (
    AUTHORITY_DELEGATION_RECORD_TYPE,
    AUTHORITY_DELEGATION_VERSION,
    REPUTATION_PROFILE_V1,
    REVERSIBILITY_PROFILE_V1,
    SCOPE_PROFILE_V1,
    VALUES_PROFILE_V1,
    compute_authority_delegation_id,
    sign_authority_delegation,
    verify_authority_delegation_chain,
)

LENGTH = 5
SEEDS = [f"{n}{n}" * 32 for n in (1, 2, 3, 4, 5)]


def at(hour: int) -> str:
    return f"2026-07-18T{hour:02d}:00:00.000Z"


def party(i: int) -> str:
    return f"did:example:party-{i}"


KEYS = {
    f"{party(i)}#key-1": SigningKey(bytes.fromhex(seed)).verify_key.encode().hex()
    for i, seed in enumerate(SEEDS)
}
every_position = pytest.mark.parametrize("position", [1, 2, 3, 4])


def wide(i: int) -> dict:
    return {
        "scope": {"profile": SCOPE_PROFILE_V1, "grants": ["payment:create", "payment:read"]},
        "spend": {"mode": "bounded", "unit": "USD", "per_action": "100", "cumulative": "1000"},
        "depth": {"remaining": 20 - i},
        "time": {"not_before": at(1), "not_after": at(23)},
        "reputation": {"profile": REPUTATION_PROFILE_V1, "ceiling": 100},
        "values": {"profile": VALUES_PROFILE_V1, "required": []},
        "reversibility": {"profile": REVERSIBILITY_PROFILE_V1, "ceiling": "irreversible"},
    }


def build(facets=lambda i: {}, edit=lambda i: {}) -> list:
    chain: list = []
    for i in range(LENGTH):
        body = {
            "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
            "version": AUTHORITY_DELEGATION_VERSION,
            "parent_delegation_id": chain[-1]["delegation_id"] if chain else None,
            "issuer": party(i),
            "subject": party(i + 1),
            "verification_method": f"{party(i)}#key-1",
            "issued_at": at(1),
            "nonce": str(i) * 32,
            "authority": {**wide(i), **facets(i)},
            **edit(i),
        }
        unsigned = {**body, "delegation_id": compute_authority_delegation_id(body)}
        chain.append({**unsigned, "signature": sign_authority_delegation(unsigned, SEEDS[i])})
    return chain


def verify(chain: list, revocation=lambda i: "active"):
    ids = [item["delegation_id"] for item in chain]
    return verify_authority_delegation_chain(
        chain,
        now=at(12),
        resolve_verification_key=lambda issuer, method, issued_at: KEYS.get(method),
        trust_root=lambda root: root["delegation_id"] == ids[0],
        resolve_revocation=lambda record: revocation(ids.index(record["delegation_id"])),
    )


def assert_fault(result, state: str, code: str, position: int) -> None:
    assert result.state == state
    assert [(item.code, item.index) for item in result.failures] == [(code, position)]


FACETS = [
    ("scope", "SCOPE_WIDENING", {"profile": SCOPE_PROFILE_V1, "grants": ["payment:read"]}),
    ("spend", "SPEND_WIDENING", {"mode": "bounded", "unit": "USD", "per_action": "10", "cumulative": "100"}),
    ("time", "TIME_WIDENING", {"not_before": at(1), "not_after": at(20)}),
    ("reputation", "REPUTATION_WIDENING", {"profile": REPUTATION_PROFILE_V1, "ceiling": 50}),
    ("values", "VALUES_WEAKENING", {"profile": VALUES_PROFILE_V1, "required": ["F-001"]}),
    ("reversibility", "REVERSIBILITY_WIDENING", {"profile": REVERSIBILITY_PROFILE_V1, "ceiling": "compensable"}),
]
every_facet = pytest.mark.parametrize("facet,code,narrow", FACETS, ids=[item[0] for item in FACETS])


def test_control_five_records_with_nothing_wrong_are_valid():
    assert verify(build()).state == "valid"


@every_facet
def test_control_narrowed_after_the_root_and_kept_narrow_is_valid(facet, code, narrow):
    assert verify(build(lambda i: {facet: narrow} if i else {})).state == "valid"


@every_position
@every_facet
def test_authority_above_the_record_before_it(facet, code, narrow, position):
    # Narrow from the record after the root up to the fault, then wide again for the rest.
    narrowed = range(0, 1) if position == 1 else range(1, position)
    chain = build(lambda i: {facet: narrow} if i in narrowed else {})
    assert_fault(verify(chain), "invalid", code, position)


@every_position
def test_depth_not_reduced(position):
    # At the first position, the depth equals the root's. At later positions, it remains
    # below the root's but equals the preceding grant's.
    def depth(i):
        return 20 - 2 * i if i < position else 22 - position - i

    assert_fault(verify(build(lambda i: {"depth": {"remaining": depth(i)}})), "invalid", "DEPTH_WIDENING", position)


@every_position
def test_unknown_field(position):
    chain = build()
    chain[position]["extra"] = True
    assert_fault(verify(chain), "invalid", "SCHEMA_INVALID", position)


@every_position
def test_identifier_that_does_not_match_the_body(position):
    chain = build()
    identifier = chain[position]["delegation_id"]
    chain[position]["delegation_id"] = identifier[:-1] + ("1" if identifier.endswith("0") else "0")
    assert_fault(verify(chain), "invalid", "ID_MISMATCH", position)


@every_position
def test_signature_by_another_key(position):
    chain = build()
    unsigned = {key: value for key, value in chain[position].items() if key != "signature"}
    chain[position] = {**unsigned, "signature": sign_authority_delegation(unsigned, SEEDS[position - 1])}
    assert_fault(verify(chain), "invalid", "SIGNATURE_INVALID", position)


@every_position
def test_repeated_record(position):
    chain = build()
    chain[position] = chain[position - 1]
    assert_fault(verify(chain), "invalid", "CHAIN_DUPLICATE_ID", position)


@every_position
@pytest.mark.parametrize(
    "change,code",
    [
        ({"parent_delegation_id": "sha256:" + "ab" * 32}, "PARENT_MISMATCH"),
        ({"issuer": "did:example:stranger"}, "CHAIN_CONTINUITY"),
        ({"issued_at": at(0)}, "ISSUED_AT_OUTSIDE_PARENT"),
    ],
    ids=["parent link", "issuer", "issued_at"],
)
def test_record_that_does_not_follow_from_its_parent(change, code, position):
    assert_fault(verify(build(edit=lambda i: change if i == position else {})), "invalid", code, position)


@every_position
def test_expired(position):
    chain = build(lambda i: {"time": {"not_before": at(1), "not_after": at(12)}} if i >= position else {})
    assert_fault(verify(chain), "invalid", "EXPIRED", position)


@every_position
def test_not_yet_valid(position):
    chain = build(
        lambda i: {"time": {"not_before": at(13), "not_after": at(23)}} if i >= position else {},
        lambda i: {"issued_at": at(13)} if i > position else {},
    )
    assert_fault(verify(chain), "invalid", "NOT_YET_VALID", position)


@every_position
@pytest.mark.parametrize(
    "status,state,code",
    [("revoked", "invalid", "REVOKED"), ("unknown", "indeterminate", "REVOCATION_UNKNOWN")],
)
def test_revocation(status, state, code, position):
    assert_fault(verify(build(), lambda i: status if i == position else "active"), state, code, position)
