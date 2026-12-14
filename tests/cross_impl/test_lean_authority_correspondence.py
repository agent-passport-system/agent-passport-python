# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Replay the Lean authority corpus (formal/lean/Vectors.lean) against the Python SDK.

See lean-correspondence.PROVENANCE.md for the source commit and byte digest. This is a
port of tests/v2/authority-lean-correspondence.test.ts in the TypeScript SDK, case for
case. Expected values come from Lean deciders proved equal to their relations. A
disagreement is a finding about correspondence, never a reason to edit the corpus.
A pass means agreement on these exhaustive small-universe cases, not on every input.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

from agent_passport.crypto import public_key_from_private
from agent_passport.v2.authority_delegation import (
    AUTHORITY_DELEGATION_RECORD_TYPE,
    AUTHORITY_DELEGATION_VERSION,
    REPUTATION_PROFILE_V1,
    REVERSIBILITY_PROFILE_V1,
    SCOPE_PROFILE_V1,
    VALUES_PROFILE_V1,
    compare_authority,
    AuthorityValidationResult,
    compute_authority_delegation_id,
    grants_are_canonical,
    issue_authority_delegation,
    scope_grant_covers,
    scope_narrows,
    sign_authority_delegation,
    verify_authority_delegation_chain,
    verify_authority_delegation_signature,
)

FIXTURE = Path(__file__).parent / "lean-correspondence.json"
EXPECTED_SHA256 = "1511b9f6a7dd09d4ad654b74dfd96a117513c110590ccd778a412236bb1083eb"
# Exact case counts of the vendored corpus. With the digest these make a dropped or
# added case a failure, not a silent change in what the replay covers.
EXPECTED_COUNTS = {
    "step": 720, "spend": 169, "scope_narrows": 13090,
    "scope_covers": 2401, "scope_canonical": 187,
}


@pytest.fixture(scope="module")
def corpus() -> dict:
    raw = FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA256, "vendored corpus changed"
    return json.loads(raw)


def _vector(spend: dict, remaining: int) -> dict:
    return {
        "scope": {"profile": SCOPE_PROFILE_V1, "grants": ["commerce:*"]},
        "spend": spend,
        "depth": {"remaining": remaining},
        "time": {"not_before": "2026-07-18T22:00:00.000Z", "not_after": "2026-07-18T23:00:00.000Z"},
        "reputation": {"profile": REPUTATION_PROFILE_V1, "ceiling": 80},
        "values": {"profile": VALUES_PROFILE_V1, "required": ["F-001", "F-003"]},
        "reversibility": {"profile": REVERSIBILITY_PROFILE_V1, "ceiling": "compensable"},
    }


def test_corpus_is_present_and_non_trivial(corpus: dict) -> None:
    assert corpus["generator"] == "formal/lean/Vectors.lean"
    assert FIXTURE.stat().st_size < 2_000_000
    assert {k: len(corpus[k]) for k in EXPECTED_COUNTS} == EXPECTED_COUNTS
    for key in ("scope_covers", "scope_canonical", "scope_narrows", "spend", "step"):
        cases = corpus[key]
        assert isinstance(cases, list) and cases, key
        assert any(True in c.values() for c in cases), f"{key} has a true case"
        assert any(False in c.values() for c in cases), f"{key} has a false case"


def test_scope_grant_covers_agrees_with_scope_covers(corpus: dict) -> None:
    bad = [c for c in corpus["scope_covers"] if scope_grant_covers(c["parent"], c["child"]) != c["covers"]]
    assert bad == []


def test_grants_are_canonical_agrees_with_sorted_and_irredundant(corpus: dict) -> None:
    bad = [c for c in corpus["scope_canonical"] if grants_are_canonical(c["grants"]) != c["canonical"]]
    assert bad == []


def test_scope_narrows_agrees_with_scope_within(corpus: dict) -> None:
    bad = [c for c in corpus["scope_narrows"] if scope_narrows(c["parent"], c["child"]) != c["narrows"]]
    assert bad == []


def test_compare_authority_spend_agrees_with_spend_le(corpus: dict) -> None:
    # Every facet other than spend is identical and depth is a valid step,
    # so only spend can produce a failure.
    bad = []
    for c in corpus["spend"]:
        failures = compare_authority(_vector(c["parent"], 3), _vector(c["child"], 2))
        assert all(f.facet == "spend" for f in failures), failures
        if (len(failures) == 0) != c["contained"]:
            bad.append(c)
    assert bad == []


def _step_timestamp(instant: int) -> str:
    # Lean instants are seconds in one minute, padded to two digits, so numeric
    # order is canonical timestamp string order, half-open endpoints included.
    assert isinstance(instant, int) and 0 <= instant < 60
    return f"2026-07-18T22:00:{instant:02d}.000Z"


ROOT_SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
CHILD_SEED = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
OTHER_SEED = "2a" * 32
ALLOWED_CODES = {
    "DEPTH_EXHAUSTED", "DEPTH_WIDENING", "ISSUED_AT_OUTSIDE_PARENT",
    "TIME_WIDENING", "SCHEMA_INVALID",
}


def _replay_step_cases(cases, *, verify=verify_authority_delegation_chain,
                       resolve_revocation=lambda _record: "active", corrupt_child_signature=False,
                       corrupt_root_signature=False, trust=True, wrong_key_for=None):
    """Replay every step case. Returns (disagreements, tally, failure_codes).

    The keyword arguments exist only for the negative controls below, which check that
    this harness reports a broken verifier or a changed environment as disagreements.
    """
    # Public deterministic test seeds, never operational signing keys.
    root_key = public_key_from_private(ROOT_SEED)
    child_key = public_key_from_private(CHILD_SEED)
    # A third, valid public key that signed nothing here. Used only by the wrong-key control.
    other_key = public_key_from_private(OTHER_SEED)
    bad = []
    tally: Counter = Counter()
    failure_codes: Counter = Counter()
    for c in cases:
        root_authority = _vector({"mode": "unbounded"}, c["parent_remaining"])
        root_authority["time"] = {"not_before": _step_timestamp(10), "not_after": _step_timestamp(20)}
        root = issue_authority_delegation({
            "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
            "version": AUTHORITY_DELEGATION_VERSION,
            "parent_delegation_id": None,
            "issuer": "did:example:root",
            "subject": "did:example:agent-a",
            "verification_method": "did:example:root#key-1",
            "issued_at": _step_timestamp(10),
            "nonce": "00112233445566778899aabbccddeeff",
            "authority": root_authority,
        }, ROOT_SEED)
        child_authority = _vector({"mode": "unbounded"}, c["child_remaining"])
        child_authority["time"] = {
            "not_before": _step_timestamp(c["not_before"]),
            "not_after": _step_timestamp(c["not_after"]),
        }
        body = {
            "record_type": AUTHORITY_DELEGATION_RECORD_TYPE,
            "version": AUTHORITY_DELEGATION_VERSION,
            "parent_delegation_id": root["delegation_id"],
            "issuer": root["subject"],
            "subject": "did:example:agent-b",
            "verification_method": f"{root['subject']}#key-1",
            "issued_at": _step_timestamp(c["issued_at"]),
            "nonce": "102132435465768798a9bacbdcedfe0f",
            "authority": child_authority,
        }
        # issue_sub_authority_delegation refuses invalid children before signing.
        # Build and sign every child directly so the chain verifier judges it.
        unsigned = {**body, "delegation_id": compute_authority_delegation_id(body)}
        child = {**unsigned, "signature": sign_authority_delegation(unsigned, CHILD_SEED)}
        assert verify_authority_delegation_signature(root, root_key)
        assert verify_authority_delegation_signature(child, child_key)
        if corrupt_child_signature:
            sig = child["signature"]
            child = {**child, "signature": ("0" if sig[0] != "0" else "1") + sig[1:]}
        if corrupt_root_signature:
            sig = root["signature"]
            root = {**root, "signature": ("0" if sig[0] != "0" else "1") + sig[1:]}

        lower = max(10, c["not_before"])
        upper = min(20, c["not_after"])
        overlaps = lower < upper
        now = _step_timestamp(lower if overlaps else 10)

        def resolve_key(issuer: str, method: str, _issued_at: str, root=root, child=child) -> str | None:
            if issuer == root["issuer"] and method == root["verification_method"]:
                return other_key if wrong_key_for == "root" else root_key
            if issuer == child["issuer"] and method == child["verification_method"]:
                return other_key if wrong_key_for == "child" else child_key
            return None

        checked = verify(
            [root, child],
            now=now,
            resolve_verification_key=resolve_key,
            trust_root=lambda candidate, root=root: trust and candidate["delegation_id"] == root["delegation_id"],
            resolve_revocation=resolve_revocation,
        )
        tally["total"] += 1
        tally["valid" if checked.valid else "invalid"] += 1
        if c["schema_rejected"]:
            tally["schema_rejected"] += 1
        for f in checked.failures:
            failure_codes[f.code] += 1
        expected = c["expected"]
        if (
            checked.valid != expected
            or checked.state != ("valid" if expected else "invalid")
            or (checked.valid and len(checked.failures) != 0)
            or (not checked.valid and (
                len(checked.failures) == 0
                or any(f.code not in ALLOWED_CODES or f.index != 1 for f in checked.failures)))
            or c["schema_rejected"] != (c["not_before"] >= c["not_after"])
            or (c["schema_rejected"] and (
                expected or not any(f.code == "SCHEMA_INVALID" for f in checked.failures)))
        ):
            bad.append({"case": c, "now": now, "state": checked.state,
                        "failures": [(f.code, f.index) for f in checked.failures]})
    return bad, tally, failure_codes


def test_signed_two_record_chains_agree_with_valid_step(corpus: dict) -> None:
    cases = corpus["step"]
    assert len(cases) == 4 * 4 * 5 * 3 * 3
    bad, tally, failure_codes = _replay_step_cases(cases)
    assert tally["total"] == len(cases)
    assert tally["valid"] > 0 and tally["invalid"] > 0 and tally["schema_rejected"] > 0
    for code in ALLOWED_CODES:
        assert failure_codes[code] > 0, f"{code} is exercised"
    assert bad == [], "disagreements are findings, not grounds to change the Lean relation"


# Negative controls. Each changes one thing the harness depends on and requires the
# harness to report disagreements. They test replay sensitivity and selected
# implementation-specific verification behavior, not general cryptographic correctness.

def _expected_valid(cases) -> int:
    return sum(1 for c in cases if c["expected"])


def test_control_revoked_root_is_reported(corpus: dict) -> None:
    cases = corpus["step"]
    bad, _, codes = _replay_step_cases(cases, resolve_revocation=lambda _record: "revoked")
    assert len(bad) == _expected_valid(cases) > 0
    assert codes["REVOKED"] > 0


def test_control_corrupt_child_signature_is_reported(corpus: dict) -> None:
    cases = corpus["step"]
    bad, _, _ = _replay_step_cases(cases, corrupt_child_signature=True)
    # Schema-rejected children fail in the schema phase before signatures are checked,
    # so they still agree. Every other case must now be reported.
    flagged = {json.dumps(b["case"], sort_keys=True) for b in bad}
    not_schema = [c for c in cases if not c["schema_rejected"]]
    assert len(not_schema) > 0
    assert all(json.dumps(c, sort_keys=True) in flagged for c in not_schema)
    assert len(bad) == len(not_schema)


def test_control_verifier_that_ignores_time_widening_is_reported(corpus: dict) -> None:
    def lenient(chain, **kwargs):
        result = verify_authority_delegation_chain(chain, **kwargs)
        codes = {f.code for f in result.failures}
        if codes and codes <= {"TIME_WIDENING"}:
            return AuthorityValidationResult(state="valid", failures=())
        return result

    bad, _, _ = _replay_step_cases(corpus["step"], verify=lenient)
    assert len(bad) > 0


def test_control_corrupt_root_signature_is_reported(corpus: dict) -> None:
    cases = corpus["step"]
    bad, _, codes = _replay_step_cases(cases, corrupt_root_signature=True)
    not_schema = [c for c in cases if not c["schema_rejected"]]
    assert len(bad) == len(not_schema) > 0
    assert codes["SIGNATURE_INVALID"] > 0


def test_control_untrusted_root_is_reported(corpus: dict) -> None:
    cases = corpus["step"]
    bad, _, _ = _replay_step_cases(cases, trust=False)
    not_schema = [c for c in cases if not c["schema_rejected"]]
    assert len(bad) == len(not_schema) > 0


def test_control_unknown_revocation_is_reported(corpus: dict) -> None:
    cases = corpus["step"]
    bad, _, codes = _replay_step_cases(cases, resolve_revocation=lambda _record: "unknown")
    assert len(bad) == _expected_valid(cases) > 0
    assert codes["REVOCATION_UNKNOWN"] > 0


def test_control_verifier_that_skips_signatures_is_reported(corpus: dict, monkeypatch) -> None:
    """A chain verifier whose signature check always passes survived the first version
    of this file. Show that the corrupt-signature control kills it: under the mutant,
    the condition that control asserts no longer holds."""
    from agent_passport.v2.authority_delegation import verify as verify_module

    assert hasattr(verify_module, "verify_authority_delegation_signature")
    monkeypatch.setattr(verify_module, "verify_authority_delegation_signature",
                        lambda _delegation, _key: True)
    cases = corpus["step"]
    bad, _, _ = _replay_step_cases(cases, corrupt_child_signature=True)
    not_schema = [c for c in cases if not c["schema_rejected"]]
    assert len(bad) < len(not_schema)


@pytest.mark.parametrize("member", ["root", "child"])
def test_control_wrong_resolved_key_is_reported(corpus: dict, member: str) -> None:
    """Signatures unchanged, but the resolver returns a different valid public key for
    one member. The verifier must use the resolved key, so every chain that reaches
    signature verification becomes invalid and is reported."""
    cases = corpus["step"]
    bad, _, codes = _replay_step_cases(cases, wrong_key_for=member)
    not_schema = [c for c in cases if not c["schema_rejected"]]
    flagged = {json.dumps(b["case"], sort_keys=True) for b in bad}
    assert all(json.dumps(c, sort_keys=True) in flagged for c in not_schema)
    assert len(bad) == len(not_schema) > 0
    assert codes["SIGNATURE_INVALID"] > 0
