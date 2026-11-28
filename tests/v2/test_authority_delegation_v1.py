# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""AuthorityDelegationV1 unit tests for behaviour the cross-impl vectors do not cover.

The vector file tests/cross_impl/authority-delegation-v1-vectors.json (run through
the separate oracle runner) already exercises the schema, scope, compare, canonical,
verify and budget rules. Its expected states come from the draft; its failure codes
are the TypeScript SDK's vocabulary, not protocol vocabulary. This file only covers
the Python-specific and cross-cutting behaviours the vectors do not: nonce
generation, float/bool rejection, the phase order of chain verification, resolver
edge cases, budget ledger thread-safety, the no-wall-clock rule, the parse-level
size and number-token rules, canonical-pattern anchoring, non-string dict keys,
fixed-width hex checks, the bare-body refusal, revocation type-exactness, scope
grant redundancy and narrowing performance, the child issuer's `now` checks,
and I-JSON well-formedness for in-memory Python values other than the exact
str/dict/list json.loads produces.
"""

from __future__ import annotations

import ast
import copy
import json
import random
import re
import secrets
import threading
import time
from collections import OrderedDict
from pathlib import Path

import pytest
from nacl.signing import SigningKey

from agent_passport.v2.authority_delegation import (
    AuthorityDelegationError,
    AuthorityVerifierConfig,
    InMemoryAuthorityBudgetLedger,
    authority_delegation_body,
    compare_authority,
    compute_authority_delegation_id_for_write,
    create_authority_chain_verifier,
    grants_are_canonical,
    is_canonical_timestamp,
    is_valid_scope_grant,
    issue_authority_delegation,
    issue_sub_authority_delegation,
    parse_authority_delegation_json,
    scope_grant_covers,
    scope_narrows,
    sign_authority_delegation,
    validate_authority_delegation_shape,
    verify_authority_chain_for_budget,
    verify_authority_delegation_chain,
    verify_authority_delegation_signature,
)
from agent_passport.v2.authority_delegation import schema as _schema_module

_PACKAGE_DIR = Path(__file__).parent.parent.parent / "src" / "agent_passport" / "v2" / "authority_delegation"
_VECTORS_PATH = (
    Path(__file__).parent.parent / "cross_impl" / "authority-delegation-v1-vectors.json"
)


_TEST_KEYS: list[str] = []


def _keypair() -> tuple[str, str]:
    seed = secrets.token_bytes(32)
    signing_key = SigningKey(seed)
    public = signing_key.verify_key.encode().hex()
    _TEST_KEYS.append(public)
    return seed.hex(), public


_BUDGET_NOW = lambda: "2026-01-01T00:05:00.000Z"
_BUDGET_KEY_TABLE = {}
_BUDGET_VERIFIER = create_authority_chain_verifier(AuthorityVerifierConfig(
    "unit-budget", "test-active", _BUDGET_NOW,
    lambda issuer, method, issued: _BUDGET_KEY_TABLE.get((issuer, method, issued)),
    lambda _root: True, lambda _record: "active",
))


def _verified(records):
    for record in records:
        key = next(public for public in reversed(_TEST_KEYS)
                   if verify_authority_delegation_signature(record, public))
        _BUDGET_KEY_TABLE[(record["issuer"], record["verification_method"], record["issued_at"])] = key
    checked = verify_authority_chain_for_budget(records, _BUDGET_VERIFIER)
    assert checked.ok, checked.result
    return checked.chain


def _authority(**overrides) -> dict:
    authority = {
        "scope": {"profile": "aps-hierarchical-v1", "grants": ["*"]},
        "spend": {"mode": "unbounded"},
        "depth": {"remaining": 2},
        "time": {"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2026-01-02T00:00:00.000Z"},
        "reputation": {"profile": "aps-score-0-100-v1", "ceiling": 100},
        "values": {"profile": "aps-values-identifiers-v1", "required": []},
        "reversibility": {"profile": "aps-tci-v1", "ceiling": "irreversible"},
    }
    authority.update(overrides)
    return authority


def _root_body(**overrides) -> dict:
    body = {
        "record_type": "aps:authority-delegation:v1",
        "version": "1.0",
        "parent_delegation_id": None,
        "issuer": "did:example:principal",
        "subject": "did:example:agent-a",
        "verification_method": "did:example:principal#key-1",
        "issued_at": "2026-01-01T00:00:00.000Z",
        "authority": _authority(),
    }
    body.update(overrides)
    return body


def _rich_authority(**overrides) -> dict:
    """An authority vector with a concrete (non-wildcard) grant, bounded spend
    and a non-empty required-values list, so every field the trailing-newline
    tests below corrupt is actually present with a corruptible non-empty
    value."""
    return _authority(
        scope={"profile": "aps-hierarchical-v1", "grants": ["commerce:checkout"]},
        spend={"mode": "bounded", "unit": "iso4217:USD:minor", "per_action": "500", "cumulative": "1000"},
        values={"profile": "aps-values-identifiers-v1", "required": ["F-001"]},
        **overrides,
    )


def _verify_one(record: dict, public_key: str):
    return verify_authority_delegation_chain(
        [record],
        now="2026-01-01T00:05:00.000Z",
        resolve_verification_key=lambda *args: public_key,
        trust_root=lambda root: True,
        resolve_revocation=lambda delegation: "active",
    )


class TestNonceGeneration:
    def test_two_root_issuances_get_different_nonces_and_body_is_not_mutated(self):
        seed, _ = _keypair()
        body = _root_body()
        assert "nonce" not in body

        first = issue_authority_delegation(body, seed)
        second = issue_authority_delegation(body, seed)

        assert "nonce" not in body  # the caller's dict was never mutated
        assert re.match(r"^[0-9a-f]{32}$", first["nonce"])
        assert re.match(r"^[0-9a-f]{32}$", second["nonce"])
        assert first["nonce"] != second["nonce"]


class TestIssuedRecordSharesNoMutableObjectWithTheCallersBody:
    """Both issuers used to return a record built out of the caller's own
    nested "authority" dicts and lists, because the internal nonce step
    only shallow-copied the body's
    top level. A caller that mutated one of those nested objects after
    issuance (its own body template, reused for a later issuance, say)
    would silently change an already-issued record out from under it. Both
    issuers now deep-copy the body after validation, in _finish_issuance, so
    nothing in the returned record is the same object as anything in the
    caller's body, and the issued bytes are unaffected either way."""

    def test_root_record_is_unaffected_by_editing_the_bodys_authority_after_issuing(self):
        seed, public_key = _keypair()
        body = _root_body(nonce="00" * 16)

        record = issue_authority_delegation(body, seed)
        before = copy.deepcopy(record)

        body["authority"]["scope"]["grants"].append("commerce:checkout")
        body["authority"]["depth"]["remaining"] = 0
        body["authority"]["time"]["not_after"] = "2026-01-03T00:00:00.000Z"

        assert record == before
        assert _verify_one(record, public_key).state == "valid"

    def test_child_record_is_unaffected_by_editing_the_bodys_authority_after_issuing(self):
        chain = _Chain()
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
            "nonce": "22" * 16,
        }

        record = issue_sub_authority_delegation(
            chain.root,
            child_body,
            chain.agent_a_seed,
            now=child_body["issued_at"],
            resolve_verification_key=chain.resolve_verification_key,
            resolve_revocation=lambda delegation: "active",
        )
        before = copy.deepcopy(record)

        child_body["authority"]["scope"]["grants"] = ["something:else"]
        child_body["authority"]["depth"]["remaining"] = 0

        assert record == before


class TestFloatAndBoolRejection:
    def _valid_record(self) -> dict:
        seed, _ = _keypair()
        return issue_authority_delegation(_root_body(nonce="00" * 16), seed)

    def test_depth_remaining_as_float_is_rejected(self):
        record = self._valid_record()
        record["authority"] = dict(record["authority"])
        record["authority"]["depth"] = {"remaining": 2.0}
        failures = validate_authority_delegation_shape(record)
        assert any(item.code == "SCHEMA_INVALID" for item in failures)

    def test_reputation_ceiling_as_float_is_rejected(self):
        record = self._valid_record()
        record["authority"] = dict(record["authority"])
        record["authority"]["reputation"] = {"profile": "aps-score-0-100-v1", "ceiling": 80.0}
        failures = validate_authority_delegation_shape(record)
        assert any(item.code == "SCHEMA_INVALID" for item in failures)

    def test_depth_remaining_as_bool_is_rejected(self):
        record = self._valid_record()
        record["authority"] = dict(record["authority"])
        record["authority"]["depth"] = {"remaining": True}
        failures = validate_authority_delegation_shape(record)
        assert any(item.code == "SCHEMA_INVALID" for item in failures)


class _Chain:
    """Builds a signed root and a signed child under it, for the phase-order and
    resolver tests below. Two independent identities (principal, agent-a) so the
    child's issuer/verification_method differ from the root's."""

    def __init__(self):
        self.principal_seed, self.principal_pub = _keypair()
        self.agent_a_seed, self.agent_a_pub = _keypair()

        root_body = _root_body(
            issued_at="2026-01-01T00:00:00.000Z",
            authority=_authority(
                time={"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2026-01-02T00:00:00.000Z"},
            ),
        )
        self.root = issue_authority_delegation(root_body, self.principal_seed)

        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": self.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }

        def resolve_key_for_issuance(issuer, verification_method, issued_at):
            return self._key_table().get((issuer, verification_method))

        self.child = issue_sub_authority_delegation(
            self.root,
            child_body,
            self.agent_a_seed,
            now=child_body["issued_at"],
            resolve_verification_key=resolve_key_for_issuance,
            resolve_revocation=lambda delegation: "active",
        )

    def _key_table(self) -> dict:
        return {
            ("did:example:principal", "did:example:principal#key-1"): self.principal_pub,
            ("did:example:agent-a", "did:example:agent-a#key-1"): self.agent_a_pub,
        }

    def resolve_verification_key(self, issuer, verification_method, issued_at):
        return self._key_table().get((issuer, verification_method))

    def trust_root(self, root_record) -> bool:
        return root_record.get("delegation_id") == self.root["delegation_id"]


class TestCallbackWritesCannotChangeTheChecksThatFollow:
    """trust_root and resolve_revocation are handed a copy of the record, and
    every phase after them reads this function's own copy of the chain. A
    callback that writes to what it is given must not change the attenuation,
    linkage or validity checks that run afterwards, and must not leave the
    caller's record altered."""

    @staticmethod
    def _narrow_root_and_widening_child():
        """A root whose scope is narrow, and a separately signed child that
        widens it. Signed through the canonical helpers, so the child exists
        at all: the child issuer would refuse to mint it."""
        principal_seed, principal_pub = _keypair()
        agent_seed, agent_pub = _keypair()
        root = issue_authority_delegation(
            _root_body(
                issued_at="2026-01-01T00:00:00.000Z",
                authority=_authority(
                    scope={"profile": "aps-hierarchical-v1", "grants": ["commerce:checkout"]},
                    time={"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2026-01-02T00:00:00.000Z"},
                ),
            ),
            principal_seed,
        )
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "nonce": "0" * 32,
            "authority": _authority(
                scope={"profile": "aps-hierarchical-v1", "grants": ["payments:*"]},
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }
        delegation_id = compute_authority_delegation_id_for_write(child_body)
        signature = sign_authority_delegation({**child_body, "delegation_id": delegation_id}, agent_seed)
        child = {**child_body, "delegation_id": delegation_id, "signature": signature}
        keys = {
            ("did:example:principal", "did:example:principal#key-1"): principal_pub,
            ("did:example:agent-a", "did:example:agent-a#key-1"): agent_pub,
        }

        def resolve_verification_key(issuer, verification_method, issued_at):
            return keys.get((issuer, verification_method))

        return root, child_body, child, agent_seed, resolve_verification_key

    def test_a_mutating_trust_root_cannot_widen_the_parent(self):
        root, _body, child, _seed, resolve_key = self._narrow_root_and_widening_child()

        def verify(trust_root):
            return verify_authority_delegation_chain(
                [root, child],
                now="2026-01-01T00:15:00.000Z",
                resolve_verification_key=resolve_key,
                trust_root=trust_root,
                resolve_revocation=lambda delegation: "active",
            )

        honest = verify(lambda record: True)
        assert honest.state == "invalid"
        assert [item.code for item in honest.failures] == ["SCOPE_WIDENING"]

        def mutating_trust_root(record):
            record["authority"]["scope"] = {"profile": "aps-hierarchical-v1", "grants": ["*"]}
            return True

        before = copy.deepcopy(root)
        mutated = verify(mutating_trust_root)
        assert mutated.state == "invalid"
        assert [item.code for item in mutated.failures] == ["SCOPE_WIDENING"]
        assert root == before

    def test_a_mutating_revocation_resolver_cannot_widen_the_parent_at_issuance(self):
        root, body, _child, agent_seed, resolve_key = self._narrow_root_and_widening_child()
        body = {k: v for k, v in body.items() if k != "nonce"}

        def mutating_resolver(parent_record):
            parent_record["authority"]["scope"] = {"profile": "aps-hierarchical-v1", "grants": ["*"]}
            return "active"

        before = copy.deepcopy(root)
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                root, body, agent_seed,
                now="2026-01-01T00:05:00.000Z",
                resolve_verification_key=resolve_key,
                resolve_revocation=mutating_resolver,
            )
        assert exc_info.value.code == "SCOPE_WIDENING"
        assert root == before

    def test_a_callback_is_not_handed_the_callers_own_record(self):
        chain = _Chain()
        seen = {}

        def recording_trust_root(root_record):
            seen["arg"] = root_record
            return chain.trust_root(root_record)

        result = verify_authority_delegation_chain(
            [chain.root, chain.child],
            now="2026-01-01T00:15:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=recording_trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "valid"
        assert seen["arg"] == chain.root
        assert seen["arg"] is not chain.root


class TestPhaseOrder:
    def test_validity_runs_before_revocation_for_all_members(self):
        chain = _Chain()

        def resolve_revocation(delegation):
            return "unknown"

        # now is after the child's not_after (00:20) but still inside the root's
        # window (00:00 day1 through 00:00 day2): only the child is expired.
        result = verify_authority_delegation_chain(
            [chain.root, chain.child],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=resolve_revocation,
        )

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["EXPIRED"]
        assert result.failures[0].index == 1


class TestVerifyInputValidation:
    def test_now_not_canonical_is_invalid_with_no_index(self):
        chain = _Chain()
        result = verify_authority_delegation_chain(
            [chain.root],
            now="not-a-timestamp",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["NONCANONICAL_VALUE"]
        assert result.failures[0].index is None

    @pytest.mark.parametrize("bad_chain", [{"not": "a list"}, "just a string"])
    def test_chain_as_dict_or_string_is_invalid_schema(self, bad_chain):
        result = verify_authority_delegation_chain(
            bad_chain,
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=lambda *a: None,
            trust_root=lambda root: True,
            resolve_revocation=lambda delegation: "active",
        )
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]


class TestResolverEdgeCases:
    def test_key_resolver_raising_gives_indeterminate_key_resolution_failed(self):
        chain = _Chain()

        def resolve_verification_key(issuer, verification_method, issued_at):
            raise RuntimeError("boom")

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )
        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["KEY_RESOLUTION_FAILED"]
        assert result.failures[0].index == 0

    def test_key_resolver_returning_64_non_hex_chars_gives_indeterminate_key_material_malformed(self):
        # Previously asserted state == "invalid" and ["SIGNATURE_INVALID"]: a
        # 64-character non-hex string used to reach the signature check, which
        # returned False on a decode failure and was reported as if the bytes had
        # been checked and failed. Rule B3 catches this before the signature check
        # runs: a resolved string that is not 32 bytes of hexadecimal is
        # structurally malformed material.
        chain = _Chain()

        def resolve_verification_key(issuer, verification_method, issued_at):
            return "g" * 64

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )
        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["KEY_MATERIAL_MALFORMED"]
        assert result.failures[0].index == 0

    def test_trust_policy_returning_non_bool_gives_indeterminate_root_untrusted(self):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=lambda root: 1,
            resolve_revocation=lambda delegation: "active",
        )
        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["ROOT_UNTRUSTED"]
        assert result.failures[0].index == 0


class TestBudgetLedgerConcurrency:
    """A smoke test: it exercises the ledger under concurrent reservations
    and checks the final counts are exact, but on its own it does not prove
    the lock is necessary. It would very likely still pass, at least most of
    the time, with a lock that did nothing, because CPython's GIL already
    serializes the individual dict and attribute operations inside each
    critical section; this test does not control for that."""

    def test_eight_threads_reserving_against_a_cumulative_of_100(self):
        seed, _ = _keypair()
        leaf = issue_authority_delegation(
            _root_body(
                authority=_authority(
                    spend={"mode": "bounded", "unit": "iso4217:USD:minor", "per_action": "1", "cumulative": "100"},
                ),
            ),
            seed,
        )
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        results: list = []
        results_lock = threading.Lock()

        def worker(thread_index: int) -> None:
            for call_index in range(50):
                action_ref = f"{thread_index:02x}{call_index:062x}"
                result = ledger.reserve(_verified([leaf]), action_ref, "iso4217:USD:minor", "1")
                with results_lock:
                    results.append(result)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        succeeded = [item for item in results if item.ok and item.code == "RESERVED"]
        assert len(succeeded) == 100
        assert len(results) == 400
        assert ledger.counter(leaf["delegation_id"]) == {"reserved": "100", "committed": "0"}


class TestNoWallClock:
    def test_only_default_consumer_clock_reads_wall_clock(self):
        banned = ("datetime.now", "utcnow", "date.today", "time.time(", "time.monotonic(")
        for path in sorted(_PACKAGE_DIR.glob("*.py")):
            text = path.read_text(encoding="utf-8")
            # The new consumer API explicitly defaults to wall time. All other
            # verification and issuance paths still require supplied clocks.
            if path.name == "verify.py":
                tree = ast.parse(text)
                default_clock = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_utc_now")
                assert "datetime.now" in ast.get_source_segment(text, default_clock)
                tree.body.remove(default_clock)
                text = ast.unparse(tree)
            for token in banned:
                assert token not in text, f"{path.name} contains {token!r}"


class TestParseWireLimits:
    def test_oversized_input_is_rejected(self):
        oversized = "x" * 1_048_577
        with pytest.raises(AuthorityDelegationError):
            parse_authority_delegation_json(oversized)

    def test_depth_remaining_written_as_2_point_0_parses_and_matches_the_integer_spelling(self):
        # Previously asserted this raised AuthorityDelegationError: the wire parser
        # used to reject any number token carrying a fraction or exponent, even one
        # that denotes an integer. Rule A4 removes that spelling rejection: an
        # integral-valued I-JSON number is admissible however it is written, so
        # "2.0" parses to the same value, and the same record, as "2".
        seed, _ = _keypair()
        record = issue_authority_delegation(_root_body(nonce="00" * 16), seed)
        source = json.dumps(record)
        assert '"remaining": 2' in source
        fractional_source = source.replace('"remaining": 2', '"remaining": 2.0')

        parsed = parse_authority_delegation_json(fractional_source)

        assert parsed["authority"]["depth"]["remaining"] == 2
        assert type(parsed["authority"]["depth"]["remaining"]) is int
        assert parsed["delegation_id"] == record["delegation_id"]


def _append_newline_to_nonce(record: dict) -> dict:
    record["nonce"] = record["nonce"] + "\n"
    return record


def _append_newline_to_delegation_id(record: dict) -> dict:
    record["delegation_id"] = record["delegation_id"] + "\n"
    return record


def _append_newline_to_signature(record: dict) -> dict:
    record["signature"] = record["signature"] + "\n"
    return record


def _append_newline_to_issued_at(record: dict) -> dict:
    record["issued_at"] = record["issued_at"] + "\n"
    return record


def _append_newline_to_time_not_before(record: dict) -> dict:
    record["authority"]["time"]["not_before"] = record["authority"]["time"]["not_before"] + "\n"
    return record


def _append_newline_to_spend_per_action(record: dict) -> dict:
    record["authority"]["spend"]["per_action"] = record["authority"]["spend"]["per_action"] + "\n"
    return record


def _append_newline_to_spend_unit(record: dict) -> dict:
    record["authority"]["spend"]["unit"] = record["authority"]["spend"]["unit"] + "\n"
    return record


def _append_newline_to_values_entry(record: dict) -> dict:
    required = record["authority"]["values"]["required"]
    required[0] = required[0] + "\n"
    return record


def _append_newline_to_scope_grant(record: dict) -> dict:
    grants = record["authority"]["scope"]["grants"]
    grants[0] = grants[0] + "\n"
    return record


_TRAILING_NEWLINE_MUTATIONS = [
    ("nonce", _append_newline_to_nonce),
    ("delegation_id", _append_newline_to_delegation_id),
    ("signature", _append_newline_to_signature),
    ("issued_at", _append_newline_to_issued_at),
    ("time.not_before", _append_newline_to_time_not_before),
    ("spend.per_action", _append_newline_to_spend_per_action),
    ("spend.unit", _append_newline_to_spend_unit),
    ("values.required entry", _append_newline_to_values_entry),
    ("scope grant", _append_newline_to_scope_grant),
]


class TestTrailingNewlineRejected:
    """Python's `$` also matches just before a trailing "\\n", unlike
    JavaScript's, so every anchored pattern in the package must use
    fullmatch. Each case here appends "\\n" to one canonical-looking field of
    an otherwise valid, properly signed root record and checks that
    verification now reports it invalid, rather than silently accepting a
    value that only looks canonical up to its last real character."""

    def _valid_root(self) -> tuple[dict, str]:
        seed, public_key = _keypair()
        record = issue_authority_delegation(_root_body(authority=_rich_authority()), seed)
        return record, public_key

    @pytest.mark.parametrize("name, mutate", _TRAILING_NEWLINE_MUTATIONS, ids=[item[0] for item in _TRAILING_NEWLINE_MUTATIONS])
    def test_field_with_trailing_newline_is_invalid(self, name, mutate):
        record, public_key = self._valid_root()
        # Sanity: the unmutated record verifies clean before we corrupt it.
        assert _verify_one(copy.deepcopy(record), public_key).state == "valid"

        corrupted = mutate(copy.deepcopy(record))
        result = _verify_one(corrupted, public_key)
        assert result.state == "invalid", f"{name}: expected invalid, got {result.state} {result.failures}"

    def test_reserve_action_ref_with_trailing_newline_is_conflict_and_counters_unchanged(self):
        leaf, _ = self._valid_root()
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        action_ref = "a" * 64 + "\n"

        result = ledger.reserve(_verified([leaf]), action_ref, "iso4217:USD:minor", "1")

        assert result.ok is False
        assert result.code == "CONFLICT"
        assert ledger.counter(leaf["delegation_id"]) == {"reserved": "0", "committed": "0"}


class TestNonStringDictKey:
    """A dict with a non-string key must yield a defined SCHEMA_INVALID
    result rather than raising."""

    def test_depth_with_a_non_string_key_is_invalid_schema_invalid_no_exception(self):
        seed, public_key = _keypair()
        record = issue_authority_delegation(_root_body(authority=_rich_authority()), seed)
        record = copy.deepcopy(record)
        record["authority"]["depth"] = {"remaining": 2, 1: 3}

        result = _verify_one(record, public_key)  # must not raise

        assert result.state == "invalid"
        # The record-wide non-str-key walk that now runs before any dict
        # lookup finds the non-str key 1 first and returns a single
        # SCHEMA_INVALID failure at once, never reaching the depth facet's
        # own exact-keys check or the I-JSON walk that used to also reject
        # this same key independently.
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]


class TestSpacedHexKeyRejected:
    """bytes.fromhex tolerates whitespace between byte pairs, so a resolved
    key written with a space after every two hex digits must not verify even
    though it decodes to the right bytes. It also fails the 32-byte-hex
    pattern Rule B3 checks before the signature check ever runs, so it is
    reported as structurally malformed material rather than as a signature
    failure."""

    def test_key_resolver_returning_spaced_hex_gives_indeterminate_key_material_malformed(self):
        # Previously asserted state == "invalid" and ["SIGNATURE_INVALID"]: the
        # spaced string used to reach the signature check, which returned False on
        # a decode failure. Rule B3 now catches this first.
        chain = _Chain()
        spaced_principal_pub = " ".join(
            chain.principal_pub[i : i + 2] for i in range(0, len(chain.principal_pub), 2)
        )
        assert len(spaced_principal_pub) != 64  # sanity: this is not a bare 64-hex string

        def resolve_verification_key(issuer, verification_method, issued_at):
            return spaced_principal_pub

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["KEY_MATERIAL_MALFORMED"]


class TestIssueBareBodyRequired:
    """An issuer must refuse a body that already carries delegation_id or
    signature, or that is not an object at all, rather than silently hashing
    the stray member into a record whose id can never recompute."""

    def test_body_with_delegation_id_raises_schema_invalid(self):
        seed, _ = _keypair()
        body = _root_body(delegation_id="sha256:" + "0" * 64)
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(body, seed)
        assert exc_info.value.code == "SCHEMA_INVALID"

    def test_body_with_signature_raises_schema_invalid(self):
        seed, _ = _keypair()
        body = _root_body(signature="0" * 128)
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(body, seed)
        assert exc_info.value.code == "SCHEMA_INVALID"

    def test_issuing_from_a_list_raises_schema_invalid(self):
        seed, _ = _keypair()
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation([1, 2, 3], seed)
        assert exc_info.value.code == "SCHEMA_INVALID"


class TestRootIssuerIssuesRootsOnly:
    """issue_authority_delegation issues roots only (draft section 3.1 line
    428; section 3.6 lines 695-704). It refuses a body whose
    parent_delegation_id is not null with PARENT_MISMATCH, whether or not a
    real, sound parent exists for that body; a sound root body is unaffected;
    and the child issuer, which no longer calls the root issuer internally,
    still produces exactly the bytes the root issuer used to produce for the
    same body."""

    def test_valid_child_body_under_a_real_sound_parent_is_refused(self):
        chain = _Chain()
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }
        # Sanity: this is exactly the body the child issuer accepts under
        # chain.root, so the refusal below is not a symptom of an otherwise
        # malformed or orphaned body.
        issued = issue_sub_authority_delegation(
            chain.root,
            dict(child_body),
            chain.agent_a_seed,
            now=child_body["issued_at"],
            resolve_verification_key=chain.resolve_verification_key,
            resolve_revocation=lambda delegation: "active",
        )
        assert issued["parent_delegation_id"] == chain.root["delegation_id"]

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(dict(child_body), chain.agent_a_seed)
        assert exc_info.value.code == "PARENT_MISMATCH"

    def test_orphan_child_body_is_refused(self):
        seed, _ = _keypair()
        body = _root_body(
            parent_delegation_id="sha256:" + "a" * 64,
            authority=_authority(
                scope={"profile": "aps-hierarchical-v1", "grants": ["*"]},
                spend={"mode": "unbounded"},
                depth={"remaining": 255},
            ),
        )

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(body, seed)
        assert exc_info.value.code == "PARENT_MISMATCH"

    def test_sound_root_body_still_issues_and_id_recomputes(self):
        seed, _ = _keypair()
        body = _root_body()

        record = issue_authority_delegation(body, seed)

        assert record["parent_delegation_id"] is None
        assert (
            compute_authority_delegation_id_for_write(authority_delegation_body(record))
            == record["delegation_id"]
        )

    def test_child_issuer_output_is_byte_identical_to_the_raw_helpers(self):
        chain = _Chain()

        unsigned = authority_delegation_body(chain.child)
        recomputed_id = compute_authority_delegation_id_for_write(unsigned)
        assert recomputed_id == chain.child["delegation_id"]

        recomputed_signature = sign_authority_delegation(
            {**unsigned, "delegation_id": recomputed_id}, chain.agent_a_seed
        )
        assert recomputed_signature == chain.child["signature"]


class _ActiveLookalike(str):
    """A str subclass equal to "active" by value but not by exact type."""


class TestRevocationStrSubclassIsUnknown:
    """A str subclass instance that merely compares equal to "active" must
    not be treated as active, in either verify.py or issue.py."""

    def test_verify_treats_str_subclass_as_revocation_unknown(self):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: _ActiveLookalike("active"),
        )

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["REVOCATION_UNKNOWN"]

    def test_issue_sub_treats_str_subclass_as_revocation_unknown(self):
        chain = _Chain()
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                child_body,
                chain.agent_a_seed,
                now=child_body["issued_at"],
                resolve_verification_key=chain.resolve_verification_key,
                resolve_revocation=lambda delegation: _ActiveLookalike("active"),
            )
        assert exc_info.value.code == "REVOCATION_UNKNOWN"


class TestReserveChainTypeChecked:
    """Unregistered input returns AUTHORITY_UNVERIFIED without being inspected."""

    def test_reserve_with_none_chain_returns_unverified(self):
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)

        result = ledger.reserve(None, "a" * 64, "iso4217:USD:minor", "1")

        assert result.ok is False
        assert result.code == "AUTHORITY_UNVERIFIED"


class TestReserveUnitTypeChecked:
    """A unit that is not an exact str must return CONFLICT before any
    counter or reservation state changes, on a chain with no bounded member
    (so the value of the unit would otherwise never be checked at all)."""

    @pytest.mark.parametrize("bad_unit", [["x"], {"u": 1}, True, 1])
    def test_non_string_unit_on_unbounded_chain_returns_conflict(self, bad_unit):
        seed, _ = _keypair()
        leaf = issue_authority_delegation(_root_body(), seed)
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        action_ref = "b" * 64

        refused = ledger.reserve(_verified([leaf]), action_ref, bad_unit, "1")
        assert refused.ok is False
        assert refused.code == "CONFLICT"

        retry = ledger.reserve(_verified([leaf]), action_ref, "iso4217:USD:minor", "1")
        assert retry.ok is True
        assert retry.code == "RESERVED"

    def test_string_unit_on_unbounded_chain_reserves_as_before(self):
        seed, _ = _keypair()
        leaf = issue_authority_delegation(_root_body(), seed)
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        action_ref = "c" * 64

        result = ledger.reserve(_verified([leaf]), action_ref, "iso4217:USD:minor", "1")

        assert result.ok is True
        assert result.code == "RESERVED"


class TestUnrankedReversibilityCeiling:
    """draft-pidlisnyi-aps-03 lines 553-565 order reversibility over exactly
    tentative, compensable and irreversible. A ceiling outside that order is
    not in it and cannot be shown to be no wider, so the comparison reports
    REVERSIBILITY_WIDENING instead of raising KeyError out of a function the
    package root re-exports. The TypeScript SDK answers the same way. A
    validated record never reaches this: the closed schema refuses such a
    ceiling first."""

    @pytest.mark.parametrize("ceiling", ["destructive", "TENTATIVE", "", 5, None, ("tentative",)])
    def test_an_unranked_child_or_parent_ceiling_is_widening(self, ceiling):
        parent = _authority()
        child = _authority(depth={"remaining": 1})
        assert [item.code for item in compare_authority(parent, child)] == []

        widened_child = copy.deepcopy(child)
        widened_child["reversibility"]["ceiling"] = ceiling
        assert [item.code for item in compare_authority(parent, widened_child)] == ["REVERSIBILITY_WIDENING"]

        unranked_parent = copy.deepcopy(parent)
        unranked_parent["reversibility"]["ceiling"] = ceiling
        assert [item.code for item in compare_authority(unranked_parent, child)] == ["REVERSIBILITY_WIDENING"]


class TestScopeHelpersTypeBeforeTheyCompare:
    """is_valid_scope_grant and grants_are_canonical are exported, so they take
    caller-supplied values. Typing a grant before comparing it keeps a hostile
    __eq__ from running, the rule verify.py and budget.py already follow for
    the chain container. The TypeScript twins answer false for the same
    values."""

    @staticmethod
    def _hostile_grant():
        class HostileGrant:
            def __eq__(self, other):
                raise RuntimeError("hostile __eq__ ran")

            __hash__ = None

        return HostileGrant()

    def test_a_grant_whose_eq_raises_is_not_valid(self):
        assert is_valid_scope_grant(self._hostile_grant()) is False

    def test_grants_are_canonical_is_false_for_such_a_grant(self):
        assert grants_are_canonical([self._hostile_grant()]) is False

    def test_a_plain_star_grant_is_still_valid(self):
        assert is_valid_scope_grant("*") is True
        assert grants_are_canonical(["*"]) is True


class TestReserveRetriedAfterCancellation:
    """Cancellation releases counters but keeps the footprint bound to action_ref.

    An identical retry reserves again after checking every limit.
    """

    @staticmethod
    def _ledger_snapshot(ledger):
        # counter() cannot enumerate IDs or read reservations. Deep-copy both
        # internal maps to compare every counter and every reservation record.
        return copy.deepcopy((ledger._counters, ledger._reservations))

    @staticmethod
    def _bounded_family():
        root_seed, root_pub = _keypair()
        subject_seed, _ = _keypair()
        parent = issue_authority_delegation(
            _root_body(authority=_authority(spend={
                "mode": "bounded", "unit": "iso4217:USD:minor",
                "per_action": "100", "cumulative": "100",
            })),
            root_seed,
        )
        children = []
        for subject, nonce in [("did:example:left", "2" * 32), ("did:example:right", "3" * 32)]:
            body = _root_body(
                parent_delegation_id=parent["delegation_id"],
                issuer=parent["subject"], subject=subject,
                verification_method=f"{parent['subject']}#key-1", nonce=nonce,
                authority=_authority(
                    spend=copy.deepcopy(parent["authority"]["spend"]),
                    depth={"remaining": 1},
                ),
            )
            children.append(issue_sub_authority_delegation(
                parent, body, subject_seed, now=body["issued_at"],
                resolve_verification_key=lambda *args: root_pub,
                resolve_revocation=lambda delegation: "active",
            ))
        return parent, *children

    @pytest.mark.parametrize("state", ["reserved", "dispatched", "committed", "cancelled"])
    def test_reservation_rejects_changed_footprint_in_every_state(self, state):
        parent, left, right = self._bounded_family()
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        action_ref = "a" * 64
        unit = "iso4217:USD:minor"
        assert ledger.reserve(_verified([parent, left]), action_ref, unit, "25").code == "RESERVED"
        if state == "dispatched":
            assert ledger.mark_dispatched(action_ref).code == "DISPATCHED"
        if state == "committed":
            assert ledger.commit(action_ref).code == "COMMITTED"
        if state == "cancelled":
            assert ledger.cancel(action_ref).code == "CANCELLED"
        for chain, changed_unit, amount in [
            ([parent, left], unit, "26"),
            ([parent, left], "iso4217:EUR:minor", "25"),
            ([parent, right], unit, "25"),
            ([parent], unit, "25"),
        ]:
            before = self._ledger_snapshot(ledger)
            result = ledger.reserve(_verified(chain), action_ref, changed_unit, amount)
            assert (result.ok, result.code, result.state) == (False, "CONFLICT", state)
            assert self._ledger_snapshot(ledger) == before

        retry = ledger.reserve(_verified([parent, left]), action_ref, unit, "25")
        assert (retry.ok, retry.code, retry.state) == (
            True, "RESERVED" if state == "cancelled" else "IDEMPOTENT",
            "reserved" if state == "cancelled" else state,
        )
        assert ledger.counter(parent["delegation_id"]) == {
            "reserved": "0" if state == "committed" else "25",
            "committed": "25" if state == "committed" else "0",
        }
        assert ledger.counter(left["delegation_id"]) == ledger.counter(parent["delegation_id"])

    def test_cancelled_reservation_refuses_reordered_records_before_ancestor_set_comparison(self):
        parent, leaf, _ = self._bounded_family()
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        action_ref = "a" * 64
        unit = "iso4217:USD:minor"
        assert ledger.reserve(_verified([parent, leaf]), action_ref, unit, "25").code == "RESERVED"
        assert ledger.cancel(action_ref).code == "CANCELLED"

        # A reordered list of the same records is not a valid root-to-leaf chain.
        # Verification rejects its linkage and reserve refuses raw records. Order-insensitive
        # comparison matters only for implementations that pass ancestor sets directly.
        before = self._ledger_snapshot(ledger)
        result = ledger.reserve([leaf, parent], action_ref, unit, "25")
        checked = verify_authority_chain_for_budget([leaf, parent], _BUDGET_VERIFIER)
        assert not checked.ok
        assert (result.ok, result.code, result.state) == (False, "AUTHORITY_UNVERIFIED", None)
        assert self._ledger_snapshot(ledger) == before

    @pytest.mark.parametrize("competing_state", ["reserved", "committed"])
    def test_cancelled_retry_rechecks_limits_and_preserves_footprint_on_failure(self, competing_state):
        parent, leaf, _ = self._bounded_family()
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        action_ref = "a" * 64
        other = "b" * 64
        unit = "iso4217:USD:minor"
        assert ledger.reserve(_verified([parent, leaf]), action_ref, unit, "60").code == "RESERVED"
        assert ledger.cancel(action_ref).code == "CANCELLED"
        assert ledger.reserve(_verified([parent]), other, unit, "50").code == "RESERVED"
        if competing_state == "committed":
            assert ledger.commit(other).code == "COMMITTED"
        before = self._ledger_snapshot(ledger)

        retry = ledger.reserve(_verified([parent, leaf]), action_ref, unit, "60")
        assert (retry.ok, retry.code, retry.state) == (False, "CUMULATIVE_EXCEEDED", None)
        assert self._ledger_snapshot(ledger) == before
        assert ledger._reservations[action_ref].state == "cancelled"
        assert ledger.counter(leaf["delegation_id"]) == {"reserved": "0", "committed": "0"}

        before_conflict = self._ledger_snapshot(ledger)
        changed = ledger.reserve(_verified([parent, leaf]), action_ref, unit, "40")
        assert (changed.ok, changed.code, changed.state) == (False, "CONFLICT", "cancelled")
        assert self._ledger_snapshot(ledger) == before_conflict
        if competing_state == "reserved":
            assert ledger.cancel(other).code == "CANCELLED"
            retry = ledger.reserve(_verified([parent, leaf]), action_ref, unit, "60")
            assert (retry.ok, retry.code, retry.state) == (True, "RESERVED", "reserved")
            assert ledger.counter(parent["delegation_id"]) == {"reserved": "60", "committed": "0"}
            assert ledger.counter(leaf["delegation_id"]) == {"reserved": "60", "committed": "0"}

    def test_the_retry_books_the_amount_and_the_ceiling_still_holds(self):
        seed, _ = _keypair()
        leaf = issue_authority_delegation(
            _root_body(authority=_authority(spend={
                "mode": "bounded", "unit": "iso4217:USD:minor",
                "per_action": "60", "cumulative": "100",
            })),
            seed,
        )
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        first = "e" * 64
        second = "f" * 64

        assert ledger.reserve(_verified([leaf]), first, "iso4217:USD:minor", "60").code == "RESERVED"
        assert ledger.counter(leaf["delegation_id"])["reserved"] == "60"
        assert ledger.cancel(first).code == "CANCELLED"
        assert ledger.counter(leaf["delegation_id"])["reserved"] == "0"

        retry = ledger.reserve(_verified([leaf]), first, "iso4217:USD:minor", "60")
        assert retry.ok is True
        assert retry.code == "RESERVED"
        assert ledger.counter(leaf["delegation_id"])["reserved"] == "60"

        before = self._ledger_snapshot(ledger)
        blocked = ledger.reserve(_verified([leaf]), second, "iso4217:USD:minor", "60")
        assert blocked.ok is False
        assert blocked.code == "CUMULATIVE_EXCEEDED"
        assert self._ledger_snapshot(ledger) == before

        assert ledger.commit(first).ok is True
        assert ledger.counter(leaf["delegation_id"])["committed"] == "60"


class TestLedgerNonStringKeysReturnDefined:
    """mark_dispatched, commit and cancel with an action_ref that is not a
    str must return NOT_FOUND rather than raising out of an unhashable dict
    key; counter with a non-str id must return zeroed counters the same way
    it does for an id it has never seen."""

    def test_mark_dispatched_with_list_action_ref_returns_not_found(self):
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        result = ledger.mark_dispatched(["not", "a", "string"])
        assert result.ok is False
        assert result.code == "NOT_FOUND"

    def test_commit_with_list_action_ref_returns_not_found(self):
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        result = ledger.commit(["not", "a", "string"])
        assert result.ok is False
        assert result.code == "NOT_FOUND"

    def test_cancel_with_list_action_ref_returns_not_found(self):
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        result = ledger.cancel(["not", "a", "string"])
        assert result.ok is False
        assert result.code == "NOT_FOUND"

    def test_counter_with_list_id_returns_zeroed_counters(self):
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        assert ledger.counter(["not", "a", "string"]) == {"reserved": "0", "committed": "0"}


def _pairwise_reference_grants_are_canonical(grants) -> bool:
    """The straightforward O(n^2) pairwise definition, kept only in this
    test as the oracle grants_are_canonical is checked against: every grant
    must be valid and strictly sorted, and no grant may be covered by any
    other grant in the list."""
    if type(grants) is not list:
        return False
    for i, grant in enumerate(grants):
        if not is_valid_scope_grant(grant):
            return False
        if i > 0 and grants[i - 1] >= grant:
            return False
        for j in range(len(grants)):
            if i != j and scope_grant_covers(grants[j], grant):
                return False
    return True


_GRANT_SEGMENT_POOL = (
    "a", "b", "c", "commerce", "travel", "checkout", "book", "x1", "y-2", "AA", "z_9",
)
_INVALID_GRANT_POOL = (
    "", "a" * 300, ":", "a::b", "a:*:b", "*:a", "-bad", "*" + "*", "a:" + "!" * 3,
)


def _random_valid_grant(rng: random.Random) -> str:
    if rng.random() < 0.08:
        return "*"
    depth = rng.randint(1, 4)
    segments = [rng.choice(_GRANT_SEGMENT_POOL) for _ in range(depth)]
    if rng.random() < 0.4:
        segments.append("*")
    return ":".join(segments)


def _generate_grant_list(rng: random.Random) -> list:
    size = rng.randint(0, 14)
    grants = []
    for _ in range(size):
        if rng.random() < 0.12:
            grants.append(rng.choice(_INVALID_GRANT_POOL))
        else:
            grants.append(_random_valid_grant(rng))
    if grants and rng.random() < 0.25:
        grants.append(rng.choice(grants))  # inject a duplicate
    if rng.random() < 0.5:
        rng.shuffle(grants)
    return grants


class TestGrantsAreCanonicalMatchesPairwiseReference:
    """grants_are_canonical was rewritten to check redundancy in
    O(n * segments) instead of the O(n^2) pairwise scan the definition
    suggests (8000 grants used to take about 31 seconds). This checks the
    rewrite against a straightforward pairwise reference implementation
    over many deterministically generated lists mixing exact grants,
    wildcards, the bare "*", unsorted order, duplicates and invalid
    entries."""

    def test_matches_reference_over_2000_generated_lists(self):
        rng = random.Random(20260919)
        for case_index in range(2000):
            grants = _generate_grant_list(rng)
            fast = grants_are_canonical(list(grants))
            reference = _pairwise_reference_grants_are_canonical(list(grants))
            assert fast == reference, f"case {case_index}: {grants!r} -> fast={fast} reference={reference}"


class TestGrantsAreCanonicalPerformance:
    def test_20000_sorted_exact_grants_checked_under_one_second(self):
        grants = [f"seg{i:06d}" for i in range(20000)]
        assert grants == sorted(grants)  # already strictly sorted, no wildcards to redund against

        start = time.perf_counter()
        result = grants_are_canonical(grants)
        elapsed = time.perf_counter() - start

        assert result is True
        assert elapsed < 1.0, f"took {elapsed:.3f}s"


def _pairwise_reference_scope_narrows(parent, child) -> bool:
    """The straightforward O(len(parent) * len(child)) pairwise definition,
    kept only in this test as the oracle scope_narrows is checked against."""
    return all(any(scope_grant_covers(parent_grant, grant) for parent_grant in parent) for grant in child)


_SCOPE_NARROWS_POOL = ("a", "ab", "b", "commerce", "travel", "checkout", "x1", "y-2", "AA", "z9")


def _make_canonical_grant_list(rng: random.Random) -> list:
    """A random valid, sorted, irredundant grant list.

    Built by generating a candidate set from a vocabulary that deliberately
    includes both "a" and "ab" (so some generated pairs pit "a:*" against
    the unrelated exact grant "ab:x", a shared-character-not-shared-segment
    case), then dropping anything a remaining candidate already covers.
    This uses the library's own scope_grant_covers and is_valid_scope_grant
    as ground truth for constructing the fixture; those are not the
    function under test here.
    """
    candidates = set()
    for _ in range(rng.randint(0, 8)):
        if rng.random() < 0.12:
            candidates.add("*")
            continue
        depth = rng.randint(1, 3)
        segments = [rng.choice(_SCOPE_NARROWS_POOL) for _ in range(depth)]
        if rng.random() < 0.5:
            segments.append("*")
        candidates.add(":".join(segments))
    valid = [grant for grant in candidates if is_valid_scope_grant(grant)]
    kept = [
        grant for grant in valid
        if not any(scope_grant_covers(other, grant) for other in valid if other != grant)
    ]
    return sorted(kept)


class TestScopeNarrowsMatchesPairwiseReference:
    """scope_narrows was rewritten from the pairwise O(len(parent) *
    len(child)) scan to a linear one (a trusted root and two children with
    50,000 grants each used to take 59 seconds to verify). This checks the
    rewrite against a straightforward pairwise reference implementation
    over many deterministically generated pairs of already-canonical grant
    lists, including the bare "*", nested wildcards, and grants whose
    strings share a character but not a segment."""

    def test_matches_reference_over_2000_generated_canonical_pairs(self):
        rng = random.Random(20260920)
        for case_index in range(2000):
            parent = _make_canonical_grant_list(rng)
            child = _make_canonical_grant_list(rng)
            assert grants_are_canonical(parent)
            assert grants_are_canonical(child)
            fast = scope_narrows(parent, child)
            reference = _pairwise_reference_scope_narrows(parent, child)
            assert fast == reference, (
                f"case {case_index}: parent={parent!r} child={child!r} -> fast={fast} reference={reference}"
            )

    def test_shared_character_not_shared_segment_is_not_covered(self):
        # "ab" shares its leading character with "a" but is a different,
        # unrelated single segment: "a:*" must not cover "ab:x".
        assert scope_narrows(["a:*"], ["ab:x"]) is False
        assert _pairwise_reference_scope_narrows(["a:*"], ["ab:x"]) is False

    def test_bare_wildcard_parent_covers_everything(self):
        assert scope_narrows(["*"], ["anything:at:all", "commerce:*"]) is True

    def test_bare_wildcard_child_requires_bare_wildcard_parent(self):
        assert scope_narrows(["commerce:*"], ["*"]) is False


class TestScopeNarrowsPerformance:
    def test_50000_exact_grants_each_side_compare_under_one_second(self):
        parent = [f"seg{i:06d}" for i in range(50000)]
        child = [f"seg{i:06d}" for i in range(50000)]

        start = time.perf_counter()
        result = scope_narrows(parent, child)
        elapsed = time.perf_counter() - start

        assert result is True
        assert elapsed < 1.0, f"took {elapsed:.3f}s"


class TestIssueSubAuthorityDelegationNow:
    """issue_sub_authority_delegation requires the parent to be currently
    valid at the issuer-supplied `now`, independently of the child's own
    issued_at."""

    def test_parent_valid_at_issued_at_but_expired_at_now_raises_expired(self):
        chain = _Chain()
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",  # inside the parent's window
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                child_body,
                chain.agent_a_seed,
                now="2026-01-02T00:00:00.000Z",  # exactly the parent's not_after: expired
                resolve_verification_key=chain.resolve_verification_key,
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == "EXPIRED"

    def test_now_before_the_parents_not_before_raises_not_yet_valid(self):
        chain = _Chain()
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                child_body,
                chain.agent_a_seed,
                now="2025-12-31T23:59:59.999Z",  # before the parent's not_before
                resolve_verification_key=chain.resolve_verification_key,
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == "NOT_YET_VALID"

    def test_malformed_now_raises_noncanonical_value(self):
        chain = _Chain()
        child_body = {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                child_body,
                chain.agent_a_seed,
                now="not-a-timestamp",
                resolve_verification_key=chain.resolve_verification_key,
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == "NONCANONICAL_VALUE"


def _load_vectors() -> dict:
    return json.loads(_VECTORS_PATH.read_text(encoding="utf-8"))


def _vector_key_resolver(entries):
    table = {(entry["issuer"], entry["verification_method"]): entry["public_key_hex"] for entry in entries}

    def resolve(issuer, verification_method, issued_at):
        return table.get((issuer, verification_method))

    return resolve


_ISSUE_CHILD_REFUSE_EXPECTED_CODES = {
    "AD-I04": "SCOPE_WIDENING",
    "AD-I05": "ISSUED_AT_OUTSIDE_PARENT",
    "AD-I06": "ISSUED_AT_OUTSIDE_PARENT",
    "AD-I07": "REVOKED",
    "AD-I08": "SIGNATURE_INVALID",
    "AD-I09": "REVOCATION_UNKNOWN",
    "AD-I10": "KEY_RESOLUTION_FAILED",
    "AD-I11": "DEPTH_EXHAUSTED",
    "AD-I12": "PARENT_MISMATCH",
    "AD-I13": "CHAIN_CONTINUITY",
    "AD-I14": "NONCANONICAL_VALUE",
}


def _issue_child_refuse_cases() -> list:
    vectors = _load_vectors()
    seeds = {entry["label"]: entry["seed_hex"] for entry in vectors["keys"]}
    cases = []
    for case in vectors["cases"]:
        if case["kind"] != "issue_child" or case["expected"]["result"] != "refuse":
            continue
        if case["id"] not in _ISSUE_CHILD_REFUSE_EXPECTED_CODES:
            continue
        cases.append((case, seeds[case["signing_key"]]))
    return cases


_ISSUE_CHILD_REFUSE_CASES = _issue_child_refuse_cases()


class TestIssueChildRefuseVectorsRaiseExpectedCode:
    """For every issue_child vector whose expected result is "refuse", check
    that issue_sub_authority_delegation raises AuthorityDelegationError with
    the specific code the case is about, not just that it raises. Only the
    ids in _ISSUE_CHILD_REFUSE_EXPECTED_CODES are checked, since new cases
    may be added to the vector file later without a code assigned here yet."""

    @pytest.mark.parametrize(
        "case, seed", _ISSUE_CHILD_REFUSE_CASES, ids=[c["id"] for c, _ in _ISSUE_CHILD_REFUSE_CASES],
    )
    def test_refuse_case_raises_expected_code(self, case, seed):
        expected_code = _ISSUE_CHILD_REFUSE_EXPECTED_CODES[case["id"]]
        status = case["context"]["revocation"]["parent"]

        def resolve_revocation(delegation):
            if status == "unavailable":
                raise RuntimeError("revocation source unavailable")
            return status

        now = case["context"]["now"]

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                case["parent"],
                case["body"],
                seed,
                now=now,
                resolve_verification_key=_vector_key_resolver(case["context"]["keys"]),
                resolve_revocation=resolve_revocation,
            )
        assert exc_info.value.code == expected_code, (
            f"{case['id']}: expected {expected_code}, got {exc_info.value.code}"
        )


class _NoncharacterStr(str):
    """A str subclass, used to check that the I-JSON walk still examines a
    string built as a subclass instance rather than a plain str."""


class _RecordTypeAlias(str):
    """A str subclass equal by content to the v1 record_type, used to check
    that validate_authority_delegation_shape's recognised-type branch tests
    record_type by exact type, not merely by ==."""


class _SubjectAliasKey(str):
    """A str subclass whose own character data is "subjectX" but that
    compares and hashes exactly as the plain string "subject", so a Python
    dict lookup or a set-equality check (as _exact_keys performs) treats it
    as interchangeable with "subject" while an encoder that reads a key's
    character data directly, as RFC 8785 JCS does, would use "subjectX" for
    the member name instead."""

    def __new__(cls):
        return str.__new__(cls, "subjectX")

    def __eq__(self, other):
        return str.__eq__("subject", other)

    def __hash__(self):
        return str.__hash__("subject")


def _bare_valid_record(authority: dict) -> dict:
    """A record with correctly formatted (but not cryptographically real)
    delegation_id, signature and nonce fields, for exercising the shape and
    chain-verification checks directly without going through issuance
    (which would itself refuse a body whose scope facet is already
    invalid, before this test ever got to see the walk's behaviour)."""
    return {
        "record_type": "aps:authority-delegation:v1",
        "version": "1.0",
        "delegation_id": "sha256:" + "0" * 64,
        "parent_delegation_id": None,
        "issuer": "did:example:principal",
        "subject": "did:example:agent-a",
        "verification_method": "did:example:principal#key-1",
        "issued_at": "2026-01-01T00:00:00.000Z",
        "nonce": "00" * 16,
        "authority": authority,
        "signature": "0" * 128,
    }


class TestNonIJsonValuesAnywhereInRecord:
    """The record-wide I-JSON walk must catch a surrogate, a noncharacter,
    or a value that is not JSON at all, wherever it is nested in the
    record, including inside a facet whose own profile this package does
    not support and so never examines further itself, and must recognize a
    dict, list or str subclass the same way it recognizes the exact builtin
    type."""

    def _record_with_scope_grants(self, grants_value) -> dict:
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": grants_value})
        return _bare_valid_record(authority)

    def test_tuple_containing_a_noncharacter_is_invalid(self):
        record = self._record_with_scope_grants(("x", "y" + "\ufdd0"))
        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_ordereddict_key_containing_a_noncharacter_is_invalid(self):
        record = self._record_with_scope_grants(OrderedDict([("segment" + "\ufdd0", "value")]))
        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_str_subclass_containing_a_noncharacter_is_invalid(self):
        record = self._record_with_scope_grants(_NoncharacterStr("bad" + "\ufdd0"))
        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_set_value_is_invalid(self):
        record = self._record_with_scope_grants({"a", "b"})
        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_bytes_value_is_invalid(self):
        record = self._record_with_scope_grants(b"bytes")
        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_nan_float_value_is_invalid(self):
        record = self._record_with_scope_grants(float("nan"))
        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_a_valid_root_is_unaffected(self):
        seed, public_key = _keypair()
        record = issue_authority_delegation(_root_body(nonce="00" * 16), seed)
        result = _verify_one(record, public_key)
        assert result.state == "valid"


class TestDictKeyTypeMustBeExactStr:
    """A dict key is examined as a field name only when type(key) is str,
    never merely when it compares and hashes as one. Without that, a key
    built to compare and hash as "subject" while holding different
    character data would pass both
    _exact_keys's set comparison and a plain top["subject"] lookup, making
    the record look like an ordinary valid v1 body with every field
    present, and a canonicalizer that reads the key's own character data
    (as RFC 8785 JCS does) would sign a member name the schema check never
    saw."""

    def test_key_that_compares_as_subject_but_reads_as_subjectx_is_schema_invalid(self):
        record = _bare_valid_record(_authority())
        alias = _SubjectAliasKey()
        assert alias == "subject" and hash(alias) == hash("subject")
        record[alias] = record.pop("subject")

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]


class _HashCollidingKey:
    """A dict key that hashes exactly like a given field name and raises
    from its own __eq__ once armed, so a lookup on that field name that
    reaches a hash collision with this key raises instead of returning a
    defined result. Never armed during its own insertion into a fresh
    dict: inserting a new key whose hash matches an existing key's hash
    does trigger one equality check against that existing key, but the
    existing key here is always a plain str, whose own __eq__ returns
    NotImplemented for a non-str operand before Python falls back to this
    key's reflected __eq__, so armed must still be False at that point."""

    def __init__(self, name: str) -> None:
        self._hash = hash(name)
        self.armed = False

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other) -> bool:
        if self.armed:
            raise RuntimeError("hostile __eq__")
        return self is other


def _record_with_hostile_key(colliding_with: str) -> dict:
    """A structurally valid, signed-looking record carrying one extra key
    that hashes exactly like colliding_with. "record_type" places it at
    the top level, colliding with the record's own record_type member;
    "profile" places it nested inside authority.scope, colliding with that
    facet's own profile member."""
    authority = _rich_authority()
    record = _bare_valid_record(authority)
    key = _HashCollidingKey(colliding_with)
    if colliding_with == "record_type":
        record[key] = "extra"
    else:
        record["authority"]["scope"][key] = "extra"
    key.armed = True
    return record


def _body_with_hostile_key(colliding_with: str) -> dict:
    """The same extra key as _record_with_hostile_key, on an unsigned
    issuance body (no delegation_id or signature members, as issue.py
    requires) built from _root_body."""
    body = _root_body(authority=_rich_authority())
    key = _HashCollidingKey(colliding_with)
    if colliding_with == "record_type":
        body[key] = "extra"
    else:
        body["authority"]["scope"][key] = "extra"
    key.armed = True
    return body


_HOSTILE_KEY_PLACEMENTS = [
    pytest.param("record_type", id="top-level-record_type"),
    pytest.param("profile", id="authority.scope-profile"),
]


class TestHostileKeyHashCollisionGivesDefinedResults:
    """A key built to hash exactly like a real field name, and to raise
    from its own __eq__, must never escape any entry point as an
    exception: every dict lookup a hash collision with it could reach must
    run only after this package's own non-str-key walk has already found
    it and returned a coded failure. Checked once with the extra key at
    the top level, colliding with record_type, and once with it nested
    inside authority.scope, colliding with that facet's own profile
    member, across validate_authority_delegation_shape, chain
    verification, the budget ledger, and both issuers. A plain int key,
    which is simply the wrong type rather than hostile, is checked
    separately below and gives those same defined results: SCHEMA_INVALID
    alone from the shape check and from verification."""

    @pytest.mark.parametrize("colliding_with", _HOSTILE_KEY_PLACEMENTS)
    def test_shape_is_schema_invalid(self, colliding_with):
        failures = validate_authority_delegation_shape(_record_with_hostile_key(colliding_with))
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]

    @pytest.mark.parametrize("colliding_with", _HOSTILE_KEY_PLACEMENTS)
    def test_verify_is_invalid_schema_invalid(self, colliding_with):
        result = _verify_one(_record_with_hostile_key(colliding_with), "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]

    @pytest.mark.parametrize("colliding_with", _HOSTILE_KEY_PLACEMENTS)
    def test_ledger_reserve_is_unverified(self, colliding_with):
        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        result = ledger.reserve(
            [_record_with_hostile_key(colliding_with)], "d" * 64, "iso4217:USD:minor", "1",
        )
        assert result.ok is False
        assert result.code == "AUTHORITY_UNVERIFIED"

    @pytest.mark.parametrize("colliding_with", _HOSTILE_KEY_PLACEMENTS)
    def test_issue_root_raises_schema_invalid(self, colliding_with):
        seed, _ = _keypair()
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(_body_with_hostile_key(colliding_with), seed)
        assert exc_info.value.code == "SCHEMA_INVALID"

    @pytest.mark.parametrize("colliding_with", _HOSTILE_KEY_PLACEMENTS)
    def test_issue_sub_raises_schema_invalid(self, colliding_with):
        chain = _Chain()
        child_body = _body_with_hostile_key(colliding_with)
        child_body.update(
            parent_delegation_id=chain.root["delegation_id"],
            issuer="did:example:agent-a",
            subject="did:example:agent-b",
            verification_method="did:example:agent-a#key-1",
            issued_at="2026-01-01T00:05:00.000Z",
        )

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                child_body,
                chain.agent_a_seed,
                now=child_body["issued_at"],
                resolve_verification_key=chain.resolve_verification_key,
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == "SCHEMA_INVALID"

    def test_int_key_control_gives_the_same_defined_results(self):
        record = _bare_valid_record(_rich_authority())
        record[1] = "extra"

        failures = validate_authority_delegation_shape(record)
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]

        result = _verify_one(record, "unused")
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]

        ledger = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW)
        ledger_result = ledger.reserve([record], "e" * 64, "iso4217:USD:minor", "1")
        assert ledger_result.ok is False
        assert ledger_result.code == "AUTHORITY_UNVERIFIED"

        seed, _ = _keypair()
        body = _root_body(authority=_rich_authority())
        body[1] = "extra"
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(body, seed)
        assert exc_info.value.code == "SCHEMA_INVALID"


def _raising_metaclass_container_types():
    """A list subclass and a tuple subclass whose metaclass defines __eq__
    to raise. A tuple membership test such as ``type(x) in (list, tuple)``
    compares with ==, and Python tries the reflected __eq__ of a metaclass
    that subclasses type first, so that test runs this caller code."""

    class RaisingMeta(type):
        def __eq__(cls, other):
            raise RuntimeError("metaclass __eq__ called")

        __hash__ = type.__hash__

    class HostileList(list, metaclass=RaisingMeta):
        pass

    class HostileTuple(tuple, metaclass=RaisingMeta):
        pass

    return HostileList, HostileTuple


class TestChainContainerTypeTestRunsNoCallerCode:
    """The chain container's own type is tested by identity, so a list or
    tuple subclass whose metaclass raises from __eq__ gets the same defined
    result any other container that is not exactly a list or a tuple gets,
    from chain verification and from the budget ledger, never an exception.
    The same record in a plain list is the control."""

    @pytest.mark.parametrize("which", [0, 1], ids=["list-subclass", "tuple-subclass"])
    def test_verify_is_invalid_schema_invalid(self, which):
        seed, public_key = _keypair()
        record = issue_authority_delegation(_root_body(authority=_rich_authority()), seed)
        assert _verify_one(record, public_key).state == "valid"

        container = _raising_metaclass_container_types()[which]([record])
        result = verify_authority_delegation_chain(
            container,
            now="2026-01-01T00:05:00.000Z",
            resolve_verification_key=lambda *args: public_key,
            trust_root=lambda root: True,
            resolve_revocation=lambda delegation: "active",
        )
        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]

    @pytest.mark.parametrize("which", [0, 1], ids=["list-subclass", "tuple-subclass"])
    def test_ledger_reserve_is_unverified(self, which):
        seed, _ = _keypair()
        record = issue_authority_delegation(_root_body(authority=_rich_authority()), seed)
        control = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW).reserve(_verified([record]), "f" * 64, "iso4217:USD:minor", "1")
        assert control.ok is True

        container = _raising_metaclass_container_types()[which]([record])
        result = InMemoryAuthorityBudgetLedger(_BUDGET_VERIFIER, now=_BUDGET_NOW).reserve(container, "f" * 64, "iso4217:USD:minor", "1")
        assert result.ok is False
        assert result.code == "AUTHORITY_UNVERIFIED"


class TestContainerTypeItselfMustBeExact:
    """A container's own runtime type must be exact for it to count as
    plain JSON data, applied completely here: a tuple, an OrderedDict or a
    str subclass is not plain JSON data because of its own runtime type,
    not only because of what it might hold. Each value below
    is otherwise an unremarkable scope grants value (one valid-looking
    grant), which isolates the container-type check itself from the
    noncharacter-content case TestNonIJsonValuesAnywhereInRecord already
    covers above. Each is placed (a) inside a v1 facet, (b) inside a facet
    with an unsupported profile, and (c) inside a record whose version is
    "2.0", reproducing the same combined-failure-list shape a noncharacter
    already produces in those same three places."""

    _BAD_VALUES = (
        pytest.param(("commerce:checkout",), id="tuple"),
        pytest.param(OrderedDict([("commerce:checkout", True)]), id="ordereddict"),
        pytest.param(_NoncharacterStr("commerce:checkout"), id="str-subclass"),
    )

    @pytest.mark.parametrize("bad_value", _BAD_VALUES)
    def test_inside_a_v1_facet_is_schema_invalid_from_two_sources(self, bad_value):
        authority = _authority(scope={"profile": "aps-hierarchical-v1", "grants": bad_value})
        record = _bare_valid_record(authority)

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "SCHEMA_INVALID"]

    @pytest.mark.parametrize("bad_value", _BAD_VALUES)
    def test_inside_an_unsupported_profile_facet_combines_with_unsupported_profile(self, bad_value):
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": bad_value})
        record = _bare_valid_record(authority)

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    @pytest.mark.parametrize("bad_value", _BAD_VALUES)
    def test_inside_a_record_with_unknown_version_is_unsupported_version_alone(self, bad_value):
        # Previously asserted state == "invalid" and ["SCHEMA_INVALID",
        # "UNSUPPORTED_VERSION"]: an unrecognised version used to be judged by the
        # v1 body schema too, so the malformed scope grants combined with it. Rule
        # A6 makes recognition run first: an unrecognised version returns
        # UNSUPPORTED_VERSION alone, and the v1 body (here, the malformed grants
        # value) is never evaluated at all.
        authority = _authority(scope={"profile": "aps-hierarchical-v1", "grants": bad_value})
        record = _bare_valid_record(authority)
        record["version"] = "2.0"

        result = _verify_one(record, "unused")

        assert result.state == "unsupported"
        assert [item.code for item in result.failures] == ["UNSUPPORTED_VERSION"]


class TestCyclicContainerIsNotPlainJsonData:
    """A container that contains itself at any depth is not plain JSON
    data, and the walk must terminate rather than loop forever. Placed
    inside a facet with an unsupported profile, so the result also shows
    the cycle combines with UNSUPPORTED_PROFILE the same way a noncharacter
    does there, and the overall state stays "invalid" (a SCHEMA_INVALID
    code is present, so it is never "unsupported")."""

    def test_cycle_inside_an_unsupported_profile_facet_is_schema_invalid(self):
        grants: list = []
        grants.append(grants)
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": grants})
        record = _bare_valid_record(authority)

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]


class TestForgedPathMarkerCannotEscapeTheWalk:
    """The walk in schema.py's _has_non_i_json_value used to track a cycle
    by pushing a fresh
    _LeaveContainer instance onto its own stack right after entering a dict
    or list, and popping that instance back off, identified only by
    type(current) is _LeaveContainer, once the container's own subtree had
    been fully walked. A forged _LeaveContainer instance, placed anywhere
    in a record wherever an ordinary value is walked, was then popped as if
    it were the walk's own signal to leave a container, which could clear a
    real container's id from path_ids while that container's subtree was
    still being walked, defeating cycle detection and making the walk loop
    forever on a self-referential container.

    The walk now tracks that signal out of band instead, as a (payload,
    is_exit) pair never taken from the record, so _LeaveContainer carries no
    special meaning to it any more; an instance of it is just an ordinary
    value of a type this walk does not recognize. The tests below place a
    forged _LeaveContainer instance inside a non-cyclic and a
    self-referential list and check it is rejected as such, combining with
    UNSUPPORTED_PROFILE the same way the plain cycle test above does, and
    that the self-referential case still terminates rather than looping
    forever."""

    def test_forged_marker_inside_an_unsupported_profile_facet_is_schema_invalid(self):
        grants: list = ["commerce:checkout", _schema_module._LeaveContainer(12345)]
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": grants})
        record = _bare_valid_record(authority)

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_self_referential_list_with_a_forged_marker_terminates_schema_invalid(self):
        grants: list = []
        grants.append(grants)
        grants.append(_schema_module._LeaveContainer(id(grants)))
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": grants})
        record = _bare_valid_record(authority)

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]


def _shared_reference_chain(depth: int) -> list:
    """node_0 = [], node_i = [node_(i-1), node_(i-1)] for i in 1..depth: a
    plain, non-cyclic list structure with depth + 1 distinct list objects
    but 2**depth distinct root-to-leaf paths through them, since every
    level holds two references to the very same object one level down."""
    node: list = []
    for _ in range(depth):
        node = [node, node]
    return node


class TestNonIJsonWalkRevisitsEachDistinctContainerOnce:
    """_has_non_i_json_value used to walk a container again every time it
    was reached through another reference, even off the current path, so a
    shared-reference structure with d
    distinct containers but 2**d root-to-leaf paths took time and memory
    exponential in d. It now remembers the id() of every container already
    walked clean and skips it when reached again off the current path,
    while a genuine cycle (the container's id still on the current path)
    is still rejected."""

    def test_depth_40_shared_reference_structure_inside_an_unsupported_facet_is_fast(self):
        structure = _shared_reference_chain(40)
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": structure})
        record = _bare_valid_record(authority)

        start = time.perf_counter()
        failures = validate_authority_delegation_shape(record)
        elapsed = time.perf_counter() - start

        assert elapsed < 1.0, f"took {elapsed:.3f}s"
        # Purely plain-JSON nested lists: no SCHEMA_INVALID from the I-JSON
        # walk, only the facet's own unsupported profile.
        assert [item.code for item in failures] == ["UNSUPPORTED_PROFILE"]

    def test_depth_40_shared_reference_structure_matches_direct_walk_result(self):
        structure = _shared_reference_chain(40)
        start = time.perf_counter()
        result = _schema_module._has_non_i_json_value(structure)
        elapsed = time.perf_counter() - start

        assert result is False
        assert elapsed < 1.0, f"took {elapsed:.3f}s"

    def test_cycle_reached_through_a_shared_non_cyclic_reference_is_still_rejected(self):
        # `shared` is referenced twice below (once directly, once through
        # `cyclic`), so the second reference is exactly the off-path,
        # already-walked-clean case; `cyclic` contains itself and must
        # still be caught.
        shared = _shared_reference_chain(5)
        cyclic: list = [shared]
        cyclic.append(cyclic)

        assert _schema_module._has_non_i_json_value([shared, cyclic]) is True


class TestNonIJsonWalkRevisitsEachDistinctStringOnce:
    """_has_non_i_json_value used to scan every string occurrence's code
    points, even when the exact same str object was reached through another
    reference, because a string is not a container and so never earned the
    container id() memo above. pickle keeps a repeated str as one object
    referenced from every slot that held it, so a 120 KB pickle blob holding
    one 100,000-character string referenced 10,000 times used to cost about
    a minute: the same string scanned once per reference rather than once
    per distinct object. The walk now remembers the id() of every string
    already checked clean and skips the character scan when that same
    object is reached again, while a distinct string with identical
    content is still checked on its own."""

    def test_shared_string_referenced_10000_times_in_an_unsupported_version_record_is_fast(self):
        shared = "a" * 100_000
        body = _root_body(version="2.0", authority=_authority())
        body["extra"] = [shared] * 10_000

        start = time.perf_counter()
        failures = validate_authority_delegation_shape(body)
        elapsed = time.perf_counter() - start

        assert elapsed < 1.0, f"took {elapsed:.3f}s"
        assert [item.code for item in failures] == ["UNSUPPORTED_VERSION"]

    def test_shared_string_referenced_10000_times_in_an_unsupported_scope_facet_is_fast(self):
        shared = "a" * 100_000
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": [shared] * 10_000})
        record = _bare_valid_record(authority)

        start = time.perf_counter()
        result = _verify_one(record, "unused")
        elapsed = time.perf_counter() - start

        assert elapsed < 1.0, f"took {elapsed:.3f}s"
        assert result.state == "unsupported"
        assert [item.code for item in result.failures] == ["UNSUPPORTED_PROFILE"]


class TestNonIJsonWalkRevisitsEachDistinctKeyStringOnce:
    """The same id() memo covers a string reached as a dict key. pickle
    keeps a key string shared by many dicts as one object, so 10,000 dicts
    each keyed by the same 100,000-character string used to cost one full
    scan of that string per dict, about a minute, even after string values
    were memoised. Each distinct key string is now scanned once, while a
    distinct key string with identical content is still checked on its
    own. The memo keys on id(), so a distinct str object is scanned even
    when another object of identical content was scanned before it; that
    costs a scan and changes no result, since equal content is equally well
    formed, and no test below claims otherwise."""

    def test_one_key_string_shared_by_10000_dicts_in_an_unsupported_version_record_is_fast(self):
        shared_key = "k" * 100_000
        body = _root_body(version="2.0", authority=_authority())
        body["extra"] = [{shared_key: None} for _ in range(10_000)]

        start = time.perf_counter()
        failures = validate_authority_delegation_shape(body)
        elapsed = time.perf_counter() - start

        assert elapsed < 1.0, f"took {elapsed:.3f}s"
        assert [item.code for item in failures] == ["UNSUPPORTED_VERSION"]

    def test_one_key_string_shared_by_10000_dicts_in_an_unsupported_scope_facet_is_fast(self):
        shared_key = "k" * 100_000
        grants = [{shared_key: None} for _ in range(10_000)]
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": grants})
        record = _bare_valid_record(authority)

        start = time.perf_counter()
        result = _verify_one(record, "unused")
        elapsed = time.perf_counter() - start

        assert elapsed < 1.0, f"took {elapsed:.3f}s"
        assert result.state == "unsupported"
        assert [item.code for item in result.failures] == ["UNSUPPORTED_PROFILE"]

    def test_an_ill_formed_key_is_still_found_after_a_clean_key_of_the_same_length_is_memoised(self):
        # Previously placed the keys in an "extra" top-level member of a record
        # whose version was unrecognised ("2.0") and asserted ["SCHEMA_INVALID",
        # "UNSUPPORTED_VERSION"]. Rule A6 makes recognition run first: an
        # unrecognised version now returns UNSUPPORTED_VERSION alone without ever
        # running the record-wide I-JSON walk this test means to exercise, so the
        # fixture moves the keys inside an unsupported scope profile facet
        # instead, which is still walked.
        clean_key = "k" * 1_000
        ill_formed_key = "k" * 999 + "\ufdd0"
        grants = [{clean_key: None}, {clean_key: None}, {ill_formed_key: None}]
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": grants})
        record = _bare_valid_record(authority)

        failures = validate_authority_delegation_shape(record)

        assert [item.code for item in failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_distinct_key_objects_are_each_judged_by_their_own_content(self):
        # Two str objects of equal content, and a third of the same length whose
        # content is ill formed: whichever way the memo is keyed, each key is
        # judged by its own content. Previously placed both cases in an "extra"
        # member of a record whose version was unrecognised ("2.0"), asserting
        # ["UNSUPPORTED_VERSION"] for the clean case and ["SCHEMA_INVALID",
        # "UNSUPPORTED_VERSION"] for the ill-formed one. Rule A6 skips the
        # record-wide walk entirely for an unrecognised version, so both cases move
        # inside an unsupported scope profile facet instead, which is still
        # walked.
        first_key = "".join(["k"] * 1_000)
        same_content_key = "".join(["k"] * 1_000)
        ill_formed_key = "".join(["k"] * 999) + "\ufdd0"
        assert first_key == same_content_key and first_key is not same_content_key

        clean_authority = _authority(
            scope={"profile": "custom-unsupported-v9", "grants": [{first_key: None}, {same_content_key: None}]},
        )
        clean = _bare_valid_record(clean_authority)
        assert [item.code for item in validate_authority_delegation_shape(clean)] == ["UNSUPPORTED_PROFILE"]

        ill_formed_authority = _authority(
            scope={"profile": "custom-unsupported-v9", "grants": [{first_key: None}, {ill_formed_key: None}]},
        )
        ill_formed = _bare_valid_record(ill_formed_authority)
        assert [item.code for item in validate_authority_delegation_shape(ill_formed)] == [
            "SCHEMA_INVALID", "UNSUPPORTED_PROFILE",
        ]


class TestIntegerMagnitudeMustFitADouble:
    """An integer this package will canonicalize as a JSON number must
    itself survive conversion to an IEEE 754 double: float(v) raising
    OverflowError is what the tests below check for. Placed inside a facet
    with an unsupported profile, so it is reached only by the record-wide
    walk, never by any facet-specific integer check. (Previously placed
    inside a record whose version was unrecognised for the same reason; Rule
    A6 now skips the record-wide walk entirely for an unrecognised version,
    so that placement no longer reaches this walk at all.) The wire form is
    exercised through parse_authority_delegation_json directly, since
    json.loads decodes an arbitrarily large integer literal exactly (unlike
    JSON.parse, which would already have turned it into Infinity)."""

    def _probe_with_scope_grants(self, value) -> dict:
        authority = _authority(scope={"profile": "custom-unsupported-v9", "grants": [value]})
        return _bare_valid_record(authority)

    def test_a_400_digit_integer_is_schema_invalid_and_unsupported_profile(self):
        # Previously asserted ["SCHEMA_INVALID", "UNSUPPORTED_VERSION"] with the
        # value inside depth.remaining on an unrecognised-version record.
        probe = self._probe_with_scope_grants(10**400)

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["SCHEMA_INVALID", "UNSUPPORTED_PROFILE"]

    def test_a_300_digit_integer_stays_unsupported_profile_only(self):
        # Previously asserted ["UNSUPPORTED_VERSION"] only, same placement as above.
        probe = self._probe_with_scope_grants(10**300)

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["UNSUPPORTED_PROFILE"]

    def test_parse_authority_delegation_json_reports_the_verifiers_first_code(self):
        probe = self._probe_with_scope_grants(10**400)
        direct_failures = validate_authority_delegation_shape(probe)
        wire_text = json.dumps(probe)

        with pytest.raises(AuthorityDelegationError) as exc_info:
            parse_authority_delegation_json(wire_text)

        assert exc_info.value.code == direct_failures[0].code


class TestSecond60RejectedEverywhere:
    """A canonical timestamp's second field runs 00 through 59.
    draft-pidlisnyi-aps-04 section 4.3 rejects the second value 60 wherever
    it appears, including 23:59:60 at month end, which releases up to 4.3.0
    accepted. Exercises the section 3 public entry point,
    is_canonical_timestamp, directly."""

    @pytest.mark.parametrize(
        "timestamp",
        [
            # Month-end 23:59:60 values, accepted by releases up to 4.3.0.
            "2016-12-31T23:59:60.000Z",
            "2026-06-30T23:59:60.000Z",
            "2028-02-29T23:59:60.999Z",
            "2027-02-28T23:59:60.000Z",
            "0000-02-29T23:59:60.000Z",
            # Second 60 anywhere else, rejected before as well.
            "2026-04-08T12:00:60.000Z",
            "2026-06-29T23:59:60.000Z",  # not the last day of the month
            "2016-12-31T23:58:60.000Z",  # minute 58, not 59
            "2016-12-31T22:59:60.000Z",  # hour 22, not 23
            "2028-02-28T23:59:60.000Z",  # not the last day of February in a leap year
            "2027-02-29T23:59:60.000Z",  # no such day
        ],
    )
    def test_second_60_is_invalid_wherever_it_appears(self, timestamp):
        assert is_canonical_timestamp(timestamp) is False

    @pytest.mark.parametrize(
        "timestamp",
        [
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:59.000Z",
            "2016-12-31T23:59:59.000Z",
            "2026-06-30T23:59:59.999Z",
        ],
    )
    def test_seconds_00_to_59_are_unchanged(self, timestamp):
        assert is_canonical_timestamp(timestamp) is True


class TestRootNotBeforeMayPredateIssuedAt:
    """The check that time.not_before cannot predate issued_at binds a
    delegated child only (draft section 3.2 lines 536-537, "A child's
    not_before MUST NOT predate its issued_at"). A record whose
    parent_delegation_id is null is a root and is exempt from that check;
    the window must still be non-empty, and a child must still be issued
    inside its parent's window."""

    def test_backdated_root_verifies_valid(self):
        seed, public_key = _keypair()
        body = _root_body(
            authority=_authority(
                time={"not_before": "2025-12-31T00:00:00.000Z", "not_after": "2026-01-02T00:00:00.000Z"},
            ),
        )
        record = issue_authority_delegation(body, seed)

        result = _verify_one(record, public_key)

        assert result.state == "valid"
        assert result.failures == ()

    def test_issue_authority_delegation_accepts_a_backdated_root(self):
        seed, _ = _keypair()
        body = _root_body(
            authority=_authority(
                time={"not_before": "2025-12-31T00:00:00.000Z", "not_after": "2026-01-02T00:00:00.000Z"},
            ),
        )

        record = issue_authority_delegation(body, seed)  # must not raise

        assert record["authority"]["time"]["not_before"] == "2025-12-31T00:00:00.000Z"

    # This child is edited after signing and its delegation_id is not recomputed, so it
    # has two faults. Section 4.3 is phase-major: the delegation_id phase comes before
    # the child issuance time phase, so ID_MISMATCH decides. The rule alone, on a
    # signed child, is covered in test_authority_delegation_phase_order.py.
    def test_unsigned_child_with_not_before_before_its_issued_at_reports_the_earlier_delegation_id_phase(self):
        chain = _Chain()
        bad_child = copy.deepcopy(chain.child)
        # The child's own issued_at is 2026-01-01T00:05:00.000Z; back its
        # not_before up before that, keeping the window non-empty.
        bad_child["authority"]["time"]["not_before"] = "2026-01-01T00:00:00.000Z"

        result = verify_authority_delegation_chain(
            [chain.root, bad_child],
            now="2026-01-01T00:15:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["ID_MISMATCH"]
        assert result.failures[0].index == 1

    def test_root_with_an_empty_time_window_stays_schema_invalid(self):
        body = _root_body(
            authority=_authority(
                time={"not_before": "2026-01-02T00:00:00.000Z", "not_after": "2026-01-02T00:00:00.000Z"},
            ),
        )
        probe = {**body, "nonce": "0" * 32, "delegation_id": "sha256:" + "0" * 64, "signature": "0" * 128}

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["SCHEMA_INVALID"]
        assert failures[0].message == "time window must be non-empty"


class TestRecordTypeVersionAndFacetProfiles:
    """Recognition of record_type and version runs first, before anything else in
    shape validation (Rule A6). A record_type or version that is not a string is
    malformed input and returns SCHEMA_INVALID alone: no recognition is possible at
    all. A string record_type other than the v1 type returns UNSUPPORTED_RECORD_TYPE
    alone; the recognised record_type with any other string version returns
    UNSUPPORTED_VERSION alone. In every one of those three cases the record is
    returned unjudged: no exact-keys check, no facet checks, not even the
    record-wide I-JSON check. A facet's own profile handling (missing/non-string
    profile, unsupported profile string) is unchanged."""

    def _probe(self, **overrides) -> dict:
        body = _root_body(**overrides)
        return {**body, "nonce": "0" * 32, "delegation_id": "sha256:" + "0" * 64, "signature": "0" * 128}

    def test_version_as_a_number_is_schema_invalid(self):
        failures = validate_authority_delegation_shape(self._probe(version=1))
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]
        assert failures[0].message == "record_type and version must be strings"

    def test_version_as_a_list_is_schema_invalid(self):
        failures = validate_authority_delegation_shape(self._probe(version=["1.0"]))
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]
        assert failures[0].message == "record_type and version must be strings"

    def test_record_type_as_a_number_is_schema_invalid(self):
        failures = validate_authority_delegation_shape(self._probe(record_type=7))
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]
        assert failures[0].message == "record_type and version must be strings"

    @pytest.mark.parametrize("version", ["2.0", "1.0"])
    def test_record_type_str_subclass_is_schema_invalid_regardless_of_version(self, version):
        # Previously asserted ["SCHEMA_INVALID", "SCHEMA_INVALID"]: recognition used
        # to run after the record-wide I-JSON walk and the exact-keys check, so a
        # record_type held in a str subclass (not a plain str) was caught twice,
        # once by each. Rule A6 tests record_type by exact type as the very first
        # step and returns SCHEMA_INVALID alone: this record never reaches the
        # ordinary body checks at all, regardless of which version string is
        # present.
        probe = self._probe(record_type=_RecordTypeAlias("aps:authority-delegation:v1"), version=version)

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["SCHEMA_INVALID"]

    def test_recognised_type_with_unknown_version_skips_exact_keys_and_facet_checks(self):
        probe = self._probe(version="2.0")
        probe["extensions"] = {}
        probe["authority"] = dict(probe["authority"])
        probe["authority"]["risk"] = {"profile": "x", "ceiling": 1}

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["UNSUPPORTED_VERSION"]

    def test_recognised_type_with_unknown_version_skips_the_missing_nonce_member(self):
        body = _root_body(version="1.1")
        probe = {**body, "delegation_id": "sha256:" + "0" * 64, "signature": "0" * 128}
        assert "nonce" not in probe

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["UNSUPPORTED_VERSION"]

    def test_recognised_type_with_unknown_version_reports_unsupported_version_alone(self):
        # Previously named "...and_a_noncharacter_reports_both_codes" and asserted
        # ["SCHEMA_INVALID", "UNSUPPORTED_VERSION"]: the record-wide I-JSON walk
        # used to run even for an unrecognised version, ahead of UNSUPPORTED_VERSION.
        # Rule A6 skips that walk entirely when version is unrecognised, so a
        # noncharacter elsewhere in the body no longer changes the result.
        probe = self._probe(version="2.0", subject="did:example:agent-a\ufdd0")

        failures = validate_authority_delegation_shape(probe)

        assert [item.code for item in failures] == ["UNSUPPORTED_VERSION"]

    def test_recognised_type_with_unknown_version_and_an_otherwise_valid_v1_body_is_unsupported(self):
        failures = validate_authority_delegation_shape(self._probe(version="2.0"))
        assert [item.code for item in failures] == ["UNSUPPORTED_VERSION"]
        # Previously "unsupported authority-delegation record_type or version": the
        # message now names only the field this branch actually judged (version),
        # since a mismatched record_type is now a distinct UNSUPPORTED_RECORD_TYPE
        # failure with its own message.
        assert failures[0].message == "unsupported authority-delegation version"

    def test_unrecognised_record_type_is_unsupported_record_type_alone(self):
        # Previously named "..._is_unsupported_version" and asserted
        # ["UNSUPPORTED_VERSION"]: an unrecognised record_type string used to be
        # judged by the v1 body schema and reported under the version code. Rule A6
        # gives it its own code, UNSUPPORTED_RECORD_TYPE, and the state is
        # "unsupported".
        failures = validate_authority_delegation_shape(
            self._probe(record_type="aps:authority-delegation:v2"),
        )
        assert [item.code for item in failures] == ["UNSUPPORTED_RECORD_TYPE"]

    def test_unrecognised_record_type_with_an_extra_top_level_member_is_unsupported_record_type_alone(self):
        # Previously named "...is_schema_invalid" and asserted ["SCHEMA_INVALID"]:
        # an unrecognised record_type string used to still be judged by the v1
        # schema's structural checks, so an extra top-level member was caught as
        # SCHEMA_INVALID before UNSUPPORTED_VERSION was ever considered. Rule A6
        # returns UNSUPPORTED_RECORD_TYPE alone as soon as record_type fails to
        # match, before the exact-keys check (or anything else) runs, so the extra
        # member changes nothing.
        failures = validate_authority_delegation_shape(
            self._probe(record_type="aps:authority-delegation:v2", extensions={}),
        )
        assert [item.code for item in failures] == ["UNSUPPORTED_RECORD_TYPE"]

    def test_reputation_profile_as_a_number_is_schema_invalid(self):
        probe = self._probe(authority=_authority(reputation={"profile": 5, "ceiling": 80}))
        failures = validate_authority_delegation_shape(probe)
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]

    def test_unsupported_scope_profile_is_unsupported_profile(self):
        probe = self._probe(
            authority=_authority(scope={"profile": "aps-hierarchical-v2", "grants": ["commerce/checkout"]}),
        )
        failures = validate_authority_delegation_shape(probe)
        assert [item.code for item in failures] == ["UNSUPPORTED_PROFILE"]


class TestIssuerCopiesOnlyAfterValidation:
    """The issuers deep-copy the body only after it has passed validation, so a
    malformed body still gets a coded refusal rather than an exception from the
    copy itself."""

    def _root_with_grants(self, grants):
        body = _root_body()
        body["authority"]["scope"]["grants"] = grants
        return body

    def test_very_deep_nesting_is_refused_with_a_code(self):
        seed, _ = _keypair()
        deep = []
        cursor = deep
        for _ in range(200000):
            nested = []
            cursor.append(nested)
            cursor = nested
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(self._root_with_grants([deep]), seed)
        assert exc_info.value.code == "SCHEMA_INVALID"

    def test_a_value_with_copy_hooks_is_refused_without_calling_them(self):
        class CopyHookRaises:
            def __deepcopy__(self, memo):
                raise RuntimeError("the copy hook must not run")

        seed, _ = _keypair()
        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_authority_delegation(self._root_with_grants([CopyHookRaises()]), seed)
        assert exc_info.value.code == "SCHEMA_INVALID"


class TestSpendUnitIsAnyNonEmptyString:
    """Rule A1: spend.unit has no SDK grammar. Draft line 466 shows one example
    value ("iso4217:USD:minor"); the draft states no grammar for it anywhere. It is
    now any non-empty string the record-wide I-JSON check already admits; an empty
    unit is still refused."""

    def _record_with_unit(self, unit) -> dict:
        authority = _authority(
            spend={"mode": "bounded", "unit": unit, "per_action": "1", "cumulative": "2"},
        )
        return _bare_valid_record(authority)

    @pytest.mark.parametrize(
        "unit",
        [
            pytest.param("iso4217 USD minor", id="space"),
            pytest.param("iso4217/USD/minor", id="slash"),
            pytest.param("iso4217:\u20ac:minor", id="non-ascii"),
            pytest.param("u" * 400, id="400-chars"),
        ],
    )
    def test_unit_shapes_the_old_identifier_pattern_rejected_are_now_valid(self, unit):
        # Passing control for the empty-unit case below: each of these shapes
        # would have failed the old aps-values-identifiers-v1-style pattern
        # (letters, digits, ".", "_", ":", "-" only) but is admitted now.
        failures = validate_authority_delegation_shape(self._record_with_unit(unit))
        assert failures == []

    def test_empty_unit_is_still_invalid(self):
        failures = validate_authority_delegation_shape(self._record_with_unit(""))
        assert [item.code for item in failures] == ["NONCANONICAL_VALUE"]


class TestValuesIdentifierIsAnyNonEmptyString:
    """Rule A2: values.required identifiers are profile-defined (draft line 547),
    not an SDK grammar. Same change as spend.unit: any non-empty string is valid;
    the sorted-and-unique requirement is unchanged."""

    @pytest.mark.parametrize(
        "required",
        [
            pytest.param(["F-001"], id="hyphenated"),
            pytest.param(["identifier with spaces"], id="spaces"),
            pytest.param(["\u00e9motion"], id="non-ascii"),
            pytest.param(["x" * 400], id="400-chars"),
            pytest.param(["a.b:c_d"], id="mixed-punctuation"),
        ],
    )
    def test_identifier_shapes_are_valid(self, required):
        authority = _authority(values={"profile": "aps-values-identifiers-v1", "required": required})
        failures = validate_authority_delegation_shape(_bare_valid_record(authority))
        assert failures == []

    def test_empty_identifier_is_still_invalid(self):
        # Passing control: the same facet with a non-empty identifier (above) is
        # valid, so this failure is about emptiness, not the facet shape.
        authority = _authority(values={"profile": "aps-values-identifiers-v1", "required": [""]})
        failures = validate_authority_delegation_shape(_bare_valid_record(authority))
        assert [item.code for item in failures] == ["SCHEMA_INVALID"]


class TestScopeGrantGrammarIsProtocolOnly:
    """Rule A3: draft lines 516-518 state the whole grant rule ("Scope grants use
    ASCII colon-separated segments. '*' covers all grants; a wildcard is otherwise
    permitted only as the terminal segment ':*'."). No SDK-only segment character
    class, segment-count cap, or length cap applies any more."""

    @pytest.mark.parametrize(
        "grant",
        [
            pytest.param("commerce:checkout", id="two-segments"),
            pytest.param(":".join(["a"] * 18), id="18-segments"),
            pytest.param("a" * 400, id="400-chars"),
            pytest.param("A_B", id="underscore"),
            pytest.param("v1.2+3", id="dot-plus"),
            pytest.param("commerce:*", id="terminal-wildcard"),
            pytest.param("*", id="bare-wildcard"),
        ],
    )
    def test_valid_grant_shapes_are_valid(self, grant):
        assert is_valid_scope_grant(grant) is True
        authority = _authority(scope={"profile": "aps-hierarchical-v1", "grants": [grant]})
        failures = validate_authority_delegation_shape(_bare_valid_record(authority))
        assert failures == []

    @pytest.mark.parametrize(
        "grant",
        [
            pytest.param("commerce:\u00e9", id="non-ascii"),
            pytest.param("commerce::checkout", id="empty-segment"),
            pytest.param("commerce:*:checkout", id="wildcard-not-terminal"),
            pytest.param("*:checkout", id="wildcard-not-terminal-leading"),
            pytest.param("", id="empty-string"),
        ],
    )
    def test_invalid_grant_shapes_stay_invalid(self, grant):
        # Passing control is the valid-shapes test above: the same machinery
        # (is_valid_scope_grant, then the full record) accepts a well-formed grant,
        # so a NONCANONICAL_VALUE result here is about this specific shape.
        assert is_valid_scope_grant(grant) is False
        authority = _authority(scope={"profile": "aps-hierarchical-v1", "grants": [grant]})
        failures = validate_authority_delegation_shape(_bare_valid_record(authority))
        assert [item.code for item in failures] == ["NONCANONICAL_VALUE"]


class TestResourceLimitCeilings:
    """Rule A5: the chain record limit, the byte cap on issuer/subject/
    verification_method, and the wire size limit are this implementation's own
    ceilings, not protocol rules. Crossing one means this implementation declines
    to judge the record (RESOURCE_LIMIT, indeterminate), never that the record is
    bad. A container that is not a usable chain at all is a different answer:
    invalid, with SCHEMA_INVALID, since there is nothing to verify."""

    def test_over_long_issuer_gives_resource_limit_and_indeterminate(self):
        seed, public_key = _keypair()
        record = issue_authority_delegation(_root_body(authority=_rich_authority()), seed)
        record["issuer"] = "d" * 1025

        result = _verify_one(record, public_key)

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["RESOURCE_LIMIT"]

    def test_issuer_at_exactly_the_1024_byte_ceiling_is_a_passing_control(self):
        # The ceiling is crossed only when exceeded, so exactly 1024 bytes must
        # verify clean rather than tripping RESOURCE_LIMIT.
        seed, public_key = _keypair()
        body = _root_body(issuer="d" * 1024, authority=_rich_authority())
        record = issue_authority_delegation(body, seed)

        result = _verify_one(record, public_key)

        assert result.state == "valid"

    def test_over_length_chain_gives_resource_limit_and_indeterminate(self):
        chain = _Chain()
        padded = [chain.root] * 257

        result = verify_authority_delegation_chain(
            padded,
            now="2026-01-01T00:15:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["RESOURCE_LIMIT"]

    def test_chain_at_exactly_256_is_a_passing_control_not_resource_limited(self):
        # The ceiling is crossed only when exceeded: exactly 256 records must fail,
        # if at all, for some reason other than RESOURCE_LIMIT (here, duplicate
        # delegation IDs, since these are all copies of the same record).
        chain = _Chain()
        padded = [chain.root] * 256

        result = verify_authority_delegation_chain(
            padded,
            now="2026-01-01T00:15:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert [item.code for item in result.failures] != ["RESOURCE_LIMIT"]

    def test_chain_container_that_is_not_a_chain_at_all_stays_invalid_schema_invalid(self):
        result = verify_authority_delegation_chain(
            {"not": "a list"},
            now="2026-01-01T00:15:00.000Z",
            resolve_verification_key=lambda *a: None,
            trust_root=lambda root: True,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]


class TestIntegralNumberSpellingAdmittedOnTheWire:
    """Rule A4: an integral-valued I-JSON number is admissible however it is
    spelled, and RFC 8785 canonicalises the spelling, so "3.0" and "3e0" are the
    same value as "3". "3.5" is not an integer and is still refused, by the
    schema, not the parser."""

    def _record_with_depth_remaining(self, value) -> dict:
        seed, _ = _keypair()
        body = _root_body(nonce="00" * 16, authority=_authority(depth={"remaining": value}))
        return issue_authority_delegation(body, seed)

    def test_3_point_0_and_3e0_parse_to_the_same_delegation_id_as_3(self):
        canonical_record = self._record_with_depth_remaining(3)
        canonical_source = json.dumps(canonical_record)
        assert '"remaining": 3' in canonical_source

        for spelling in ("3.0", "3e0"):
            source = canonical_source.replace('"remaining": 3', f'"remaining": {spelling}')
            parsed = parse_authority_delegation_json(source)
            assert parsed["authority"]["depth"]["remaining"] == 3
            assert type(parsed["authority"]["depth"]["remaining"]) is int
            assert parsed["delegation_id"] == canonical_record["delegation_id"]

    def test_3_point_5_is_still_refused(self):
        # Passing control is the "3.0"/"3e0" case above, over the same fixture.
        canonical_record = self._record_with_depth_remaining(3)
        source = json.dumps(canonical_record).replace('"remaining": 3', '"remaining": 3.5')

        with pytest.raises(AuthorityDelegationError) as exc_info:
            parse_authority_delegation_json(source)
        assert exc_info.value.code == "SCHEMA_INVALID"


class TestUnsupportedRecordTypeAtVerifyLevel:
    """Rule A6, at the chain-verification level (the shape-level behaviour is
    covered by TestRecordTypeVersionAndFacetProfiles above)."""

    def test_unrecognised_record_type_gives_unsupported_even_with_an_extra_member(self):
        record = _bare_valid_record(_rich_authority())
        record["record_type"] = "aps:authority-delegation:v2"
        record["extensions"] = {}

        result = _verify_one(record, "unused")

        assert result.state == "unsupported"
        assert [item.code for item in result.failures] == ["UNSUPPORTED_RECORD_TYPE"]

    def test_non_string_record_type_gives_invalid_schema_invalid(self):
        record = _bare_valid_record(_rich_authority())
        record["record_type"] = 7

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]

    def test_non_string_version_gives_invalid_schema_invalid(self):
        record = _bare_valid_record(_rich_authority())
        record["version"] = 7

        result = _verify_one(record, "unused")

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SCHEMA_INVALID"]


class TestKeyResolverOutcomeMapping:
    """Rule B: a verification key resolver may report one of the draft's five
    section 2.5 outcomes instead of a key string or None. Each of the seven
    possible answers (resolved; the five named outcomes; and the unspecified
    None/anything-else fallback) maps to its own state and code."""

    @pytest.mark.parametrize(
        "outcome, expected_state, expected_code",
        [
            pytest.param("not_found", "indeterminate", "KEY_NOT_FOUND", id="not_found"),
            pytest.param("ambiguous", "indeterminate", "KEY_AMBIGUOUS", id="ambiguous"),
            pytest.param("malformed", "indeterminate", "KEY_MATERIAL_MALFORMED", id="malformed"),
            pytest.param("unreachable", "indeterminate", "KEY_UNREACHABLE", id="unreachable"),
            pytest.param("unsupported_scheme", "unsupported", "KEY_SCHEME_UNSUPPORTED", id="unsupported_scheme"),
        ],
    )
    def test_named_outcome_maps_to_its_own_state_and_code(self, outcome, expected_state, expected_code):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=lambda *args: {"outcome": outcome},
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == expected_state
        assert [item.code for item in result.failures] == [expected_code]

    def test_none_answer_is_indeterminate_key_resolution_failed(self):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=lambda *args: None,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["KEY_RESOLUTION_FAILED"]

    def test_an_unrecognised_outcome_name_also_falls_back_to_key_resolution_failed(self):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=lambda *args: {"outcome": "something-else"},
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["KEY_RESOLUTION_FAILED"]

    def test_resolved_answer_is_the_passing_control(self):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "valid"


class TestMalformedKeyMaterialGivesIndeterminate:
    """Rule B3: a resolver that returns a string which is not 32 bytes of
    hexadecimal has produced structurally malformed material and must not reach
    the signature check, which would otherwise report SIGNATURE_INVALID and say
    the bytes were checked and failed when nothing was checked. The control
    proves the check still runs for well-formed material: a genuine, wrong
    64-hex-character key still gives SIGNATURE_INVALID."""

    @pytest.mark.parametrize(
        "malformed",
        [
            pytest.param("", id="empty"),
            pytest.param("ab" * 16, id="32-hex-chars-too-short"),
            pytest.param("ab" * 40, id="80-hex-chars-too-long"),
            pytest.param("g" + "a" * 63, id="64-chars-one-non-hex"),
            pytest.param("ab" * 16 + " " + "ab" * 16, id="internal-space"),
        ],
    )
    def test_malformed_shape_gives_indeterminate_key_material_malformed(self, malformed):
        chain = _Chain()

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=lambda *args: malformed,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "indeterminate"
        assert [item.code for item in result.failures] == ["KEY_MATERIAL_MALFORMED"]

    def test_well_formed_wrong_key_is_still_signature_invalid(self):
        chain = _Chain()
        _, wrong_public_key = _keypair()
        assert wrong_public_key != chain.principal_pub

        result = verify_authority_delegation_chain(
            [chain.root],
            now="2026-01-01T00:25:00.000Z",
            resolve_verification_key=lambda *args: wrong_public_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "invalid"
        assert [item.code for item in result.failures] == ["SIGNATURE_INVALID"]


class TestKeyResolverCalledWithRecordsOwnIssuedAt:
    def test_resolver_receives_each_records_own_issued_at_not_the_verification_clock(self):
        chain = _Chain()
        seen = []

        def resolve_verification_key(issuer, verification_method, issued_at):
            seen.append(issued_at)
            return chain.resolve_verification_key(issuer, verification_method, issued_at)

        result = verify_authority_delegation_chain(
            [chain.root, chain.child],
            now="2026-01-01T00:15:00.000Z",  # inside both windows, later than either issued_at
            resolve_verification_key=resolve_verification_key,
            trust_root=chain.trust_root,
            resolve_revocation=lambda delegation: "active",
        )

        assert result.state == "valid"
        assert seen == [chain.root["issued_at"], chain.child["issued_at"]]
        assert "2026-01-01T00:15:00.000Z" not in seen


class TestChildIssuerNamesResolverOutcome:
    """Rule B4: issue_sub_authority_delegation's coded error names the outcome its
    resolver gave for the parent's verification key, rather than the generic
    KEY_RESOLUTION_FAILED for every non-string answer."""

    def _child_body(self, chain: _Chain) -> dict:
        return {
            "record_type": "aps:authority-delegation:v1",
            "version": "1.0",
            "parent_delegation_id": chain.root["delegation_id"],
            "issuer": "did:example:agent-a",
            "subject": "did:example:agent-b",
            "verification_method": "did:example:agent-a#key-1",
            "issued_at": "2026-01-01T00:05:00.000Z",
            "authority": _authority(
                depth={"remaining": 1},
                time={"not_before": "2026-01-01T00:10:00.000Z", "not_after": "2026-01-01T00:20:00.000Z"},
            ),
        }

    @pytest.mark.parametrize(
        "outcome, expected_code",
        [
            pytest.param("not_found", "KEY_NOT_FOUND", id="not_found"),
            pytest.param("ambiguous", "KEY_AMBIGUOUS", id="ambiguous"),
            pytest.param("malformed", "KEY_MATERIAL_MALFORMED", id="malformed"),
            pytest.param("unreachable", "KEY_UNREACHABLE", id="unreachable"),
            pytest.param("unsupported_scheme", "KEY_SCHEME_UNSUPPORTED", id="unsupported_scheme"),
        ],
    )
    def test_named_outcome_raises_its_own_code(self, outcome, expected_code):
        chain = _Chain()

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                self._child_body(chain),
                chain.agent_a_seed,
                now="2026-01-01T00:05:00.000Z",
                resolve_verification_key=lambda *a: {"outcome": outcome},
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == expected_code

    def test_none_answer_raises_key_resolution_failed(self):
        chain = _Chain()

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                self._child_body(chain),
                chain.agent_a_seed,
                now="2026-01-01T00:05:00.000Z",
                resolve_verification_key=lambda *a: None,
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == "KEY_RESOLUTION_FAILED"

    def test_malformed_key_material_string_raises_key_material_malformed(self):
        chain = _Chain()

        with pytest.raises(AuthorityDelegationError) as exc_info:
            issue_sub_authority_delegation(
                chain.root,
                self._child_body(chain),
                chain.agent_a_seed,
                now="2026-01-01T00:05:00.000Z",
                resolve_verification_key=lambda *a: "not-hex-at-all",
                resolve_revocation=lambda delegation: "active",
            )
        assert exc_info.value.code == "KEY_MATERIAL_MALFORMED"

    def test_resolved_and_correctly_signed_key_is_the_passing_control(self):
        chain = _Chain()

        issued = issue_sub_authority_delegation(
            chain.root,
            self._child_body(chain),
            chain.agent_a_seed,
            now="2026-01-01T00:05:00.000Z",
            resolve_verification_key=chain.resolve_verification_key,
            resolve_revocation=lambda delegation: "active",
        )

        assert issued["parent_delegation_id"] == chain.root["delegation_id"]
