# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Native action reference v2 (draft-pidlisnyi-aps-03 section 4.1, profile
``aps-action-ref-v2``).

Mirrors the behaviours in tests/action-reference-v2.test.ts in the TypeScript
SDK: determinism, field binding, NFC/sort canonicalization on the create
path, strict duplicate-member rejection on the serialized-JSON path, and the
section-4.1 type-coercion rejection (a non-string payload_ref/issued_at/nonce
is refused before the format check, never coerced with something like
JavaScript's ``String()``). Also one test per ActionReferenceError.code.
"""

import json
import re

import pytest

from agent_passport import (
    ACTION_REF_V2_PROFILE,
    ActionReferenceError,
    compute_action_ref_v2,
    compute_action_ref_v2_from_json,
    compute_payload_ref_v1,
    create_action_reference_input_v2,
    parse_action_reference_input_v2,
    validate_action_reference_input_v2,
)


def _base() -> dict:
    return {
        "profile": ACTION_REF_V2_PROFILE,
        "agent_id": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "action_type": "commerce_preflight",
        "target": "https://api.example/payments",
        "payload_ref": compute_payload_ref_v1(
            {"amount": "5000", "currency": "USD", "merchant": "example"}
        ),
        "scope_required": ["commerce:read", "commerce:write"],
        "issued_at": "2026-04-08T12:00:00.000Z",
        "nonce": "00112233445566778899aabbccddeeff",
    }


def _expect_code(candidate, code: str) -> None:
    with pytest.raises(ActionReferenceError) as exc_info:
        validate_action_reference_input_v2(candidate)
    assert exc_info.value.code == code


# ── Determinism and field binding ──────────────────────────────────────────


def test_is_deterministic_and_domain_shaped():
    ref = compute_action_ref_v2(_base())
    assert re.fullmatch(r"[0-9a-f]{64}", ref)
    assert compute_action_ref_v2(_base()) == ref


def test_target_changes_the_digest():
    other = _base()
    other["target"] = "https://api.example/refunds"
    assert compute_action_ref_v2(_base()) != compute_action_ref_v2(other)


def test_payload_ref_changes_the_digest():
    other = _base()
    other["payload_ref"] = compute_payload_ref_v1({"cart": ["sku-1"]})
    assert compute_action_ref_v2(_base()) != compute_action_ref_v2(other)


def test_nonce_changes_the_digest():
    other = _base()
    other["nonce"] = "ffeeddccbbaa99887766554433221100"
    assert compute_action_ref_v2(_base()) != compute_action_ref_v2(other)


# ── create_action_reference_input_v2: NFC-normalize and sort ───────────────


def test_create_normalizes_and_sorts_scopes_so_two_spellings_agree():
    base = _base()
    common = dict(
        agent_id=base["agent_id"],
        action_type=base["action_type"],
        target=base["target"],
        payload_ref=base["payload_ref"],
        issued_at=base["issued_at"],
        nonce=base["nonce"],
    )
    decomposed_first = create_action_reference_input_v2(
        **common, scope_required=["repo:write", "café:read"]
    )
    precomposed_first = create_action_reference_input_v2(
        **common, scope_required=["café:read", "repo:write"]
    )
    assert decomposed_first["scope_required"] == ["café:read", "repo:write"]
    assert compute_action_ref_v2(decomposed_first) == compute_action_ref_v2(
        precomposed_first
    )


def test_create_rejects_a_duplicate_surviving_nfc_normalization():
    base = _base()
    with pytest.raises(ActionReferenceError) as exc_info:
        create_action_reference_input_v2(
            agent_id=base["agent_id"],
            action_type=base["action_type"],
            target=base["target"],
            payload_ref=base["payload_ref"],
            issued_at=base["issued_at"],
            nonce=base["nonce"],
            scope_required=["café:read", "café:read"],
        )
    assert exc_info.value.code == "scope_not_canonical"


# ── Serialized-JSON path: strict duplicate-member parsing ──────────────────


def test_json_path_rejects_a_duplicated_member_name():
    doc = _base()
    clean = json.dumps(doc)
    marker = f'"agent_id": "{doc["agent_id"]}"'
    assert marker in clean
    with_duplicate = clean.replace(
        marker, marker + ', "agent_id": "did:example:attacker"'
    )
    assert with_duplicate != clean
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(with_duplicate)
    assert exc_info.value.code == "duplicate_member"


def test_json_path_rejects_an_escape_aliased_duplicate():
    doc = _base()
    clean = json.dumps(doc)
    marker = f'"agent_id": "{doc["agent_id"]}"'
    # The second occurrence reaches the same name "agent_id" through a a
    # escape rather than a literal repeat, so this is rejected only if names
    # are compared AFTER decoding.
    with_escaped_duplicate = clean.replace(
        marker, marker + ', "\\u0061gent_id": "did:example:attacker"'
    )
    assert with_escaped_duplicate != clean
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(with_escaped_duplicate)
    assert exc_info.value.code == "duplicate_member"


def test_json_path_accepts_the_same_document_without_the_duplicate():
    doc = _base()
    clean = json.dumps(doc)
    parsed = parse_action_reference_input_v2(clean)
    assert parsed["agent_id"] == doc["agent_id"]
    assert compute_action_ref_v2_from_json(clean) == compute_action_ref_v2(parsed)


def test_json_path_rejects_wrong_profile():
    doc = _base()
    clean = json.dumps(doc)
    wrong_profile = clean.replace('"aps-action-ref-v2"', '"aps-action-ref-v1"')
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(wrong_profile)
    assert exc_info.value.code == "wrong_profile"


def test_json_path_rejects_a_bad_nonce():
    doc = _base()
    clean = json.dumps(doc)
    bad_nonce = clean.replace(doc["nonce"], "zz" * 16)
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(bad_nonce)
    assert exc_info.value.code == "bad_hex"


def test_json_path_rejects_an_extra_key():
    doc = _base()
    clean = json.dumps(doc)
    extra_key = clean.replace('"profile":', '"unexpected": 1, "profile":', 1)
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(extra_key)
    assert exc_info.value.code == "unknown_member"


# ── Section 4.1 type-coercion rejection: no String() coercion ──────────────


def test_rejects_array_wrapped_payload_ref_as_not_string():
    doc = _base()
    doc["payload_ref"] = [doc["payload_ref"]]
    _expect_code(doc, "not_string")


def test_rejects_array_wrapped_issued_at_as_not_string():
    doc = _base()
    doc["issued_at"] = [doc["issued_at"]]
    _expect_code(doc, "not_string")


def test_rejects_array_wrapped_nonce_as_not_string():
    doc = _base()
    doc["nonce"] = [doc["nonce"]]
    _expect_code(doc, "not_string")


def test_rejects_nested_array_wrapped_payload_ref_as_not_string():
    doc = _base()
    doc["payload_ref"] = [[doc["payload_ref"]]]
    _expect_code(doc, "not_string")


# ── One test per ActionReferenceError.code ──────────────────────────────────


def test_not_object():
    _expect_code([_base()], "not_object")
    _expect_code(None, "not_object")


def test_missing_member():
    doc = _base()
    del doc["nonce"]
    _expect_code(doc, "missing_member")


def test_unknown_member():
    doc = _base()
    doc["extra"] = "x"
    _expect_code(doc, "unknown_member")


def test_duplicate_member():
    # duplicate_member can only be observed on the serialized-JSON path: by
    # the time raw JSON has become a dict, a duplicate member has already
    # overwritten the first occurrence and the evidence is gone.
    doc = _base()
    clean = json.dumps(doc)
    marker = f'"nonce": "{doc["nonce"]}"'
    with_duplicate = clean.replace(marker, marker + ', "nonce": "' + "1" * 32 + '"')
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(with_duplicate)
    assert exc_info.value.code == "duplicate_member"


def test_wrong_profile():
    doc = _base()
    doc["profile"] = "aps-action-ref-v1"
    _expect_code(doc, "wrong_profile")


def test_not_string():
    doc = _base()
    doc["agent_id"] = 123
    _expect_code(doc, "not_string")


def test_empty_string():
    doc = _base()
    doc["target"] = ""
    _expect_code(doc, "empty_string")


def test_bad_hex():
    doc = _base()
    doc["payload_ref"] = doc["payload_ref"].upper()
    _expect_code(doc, "bad_hex")
    doc2 = _base()
    doc2["nonce"] = "0" * 31
    _expect_code(doc2, "bad_hex")


def test_bad_timestamp():
    doc = _base()
    doc["issued_at"] = "2026-04-08T12:00:00Z"
    _expect_code(doc, "bad_timestamp")


def test_scope_not_array():
    doc = _base()
    doc["scope_required"] = "commerce:write"
    _expect_code(doc, "scope_not_array")


def test_scope_not_canonical_out_of_order():
    doc = _base()
    doc["scope_required"] = ["commerce:write", "commerce:read"]
    _expect_code(doc, "scope_not_canonical")


def test_scope_not_canonical_duplicate():
    doc = _base()
    doc["scope_required"] = ["commerce:read", "commerce:read"]
    _expect_code(doc, "scope_not_canonical")


def test_scope_not_canonical_not_nfc():
    doc = _base()
    doc["scope_required"] = ["café:read"]
    _expect_code(doc, "scope_not_canonical")


def test_lone_surrogate():
    doc = _base()
    doc["agent_id"] = "did:example:\ud800"
    _expect_code(doc, "lone_surrogate")


def test_non_i_json():
    doc = _base()
    doc["agent_id"] = 2**60  # exceeds the interoperable IEEE 754 range
    _expect_code(doc, "non_i_json")


def test_empty_scope_required():
    # By default, with no profile context, an empty scope_required is still refused.
    doc = _base()
    doc["scope_required"] = []
    _expect_code(doc, "empty_scope_required")


# ── rule C: an empty scope_required is a profile's permission to give ──────
# Draft-pidlisnyi-aps-03 section 4.1 line 799: "All string fields MUST be non-empty
# except that a profile MAY permit an empty scope_required array."


def test_empty_scope_required_admitted_only_with_profile_context():
    doc = _base()
    doc["scope_required"] = []
    _expect_code(doc, "empty_scope_required")
    validate_action_reference_input_v2(doc, empty_scope_required_permitted=True)  # does not raise


def test_empty_scope_required_digest_is_stable_across_permitted_runs():
    doc = _base()
    doc["scope_required"] = []
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_action_ref_v2(doc)
    assert exc_info.value.code == "empty_scope_required"

    first = compute_action_ref_v2(doc, empty_scope_required_permitted=True)
    second = compute_action_ref_v2(doc, empty_scope_required_permitted=True)
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert first == second


def test_empty_scope_required_context_does_not_affect_a_non_empty_array():
    doc = _base()
    without_context = compute_action_ref_v2(doc)
    with_context = compute_action_ref_v2(doc, empty_scope_required_permitted=True)
    assert without_context == with_context


def test_json_path_and_from_json_forward_the_profile_context():
    doc = _base()
    doc["scope_required"] = []
    clean = json.dumps(doc)

    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(clean)
    assert exc_info.value.code == "empty_scope_required"

    parsed = parse_action_reference_input_v2(clean, empty_scope_required_permitted=True)
    assert parsed["scope_required"] == []
    ref = compute_action_ref_v2_from_json(clean, empty_scope_required_permitted=True)
    assert re.fullmatch(r"[0-9a-f]{64}", ref)


# ── section 4.1 rejects noncharacters ───────────────────────────────────────
# (draft-pidlisnyi-aps-03 lines 813-815 and 204; RFC 7493 section 2.1)


def test_rejects_agent_id_noncharacter_u_fdd0():
    doc = _base()
    doc["agent_id"] = doc["agent_id"] + "\U0000fdd0"
    _expect_code(doc, "non_i_json")


def test_rejects_target_noncharacter_u_ffff():
    doc = _base()
    doc["target"] = doc["target"] + "\U0000ffff"
    _expect_code(doc, "non_i_json")


def test_rejects_scope_required_element_noncharacter_u_10ffff():
    doc = _base()
    # Still sorted after "commerce:read": the noncharacter must be caught
    # before, or regardless of, the scope canonical-order check.
    doc["scope_required"] = ["commerce:read", "commerce:write" + "\U0010ffff"]
    _expect_code(doc, "non_i_json")


def test_rejects_payload_noncharacter_u_1fffe():
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_payload_ref_v1({"note": "x" + "\U0001fffe"})
    assert exc_info.value.code == "non_i_json"


class _StrSubclass(str):
    """A str subclass, used below to check that the noncharacter walk in
    :mod:`agent_passport.v2.action_reference.v2` matches keys and string
    values with ``isinstance`` rather than an exact type check, the same
    way ``assert_i_json`` admits a str-subclass key (see that walk's
    docstring)."""


def test_payload_str_subclass_key_noncharacter_raises_non_i_json():
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_payload_ref_v1({_StrSubclass("k" + "\U0000fdd0"): "v"})
    assert exc_info.value.code == "non_i_json"


def test_payload_nested_str_subclass_key_noncharacter_raises_non_i_json():
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_payload_ref_v1({"outer": {_StrSubclass("k" + "\U0000fdd0"): "v"}})
    assert exc_info.value.code == "non_i_json"


def test_payload_str_subclass_value_noncharacter_raises_non_i_json():
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_payload_ref_v1({"note": _StrSubclass("x" + "\U0000ffff")})
    assert exc_info.value.code == "non_i_json"


def test_payload_plain_noncharacter_key_raises_non_i_json():
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_payload_ref_v1({"k" + "\U0000fdd0": "v"})
    assert exc_info.value.code == "non_i_json"


def test_json_path_rejects_action_type_noncharacter_written_as_escape():
    doc = _base()
    clean = json.dumps(doc)
    with_noncharacter = clean.replace(
        '"commerce_preflight"', '"commerce_preflight\\uffff"'
    )
    assert with_noncharacter != clean
    with pytest.raises(ActionReferenceError) as exc_info:
        parse_action_reference_input_v2(with_noncharacter)
    assert exc_info.value.code == "non_i_json"


def test_create_rejects_target_noncharacter_u_fdef():
    kwargs = _create_kwargs()
    kwargs["target"] = "https://api.example/pay" + "\U0000fdef"
    with pytest.raises(ActionReferenceError) as exc_info:
        create_action_reference_input_v2(scope_required=["commerce:read"], **kwargs)
    assert exc_info.value.code == "non_i_json"


def test_accepts_agent_id_with_replacement_character_not_a_noncharacter():
    # U+FFFD is the replacement character, not a noncharacter.
    doc = _base()
    doc["agent_id"] = doc["agent_id"] + "\U0000fffd"
    ref = compute_action_ref_v2(doc)
    assert re.fullmatch(r"[0-9a-f]{64}", ref)


def test_accepts_target_with_a_supplementary_plane_character():
    doc = _base()
    doc["target"] = doc["target"] + "\U0001f600"
    ref = compute_action_ref_v2(doc)
    assert re.fullmatch(r"[0-9a-f]{64}", ref)


# ── Cross-language pinned digest ────────────────────────────────────────────


def test_pinned_digest_matches_the_ts_reference():
    # Mirrors "the pinned valid-input digest is unchanged" in
    # tests/action-reference-v2.test.ts (agent-passport-system), produced by
    # the unmodified TypeScript computeActionRefV2 on 2026-09-18. Byte
    # identity here is cross-implementation parity evidence, not proof of
    # protocol correctness on its own.
    value = {
        "profile": ACTION_REF_V2_PROFILE,
        "agent_id": "did:key:z6MkA",
        "action_type": "commerce_preflight",
        "target": "https://api.example/payments",
        "payload_ref": "a" * 64,
        "scope_required": ["commerce:read"],
        "issued_at": "2026-04-08T12:00:00.000Z",
        "nonce": "b" * 32,
    }
    assert (
        compute_action_ref_v2(value)
        == "bf73633f76d1fd2aa81564dbd69d04f6f815d5bb3f27495a480f5984e256a822"
    )


# ── Calendar edge cases: proleptic Gregorian, arithmetic (not datetime) ─────


def test_year_0000_02_29_is_accepted_leap_year():
    doc = _base()
    doc["issued_at"] = "0000-02-29T00:00:00.000Z"
    validate_action_reference_input_v2(doc)  # does not raise


def test_2027_02_29_is_rejected_not_a_leap_year():
    doc = _base()
    doc["issued_at"] = "2027-02-29T00:00:00.000Z"
    _expect_code(doc, "bad_timestamp")


def test_2028_02_29_is_accepted_leap_year():
    doc = _base()
    doc["issued_at"] = "2028-02-29T00:00:00.000Z"
    validate_action_reference_input_v2(doc)  # does not raise


def test_2000_02_29_is_accepted_leap_year_divisible_by_400():
    doc = _base()
    doc["issued_at"] = "2000-02-29T00:00:00.000Z"
    validate_action_reference_input_v2(doc)  # does not raise


# -- second 60 rejected wherever it appears ---------------------------------
# (draft-pidlisnyi-aps-04 section 4.3)


@pytest.mark.parametrize(
    "issued_at",
    [
        # Month-end 23:59:60 values. Releases up to 4.3.0 accepted these.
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
def test_second_60_is_rejected_wherever_it_appears(issued_at):
    doc = _base()
    doc["issued_at"] = issued_at
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_action_ref_v2(doc)
    assert exc_info.value.code == "bad_timestamp"


@pytest.mark.parametrize(
    "issued_at",
    [
        "2016-12-31T23:59:59.000Z",
        "2026-06-30T23:59:59.999Z",
        "2028-02-29T23:59:59.999Z",
    ],
)
def test_second_59_at_2359_on_the_last_day_of_the_month_is_accepted(issued_at):
    doc = _base()
    doc["issued_at"] = issued_at
    ref = compute_action_ref_v2(doc)
    assert re.fullmatch(r"[0-9a-f]{64}", ref)


def test_second_61_is_still_rejected():
    doc = _base()
    doc["issued_at"] = "2026-04-08T12:00:61.000Z"
    _expect_code(doc, "bad_timestamp")


# Create-path input shape


def _create_kwargs() -> dict:
    doc = _base()
    return {key: doc[key] for key in ("agent_id", "action_type", "target", "payload_ref", "issued_at", "nonce")}


def test_create_rejects_a_string_scope_required_instead_of_reading_its_characters():
    # "ab" is iterable in Python; it must not become the two scopes ["a", "b"].
    with pytest.raises(ActionReferenceError) as exc_info:
        create_action_reference_input_v2(scope_required="ab", **_create_kwargs())
    assert exc_info.value.code == "scope_not_array"


def test_create_rejects_a_lone_surrogate_scope_with_the_module_error():
    with pytest.raises(ActionReferenceError) as exc_info:
        create_action_reference_input_v2(scope_required=["\ud800:x"], **_create_kwargs())
    assert exc_info.value.code == "lone_surrogate"


def test_create_accepts_a_tuple_of_scopes():
    value = create_action_reference_input_v2(scope_required=("repo:write", "commerce:read"), **_create_kwargs())
    assert value["scope_required"] == ["commerce:read", "repo:write"]


# -- Exact-message classification, nesting limit, empty scope elements ------


def test_payload_key_named_surrogate_is_not_misclassified():
    # The underlying jcs message embeds the offending member's own path, so
    # a payload key literally named "surrogate" produces a message that
    # contains the substring "surrogate" even though the failure is a
    # non-finite number, not an unpaired UTF-16 surrogate. Classification
    # must key off the exact message suffix, not that substring.
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_payload_ref_v1({"surrogate": float("inf")})
    assert exc_info.value.code == "non_i_json"


def test_json_path_extra_member_named_duplicate_object_member_is_not_misclassified():
    # An extra member whose NAME is "duplicate object member" produces a
    # jcs message that contains that exact text, even though the actual
    # failure is the member's non-finite value, not a real duplicate member.
    doc = _base()
    clean = json.dumps(doc)
    extra_key = clean.replace(
        '"profile":', '"duplicate object member": 1e400, "profile":', 1
    )
    with pytest.raises(ActionReferenceError) as exc_info:
        compute_action_ref_v2_from_json(extra_key)
    assert exc_info.value.code == "non_i_json"


def test_deeply_nested_payload_does_not_raise_recursionerror():
    # The shared receipt_core.jcs validator and canonicalizer this function
    # goes through are iterative, not recursive (implementation-hardening,
    # matching the TypeScript SDK, which already accepted values this deep).
    # A payload nested this far used to overflow the interpreter stack; it
    # now hashes cleanly, the same as a shallow instance of the same shape.
    value: object = 0
    for _ in range(5000):
        value = {"n": value}
    digest = compute_payload_ref_v1(value)
    assert re.fullmatch(r"[0-9a-f]{64}", digest)


def test_create_rejects_empty_string_scope_before_the_duplicate_check():
    # ["", ""] must be reported as empty_string, matching the validator,
    # not as scope_not_canonical from the duplicate check that would
    # otherwise trip first.
    with pytest.raises(ActionReferenceError) as exc_info:
        create_action_reference_input_v2(scope_required=["", ""], **_create_kwargs())
    assert exc_info.value.code == "empty_string"
