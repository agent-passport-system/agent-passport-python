"""Stage continuity between a receipt and the record its prev names.

Parity port of the TypeScript reference `src/v2/receipt-core/predecessor.ts`. Kept in its
own module for the same reason the TypeScript reference does: it is a two-record primitive
with no stage-layer operand, so it belongs neither in receipt.py nor in stage.py.
"""

from __future__ import annotations

from .receipt import compute_receipt_id_v1, validate_receipt_v1

RECEIPT_PREDECESSOR_STATUSES_V1 = ("valid", "invalid", "indeterminate", "not_applicable")

# This SDK's own vocabulary. The draft names states and reasons, not code strings, so a
# code here is not a protocol claim. Same strings as the TypeScript reference, which is
# SDK parity rather than a protocol claim either.
RECEIPT_PREDECESSOR_FAILURES_V1 = (
    "predecessor_not_supplied",
    "predecessor_malformed",
    "predecessor_not_policy_decision",
    "prev_absent",
    "predecessor_receipt_id_mismatch",
    "decision_ref_absent",
    "decision_ref_mismatch",
    "predecessor_not_action_intent",
    "predecessor_is_deny",
    "predecessor_subject_agent_mismatch",
    "predecessor_action_ref_mismatch",
    "predecessor_delegation_ref_mismatch",
)


def _result(status: str, failure, detail, recomputed=None) -> dict:
    return {
        # True only when status is valid.
        "bound": status == "valid",
        "status": status,
        "failure": failure,
        "detail": detail,
        "recomputed_predecessor_receipt_id": recomputed,
    }


def verify_receipt_predecessor_v1(receipt, predecessor=None) -> dict:
    """Check stage continuity between a receipt and the record its prev names.

    WHAT THE SPECIFICATION REQUIRES, AND WHAT THIS SDK MAKES OPTIONAL. draft-pidlisnyi-aps-05
    section 7.6 step 9, unchanged in -06, requires a verifier that holds the predecessor to check
    stage continuity for an action-result record and for a policy-decision record. This SDK runs
    the check only when the caller supplies a predecessor. That is an SDK option, not an optional
    protocol requirement: a caller that omits it has not established stage continuity, and a
    composite result produced without it does not report that the requirement holds. Drafts -03
    and -04 stated the prev link without a BCP 14 keyword, which is why the check began as opt-in
    hardening in the first release that carried it.

    prev is a bare digest inside a signed body, so a record can name a predecessor the verifier
    never obtains. Without this check, an action-result attesting to a dispatch can be presented
    alongside any policy-decision at all, and nothing establishes that the decision in hand is the
    one the result follows.

    The checks, in order, each with its own code:

      1. `not_applicable`  the receipt is an action-intent or not a receipt at all. An
         action-intent has no predecessor. This is never a pass.
      2. `predecessor_not_supplied`  no predecessor was supplied. The axis is not established,
         which is `indeterminate` and never valid.
      3. `predecessor_malformed`  the predecessor is not a structurally valid ReceiptV1.
      4. `predecessor_not_policy_decision` or `predecessor_not_action_intent`  the predecessor is
         not of the stage section 7.3.3 requires: a policy-decision for an action-result, an
         action-intent for a policy-decision.
      5. `prev_absent`  the receipt carries no prev to compare.
      6. `predecessor_receipt_id_mismatch`  the predecessor's receipt_id, recomputed from its body,
         does not equal prev. The claimed receipt_id field sits outside its own preimage and is
         never consulted.
      7. `predecessor_is_deny`  for an action-result, the predecessor is a deny, which is terminal
         and is never the consumed decision.
      8. `predecessor_subject_agent_mismatch`, `predecessor_action_ref_mismatch`,
         `predecessor_delegation_ref_mismatch`  the member differs from the predecessor's.
      9. `decision_ref_absent` and `decision_ref_mismatch`  for an action-result, decision_ref is
         missing or differs from the predecessor's.

    Known difference from section 7.6. A supplied artifact that is not the record prev names
    (checks 3, 4 and 6) is reported invalid. Section 7.6 separates a predecessor the verifier
    cannot obtain, which is not established, from a contradiction in the record, which is invalid,
    and the classification of a supplied non-matching artifact is left for the next draft revision.
    The stage is also checked before the recomputed receipt_id, where section 7.6 lists the
    receipt_id first.

    WHAT THIS DOES NOT ESTABLISH. It does not verify the predecessor's signatures or resolve any
    key. The predecessor's content is bound only by the prev digest inside the receipt, so a
    `valid` result means something only after the receipt itself was verified, with its signer and
    the expected boundary identity. CALLERS VERIFY THE RECEIPT, AND THE PREDECESSOR IF THEY RELY ON
    IT, SEPARATELY. It does not decide whether an approval was consumed, which is enforcement
    boundary state. It does not make the composite verifier conform to every requirement of
    section 7.6.
    """
    # Read through an unknown-shaped view: this primitive is exported, so it can be handed a
    # receipt that never passed validate_receipt_v1, and a direct member access on a
    # non-mapping would raise where a defined result is required.
    receipt_type = receipt.get("receipt_type") if isinstance(receipt, dict) else None
    if receipt_type not in ("aps:action-result:v1", "aps:policy-decision:v1"):
        return _result("not_applicable", None, None)
    is_result = receipt_type == "aps:action-result:v1"
    expected_type = "aps:policy-decision:v1" if is_result else "aps:action-intent:v1"
    stage_name = "action-result" if is_result else "policy-decision"

    if predecessor is None:
        return _result(
            "indeterminate",
            "predecessor_not_supplied",
            "no predecessor receipt was supplied, so the prev binding was not established",
        )

    try:
        validate_receipt_v1(predecessor)
    except (TypeError, ValueError) as exc:
        return _result("invalid", "predecessor_malformed", str(exc))

    if predecessor["receipt_type"] != expected_type:
        return _result(
            "invalid",
            "predecessor_not_policy_decision" if is_result else "predecessor_not_action_intent",
            f"predecessor receipt_type is {predecessor['receipt_type']}, not {expected_type}",
        )

    prev = receipt.get("prev")
    if not isinstance(prev, str):
        return _result("invalid", "prev_absent", f"the {stage_name} record carries no prev to compare")

    recomputed = compute_receipt_id_v1(predecessor)
    if recomputed != prev:
        return _result(
            "invalid",
            "predecessor_receipt_id_mismatch",
            f"prev {prev} does not name the predecessor, whose body recomputes to {recomputed}",
            recomputed,
        )

    # draft-pidlisnyi-aps-06 section 7.6, step 9: a deny record is terminal and is never the
    # consumed decision, so an action-result that follows one is invalid on this axis.
    predecessor_result = predecessor.get("result")
    if is_result and isinstance(predecessor_result, dict) and predecessor_result.get("verdict") == "deny":
        return _result(
            "invalid",
            "predecessor_is_deny",
            "the predecessor is a policy-decision with verdict deny, which is terminal and never admits an action",
            recomputed,
        )

    # Section 7.6, step 9: subject_agent, action_ref and delegation_ref equal those of the
    # predecessor, for an action-result and for a policy-decision alike.
    for member, code in (
        ("subject_agent", "predecessor_subject_agent_mismatch"),
        ("action_ref", "predecessor_action_ref_mismatch"),
        ("delegation_ref", "predecessor_delegation_ref_mismatch"),
    ):
        if receipt.get(member) != predecessor.get(member):
            return _result(
                "invalid",
                code,
                f"{member} {receipt.get(member)} does not equal the predecessor {member} {predecessor.get(member)}",
                recomputed,
            )

    if not is_result:
        return _result("valid", None, None, recomputed)

    decision_ref = receipt.get("decision_ref")
    if not isinstance(decision_ref, str):
        return _result(
            "invalid",
            "decision_ref_absent",
            "the action-result record carries no decision_ref to compare",
            recomputed,
        )

    if predecessor.get("decision_ref") != decision_ref:
        # The detail renders an absent predecessor decision_ref as Python's None where the
        # TypeScript reference renders it as "undefined". That is the only place the two
        # implementations produce different characters, it is confined to this
        # human-readable string, and `detail` is not a protocol claim on either side. Every
        # decided field, bound, status, failure and the recomputed identifier, is identical.
        return _result(
            "invalid",
            "decision_ref_mismatch",
            f"decision_ref {decision_ref} does not equal the predecessor decision_ref {predecessor.get('decision_ref')}",
            recomputed,
        )

    return _result("valid", None, None, recomputed)
