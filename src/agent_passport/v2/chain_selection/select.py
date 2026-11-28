# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Chain selection for one action, over the set of chains an agent holds.

Python port of the TypeScript SDK's src/v2/chain-selection/select.ts. Both SDKs
run the same rule and record the same codes, checked by the shared parity
vectors (tests/cross_impl/chain-selection-v0-vectors.json).

draft-pidlisnyi-aps-03 section 3.3, lines 594-596, verbatim:

    Each action selects one root-to-leaf authority chain.  A verifier
    MUST NOT union scopes or budgets from multiple chains.  Cross-
    principal composition requires a separate profile.

Every other entry point in this SDK takes exactly one chain, so the first
sentence has had no surface: a caller could obey it, and a caller could evaluate
an action against three chains and pool the answers, and nothing in the SDK could
tell the two apart. This module is that surface.

The second sentence is enforced structurally rather than by a check: no function
here ever holds two chains' scope grants or spend ceilings in one comparison.
Each held chain is verified, scope-checked and budget-checked alone, and the
result names one ``chain_id``, never a set.

Verification uses the configured verifier clock and callbacks. The same verified
handle passes from scope checking into reservation.
"""

from __future__ import annotations

import re
from typing import TypedDict, cast

from ..authority_delegation.scope import is_valid_scope_grant, scope_grant_covers
from ..authority_delegation.types import (
    AuthorityChainVerifier,
    AuthorityValidationResult,
    VerifiedAuthorityChain,
)
from ..authority_delegation.verify import (
    consume_verified_authority_chain,
    verify_authority_chain_for_budget,
)
from .types import (
    HELD_SET_CEILING,
    AuthorityBudgetReserver,
    ChainEvaluation,
    RequiredSpendV1,
    SelectionOutcome,
)

_ACTION_REF = re.compile(r"^[0-9a-f]{64}$")

# A canonical unsigned decimal integer, the grammar the spend facet already uses.
_QUANTITY = re.compile(r"^(0|[1-9][0-9]*)$")

_MISSING = object()

_HeldPair = tuple[str, object]
_Requirement = tuple[list[str], RequiredSpendV1 | None]
_Evaluated = tuple[
    ChainEvaluation, AuthorityValidationResult | None, VerifiedAuthorityChain | None
]


class _Scope(TypedDict):
    grants: tuple[str, ...]


class _ScopeAuthority(TypedDict):
    scope: _Scope


class _ScopeRecord(TypedDict):
    authority: _ScopeAuthority


def _read_held_set(held: object) -> list[_HeldPair] | str:
    """Read the held set once, into this module's own list.

    Every member of every held entry is read exactly here, so a caller object
    whose member is a property cannot answer one way when the set is checked and
    another way when a chain is verified. A read that raises leaves the entry
    malformed, which is a coded result. Nothing in this module raises.

    Returns a list of (chain_id, chain) pairs, or a failure code string.
    """
    # Identity tests rather than isinstance or a tuple membership test: neither
    # runs caller code, which a hostile metaclass's __eq__ or __instancecheck__ would.
    if type(held) is not list and type(held) is not tuple:
        return "held_set_empty"
    if len(held) > HELD_SET_CEILING:
        return "held_set_over_ceiling"
    if len(held) < 1:
        return "held_set_empty"
    output: list[tuple[str, object]] = []
    seen: set[str] = set()
    for entry in held:
        try:
            if type(entry) is dict:
                chain_id = entry.get("chain_id", _MISSING)
                chain = entry.get("chain", _MISSING)
            else:
                chain_id = getattr(entry, "chain_id", _MISSING)
                chain = getattr(entry, "chain", _MISSING)
        except Exception:  # noqa: BLE001 - caller callbacks must fail closed
            return "held_chain_malformed"
        if type(chain_id) is not str or len(chain_id) == 0:
            return "held_chain_malformed"
        if chain is _MISSING:
            return "held_chain_malformed"
        if chain_id in seen:
            return "duplicate_chain_id"
        seen.add(chain_id)
        output.append((chain_id, chain))
    return output


def _read_requirement(
    required_grants: object, required_spend: object
) -> _Requirement | None:
    """Read the action's requirement once, the same way and for the same reason.

    Returns (grants, spend) or None.
    """
    if type(required_grants) is not list and type(required_grants) is not tuple:
        return None
    needed: list[str] = []
    for grant in required_grants:
        # An unusable needed grant is a fault in the request, never a statement
        # that some chain failed to cover it: a caller told a chain is refusing
        # an action it was never coherently asked about would report a denial
        # the evidence does not support.
        if type(grant) is not str or not is_valid_scope_grant(grant):
            return None
        needed.append(grant)
    if required_spend is None:
        return needed, None
    try:
        if type(required_spend) is dict:
            unit = required_spend.get("unit", _MISSING)
            amount = required_spend.get("amount", _MISSING)
            action_ref = required_spend.get("action_ref", _MISSING)
        else:
            unit = getattr(required_spend, "unit", _MISSING)
            amount = getattr(required_spend, "amount", _MISSING)
            action_ref = getattr(required_spend, "action_ref", _MISSING)
    except Exception:  # noqa: BLE001 - caller callbacks must fail closed
        return None
    if type(unit) is not str or len(unit) == 0:
        return None
    if type(amount) is not str or not _QUANTITY.fullmatch(amount):
        return None
    if type(action_ref) is not str or not _ACTION_REF.fullmatch(action_ref):
        return None
    return needed, RequiredSpendV1(unit=unit, amount=amount, action_ref=action_ref)


def _evaluate_held_chain(
    chain_id: str,
    chain: object,
    needed: list[str],
    spend: RequiredSpendV1 | None,
    reserve_budget: AuthorityBudgetReserver | None,
    *,
    verifier: AuthorityChainVerifier,
) -> tuple[
    ChainEvaluation, AuthorityValidationResult | None, VerifiedAuthorityChain | None
]:
    """Decide ONE held chain against the action.

    This function never sees another chain, and it is the only place a chain is
    judged, so neither :func:`select_chain_for_action` nor
    :func:`select_with_fallback` has a route by which a second chain's grants or
    ceiling could enter a comparison. That is draft-03 section 3.3's "A verifier
    MUST NOT union scopes or budgets from multiple chains" held by construction
    rather than by a check.

    Order: presentation, then chain verification, then scope, then spend. Scope
    before spend so an action refused on both is refused under the check that
    does not touch the ledger, which keeps a refusal from leaving a reservation
    behind.

    Returns the evaluation, validation result and retained handle.
    """

    def refuse(
        code: str, chain_state: str | None
    ) -> tuple[
        ChainEvaluation, AuthorityValidationResult | None, VerifiedAuthorityChain | None
    ]:
        return (
            ChainEvaluation(
                chain_id=chain_id, outcome="refuses", code=code, chain_state=chain_state
            ),
            None,
            None,
        )

    def undecided(
        code: str, chain_state: str | None
    ) -> tuple[
        ChainEvaluation, AuthorityValidationResult | None, VerifiedAuthorityChain | None
    ]:
        return (
            ChainEvaluation(
                chain_id=chain_id,
                outcome="undecided",
                code=code,
                chain_state=chain_state,
            ),
            None,
            None,
        )

    # Presentation. A member after the first with a null parent_delegation_id is
    # a root, so this entry is two or more chains concatenated rather than one
    # root-to-leaf chain. Refused before verification: the fault is that a set
    # was presented as one chain, which is precisely the shape a caller reaches
    # for to have two chains evaluated together, and naming it as chain
    # verification's broken parent link would hide that. Only exact dicts are
    # read here, and only with .get, so no caller code runs.
    if type(chain) is list or type(chain) is tuple:
        for i in range(1, len(chain)):
            member = chain[i]
            # Check the key types first: looking up a key in a dict that holds a
            # non-string key with a colliding hash would run that key's __eq__.
            if (
                type(member) is dict
                and all(type(key) is str for key in member)
                and member.get("parent_delegation_id", _MISSING) is None
            ):
                return refuse("chain_set_presented_as_one", None)

    checked = verify_authority_chain_for_budget(chain, verifier)
    result = checked.result
    if not checked.ok:
        code = result.failures[0].code if result.failures else result.state
        return (
            refuse(code, result.state)
            if result.state == "invalid"
            else undecided(code, result.state)
        )
    verified = checked.chain
    # Current authority. Verification checks the validity window at its evaluation time,
    # so a chain can expire before verification completes and still yield a handle that
    # describes that historical result. Selection decides about using the chain now, so
    # the handle must still be inside its window at the time verification completed.
    # The reservation path checks this again at the ledger's own clock.
    completed_at = verified.context.verified_at
    current = consume_verified_authority_chain(
        verified, verifier, now=lambda: completed_at
    )
    if not current.ok:
        return undecided(current.code, result.state)
    # Scope is read from the registered records, not from the handle's public view.
    records = cast(tuple[_ScopeRecord, ...], current.records)

    # Scope. The leaf's grants are what the chain's own narrowing has already
    # reduced the root's grants to, which verification above established.
    grants = records[-1]["authority"]["scope"]["grants"]
    for want in needed:
        if not any(scope_grant_covers(grant, want) for grant in grants):
            return refuse("scope_not_covered", result.state)

    if spend is None:
        return (
            ChainEvaluation(
                chain_id=chain_id,
                outcome="authorizes",
                code="scope_covered",
                chain_state=result.state,
            ),
            result,
            verified,
        )
    return _admit_budget(chain_id, result, verified, spend, reserve_budget)


def _admit_budget(
    chain_id: str,
    result: AuthorityValidationResult | None,
    verified: VerifiedAuthorityChain | None,
    spend: RequiredSpendV1,
    reserve_budget: AuthorityBudgetReserver | None,
) -> _Evaluated:
    assert result is not None and verified is not None

    def undecided(code: str, state: str) -> _Evaluated:
        return ChainEvaluation(chain_id, "undecided", code, state), None, None

    def refuse(code: str, state: str) -> _Evaluated:
        return ChainEvaluation(chain_id, "refuses", code, state), None, None

    if reserve_budget is None:
        # Not established, not a refusal: nothing was learned about whether this
        # chain's ceiling covers the amount.
        return undecided("spend_ledger_unavailable", result.state)
    try:
        reservation = reserve_budget.reserve(
            verified, spend.action_ref, spend.unit, spend.amount
        )
    except Exception:  # noqa: BLE001 - caller callbacks must fail closed
        return undecided("spend_ledger_unavailable", result.state)
    try:
        reservation_code: object = getattr(reservation, "code", None)
        ok = getattr(reservation, "ok", None)
    except Exception:  # noqa: BLE001 - caller results must fail closed
        return undecided("spend_ledger_unavailable", result.state)
    if type(reservation_code) is not str:
        return undecided("spend_ledger_unavailable", result.state)
    if ok is not True:
        if reservation_code in (
            "AUTHORITY_UNVERIFIED",
            "AUTHORITY_CONTEXT_MISMATCH",
            "AUTHORITY_STALE",
        ):
            return undecided(reservation_code, result.state)
        return refuse(reservation_code, result.state)
    return (
        ChainEvaluation(
            chain_id=chain_id,
            outcome="authorizes",
            code=reservation_code,
            chain_state=result.state,
        ),
        result,
        verified,
    )


def _failure_for(evaluations: list[ChainEvaluation]) -> str:
    """One undecided candidate is enough to make the whole answer not established.

    Nothing was learned about that chain, so "no chain covers the action" is a
    claim the evaluations do not support. Where every candidate did refuse, a
    candidate that verified valid and then failed scope or spend establishes that
    a valid chain did not cover the action. A candidate that never verified valid
    establishes nothing about coverage, only that it was not a usable chain.
    """
    if any(item.outcome == "undecided" for item in evaluations):
        return "selection_undecided"
    if any(item.chain_state == "valid" for item in evaluations):
        return "no_chain_covers_action"
    return "no_valid_chain"


def select_chain_for_action(
    held: object,
    *,
    required_grants: object,
    required_spend: object = None,
    verifier: AuthorityChainVerifier,
    reserve_budget: AuthorityBudgetReserver | None = None,
) -> SelectionOutcome:
    """Select the one chain an action is decided against, out of the set an agent holds.

    draft-03 section 3.3 (lines 594-596) states the rule this implements: "Each
    action selects one root-to-leaf authority chain.  A verifier MUST NOT union
    scopes or budgets from multiple chains.  Cross-principal composition requires
    a separate profile." Required behaviour, not a proposal. The one part of this
    module that is proposed rather than specified is the fallback surface, and it
    lives in :func:`select_with_fallback`.

    Selection rule, which draft-03 does not state and this implementation
    therefore fixes and documents. Candidates are evaluated in held order. The
    FIRST candidate that both verifies ``valid`` and covers every needed scope
    grant is the selected chain, and the action's spend is then reserved against
    that chain and no other. A spend refusal is that chain's refusal, and no
    further candidate is read. Scope selects, spend admits or refuses. The
    alternative, continuing past a spend refusal to a chain with a larger
    ceiling, is a fallback in everything but name, and this function does not do
    it silently.

    ``held`` never shrinks to the one chain: every candidate this call read
    appears in ``evaluations``, and the chosen ``chain_id`` is one name, so a
    caller and an auditor can both see which chain the action was decided
    against and which chains were passed over.

    A caller that already had a chain selected and is now asking again because
    that chain failed is switching, not selecting, and should use
    :func:`select_with_fallback`. This function does not know that a previous
    selection existed and cannot report a switch.

    Verification uses the supplied verifier clock and callbacks.
    """
    read = _read_held_set(held)
    if type(read) is str:
        return SelectionOutcome(
            selected=False, chain_id=None, code=read, evaluations=()
        )
    # `type(...) is str` is this module's deliberate identity test: isinstance can run
    # caller code through __instancecheck__. mypy narrows the str branch from it but not
    # the list branch, so the cast states what the check established. No runtime effect.
    entries = cast(list[_HeldPair], read)
    requirement = _read_requirement(required_grants, required_spend)
    if requirement is None:
        return SelectionOutcome(
            selected=False,
            chain_id=None,
            code="invalid_action_requirement",
            evaluations=(),
        )
    needed, spend = requirement

    evaluations: list[ChainEvaluation] = []
    # Verify candidates in order, then reserve only for the first scope-covered chain.
    chosen: tuple[str, object] | None = None
    chosen_result: AuthorityValidationResult | None = None
    chosen_verified: VerifiedAuthorityChain | None = None
    for chain_id, chain in entries:
        evaluation, result, verified = _evaluate_held_chain(
            chain_id,
            chain,
            needed,
            None,
            None,
            verifier=verifier,
        )
        evaluations.append(evaluation)
        if evaluation.outcome == "authorizes":
            chosen = (chain_id, chain)
            chosen_result = result
            chosen_verified = verified
            break
    if chosen is None or chosen_result is None:
        return SelectionOutcome(
            selected=False,
            chain_id=None,
            code=_failure_for(evaluations),
            evaluations=tuple(evaluations),
        )
    if spend is None:
        return SelectionOutcome(
            selected=True,
            chain_id=chosen[0],
            result=chosen_result,
            evaluations=tuple(evaluations),
        )
    # Reserve the exact snapshot that passed scope checks, without verification again.
    evaluation, result, _ = _admit_budget(
        chosen[0],
        chosen_result,
        chosen_verified,
        spend,
        reserve_budget,
    )
    evaluations[-1] = evaluation
    if evaluation.outcome != "authorizes" or result is None:
        return SelectionOutcome(
            selected=False,
            chain_id=None,
            code=_failure_for(evaluations),
            evaluations=tuple(evaluations),
        )
    return SelectionOutcome(
        selected=True, chain_id=chosen[0], result=result, evaluations=tuple(evaluations)
    )


def select_with_fallback(
    held: object,
    *,
    preferred_chain_id: str,
    fallback: object,
    required_grants: object,
    required_spend: object = None,
    verifier: AuthorityChainVerifier,
    reserve_budget: AuthorityBudgetReserver | None = None,
) -> SelectionOutcome:
    """Decide an action against the chain it already selected, and switch to another
    held chain only when the caller has explicitly authorized a switch.

    The preferred-chain half is draft-03 section 3.3: one chain, no union. The
    fallback half is PROPOSED and has no counterpart in draft-03, where
    ``fallback``, ``fall back``, ``resurrect`` and ``reselect`` occur zero times.
    It serves a proposed rule this SDK does not claim is specified anywhere: a
    switch to another stored grant should be a visible decision, not a retry.

    ``fallback=None`` is that proposed rule in one argument. It reads no held chain
    other than ``preferred_chain_id``, so ``evaluations`` has exactly one entry
    and ``fallback_considered`` is False. There is no code path on which this
    function reaches another chain without the caller having passed an
    authorization object.

    With an authorization object, the remaining held chains are evaluated in held
    order and the first that authorizes the action is selected. The result then
    carries ``switched_from``, the chain the action had selected, and
    ``fallback_ref``, the caller's opaque reference, so the switch is in the
    result rather than only in the caller's head. That reference is recorded and
    NEVER interpreted: nothing specified defines what makes a fallback explicitly
    authorized, and this SDK does not invent a definition, so a ``fallback_ref``
    is not evidence that anything authorized anything.

    The preferred chain is always evaluated first and its own outcome is always
    ``evaluations[0]``, including when a fallback then succeeds, so the reason
    the action left its selected chain stays in the record. A later finding never
    rewrites it.

    This function never raises.
    """
    read = _read_held_set(held)
    if type(read) is str:
        return SelectionOutcome(
            selected=False, chain_id=None, code=read, evaluations=()
        )
    # See the note in select_chain_for_action. No runtime effect.
    entries = cast(list[_HeldPair], read)
    requirement = _read_requirement(required_grants, required_spend)
    if requirement is None:
        return SelectionOutcome(
            selected=False,
            chain_id=None,
            code="invalid_action_requirement",
            evaluations=(),
        )
    needed, spend = requirement

    preferred = None
    if type(preferred_chain_id) is str:
        for entry in entries:
            if entry[0] == preferred_chain_id:
                preferred = entry
                break
    if preferred is None:
        return SelectionOutcome(
            selected=False,
            chain_id=None,
            code="preferred_chain_not_held",
            evaluations=(),
        )

    fallback_ref: str | None = None
    if fallback is not None:
        try:
            if type(fallback) is dict:
                ref = fallback.get("authorization_ref", _MISSING)
            else:
                ref = getattr(fallback, "authorization_ref", _MISSING)
        except Exception:  # noqa: BLE001 - caller callbacks must fail closed
            ref = _MISSING
        # An authorization object with no usable reference is not an
        # authorization. Refusing to switch is the fail-closed answer: a switch
        # recorded with no reference would be exactly the invisible switch the
        # proposed rule above is about.
        if type(ref) is not str or len(ref) == 0:
            return SelectionOutcome(
                selected=False,
                chain_id=None,
                code="invalid_action_requirement",
                evaluations=(),
            )
        fallback_ref = ref

    evaluations: list[ChainEvaluation] = []

    def decide(chain_id: str, chain: object) -> AuthorityValidationResult | None:
        evaluation, result, verified = _evaluate_held_chain(
            chain_id,
            chain,
            needed,
            None,
            None,
            verifier=verifier,
        )
        if evaluation.outcome != "authorizes":
            evaluations.append(evaluation)
            return None
        if spend is None:
            evaluations.append(evaluation)
            return result
        evaluation, result, _ = _admit_budget(
            chain_id,
            result,
            verified,
            spend,
            reserve_budget,
        )
        evaluations.append(evaluation)
        return result if evaluation.outcome == "authorizes" else None

    first = decide(preferred[0], preferred[1])
    if first is not None:
        return SelectionOutcome(
            selected=True,
            chain_id=preferred[0],
            result=first,
            evaluations=tuple(evaluations),
            fallback_considered=fallback_ref is not None,
        )
    if fallback_ref is None:
        return SelectionOutcome(
            selected=False,
            chain_id=None,
            code=_failure_for(evaluations),
            evaluations=tuple(evaluations),
            fallback_considered=False,
        )
    for chain_id, chain in entries:
        if chain_id == preferred[0]:
            continue
        result = decide(chain_id, chain)
        if result is not None:
            return SelectionOutcome(
                selected=True,
                chain_id=chain_id,
                result=result,
                evaluations=tuple(evaluations),
                switched_from=preferred[0],
                fallback_ref=fallback_ref,
                fallback_considered=True,
            )
    return SelectionOutcome(
        selected=False,
        chain_id=None,
        code=_failure_for(evaluations),
        evaluations=tuple(evaluations),
        fallback_considered=True,
    )
