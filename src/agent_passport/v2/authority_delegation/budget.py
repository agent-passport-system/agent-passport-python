# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""In-memory authority budget ledger.

Python port of the TypeScript SDK's src/v2/authority-delegation/budget.ts.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TypedDict, cast

from .schema import is_canonical_quantity
from .types import AuthorityChainVerifier, BudgetOperationResult, VerifiedAuthorityChain
from .verify import consume_verified_authority_chain


class _Spend(TypedDict):
    mode: str
    unit: str
    per_action: str
    cumulative: str


class _Authority(TypedDict):
    spend: _Spend


class _BudgetRecord(TypedDict):
    delegation_id: str
    authority: _Authority


_ACTION_REF = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class _Counter:
    reserved: int = 0
    committed: int = 0


@dataclass
class _Reservation:
    action_ref: str
    unit: str
    amount: int
    delegation_ids: list[str] = field(default_factory=list)
    state: str = "reserved"


class InMemoryAuthorityBudgetLedger:
    """Reference linearizable ledger for one Python process.

    The TypeScript class relies on JavaScript being single-threaded, so each
    of its methods is already one implicit critical section. Python is not
    single-threaded in the same sense, so this port guards each public method
    with one lock, making each mutation one explicit critical section.
    Distributed deployments must replace this with a store providing the same
    all-ancestors atomicity and idempotency.
    """

    def __init__(
        self,
        verifier: AuthorityChainVerifier,
        *,
        now: Callable[[], str] | None = None,
        max_verification_age_ms: float | None = None,
    ) -> None:
        """Bind the ledger to one verifier and an optional consumer clock.

        The ledger calls ``now`` while holding its lock, so ``now`` must only return
        the time. A clock that calls back into this ledger deadlocks.
        """
        self.__verifier = verifier
        self.__clock_options = (now, max_verification_age_ms)
        self._lock = threading.Lock()
        self._counters: dict[str, _Counter] = {}
        self._reservations: dict[str, _Reservation] = {}

    def reserve(
        self,
        verified_chain: VerifiedAuthorityChain,
        action_ref: str,
        unit: str,
        amount_string: str,
    ) -> BudgetOperationResult:
        with self._lock:
            consumed = consume_verified_authority_chain(
                verified_chain,
                self.__verifier,
                now=self.__clock_options[0],
                max_verification_age_ms=self.__clock_options[1],
            )
            if not consumed.ok:
                return BudgetOperationResult(ok=False, code=consumed.code)
            if (
                type(action_ref) is not str
                or not _ACTION_REF.fullmatch(action_ref)
                or type(unit) is not str
                or not is_canonical_quantity(amount_string)
            ):
                return BudgetOperationResult(ok=False, code="CONFLICT")
            chain = cast(tuple[_BudgetRecord, ...], consumed.records)

            amount = int(amount_string)
            bounded = [
                item
                for item in chain
                if item["authority"]["spend"]["mode"] == "bounded"
            ]
            ids = [item["delegation_id"] for item in bounded]

            # draft-pidlisnyi-aps-04 section 4.4 keeps the footprint bound to
            # action_ref after cancellation: a different unit, amount or bounded
            # ancestor set conflicts. The same footprint must reserve again because
            # cancellation released its counters, so it falls through to every
            # limit check and the all-ancestors update below.
            prior = self._reservations.get(action_ref)
            if prior is not None:
                # The footprint contains a set. Sorted copies preserve chain order.
                identical = (
                    prior.unit == unit
                    and prior.amount == amount
                    and sorted(prior.delegation_ids) == sorted(ids)
                )
                if not identical:
                    return BudgetOperationResult(
                        ok=False, code="CONFLICT", state=prior.state
                    )
                if prior.state != "cancelled":
                    return BudgetOperationResult(
                        ok=True, code="IDEMPOTENT", state=prior.state
                    )

            for delegation in bounded:
                spend = delegation["authority"]["spend"]
                if spend["unit"] != unit:
                    return BudgetOperationResult(ok=False, code="UNIT_MISMATCH")
                if amount > int(spend["per_action"]):
                    return BudgetOperationResult(ok=False, code="PER_ACTION_EXCEEDED")
                counter = self._counters.get(delegation["delegation_id"], _Counter())
                if counter.reserved + counter.committed + amount > int(
                    spend["cumulative"]
                ):
                    return BudgetOperationResult(ok=False, code="CUMULATIVE_EXCEEDED")

            # All checks completed before any counter is changed.
            for delegation in bounded:
                delegation_id = delegation["delegation_id"]
                updated = self._counters.get(delegation_id)
                if updated is None:
                    updated = _Counter()
                    self._counters[delegation_id] = updated
                updated.reserved += amount

            self._reservations[action_ref] = _Reservation(
                action_ref=action_ref,
                unit=unit,
                amount=amount,
                delegation_ids=ids,
                state="reserved",
            )
            return BudgetOperationResult(ok=True, code="RESERVED", state="reserved")

    def mark_dispatched(self, action_ref: str) -> BudgetOperationResult:
        with self._lock:
            if type(action_ref) is not str:
                return BudgetOperationResult(ok=False, code="NOT_FOUND")
            reservation = self._reservations.get(action_ref)
            if reservation is None:
                return BudgetOperationResult(ok=False, code="NOT_FOUND")
            if reservation.state == "dispatched":
                return BudgetOperationResult(
                    ok=True, code="IDEMPOTENT", state="dispatched"
                )
            if reservation.state != "reserved":
                return BudgetOperationResult(
                    ok=False, code="INVALID_STATE", state=reservation.state
                )
            reservation.state = "dispatched"
            return BudgetOperationResult(ok=True, code="DISPATCHED", state="dispatched")

    def commit(self, action_ref: str) -> BudgetOperationResult:
        with self._lock:
            if type(action_ref) is not str:
                return BudgetOperationResult(ok=False, code="NOT_FOUND")
            reservation = self._reservations.get(action_ref)
            if reservation is None:
                return BudgetOperationResult(ok=False, code="NOT_FOUND")
            if reservation.state == "committed":
                return BudgetOperationResult(
                    ok=True, code="IDEMPOTENT", state="committed"
                )
            if reservation.state not in ("reserved", "dispatched"):
                return BudgetOperationResult(
                    ok=False, code="INVALID_STATE", state=reservation.state
                )
            for delegation_id in reservation.delegation_ids:
                counter = self._counters.get(delegation_id)
                if counter is None or counter.reserved < reservation.amount:
                    return BudgetOperationResult(
                        ok=False, code="INVALID_STATE", state=reservation.state
                    )
            for delegation_id in reservation.delegation_ids:
                counter = self._counters[delegation_id]
                counter.reserved -= reservation.amount
                counter.committed += reservation.amount
            reservation.state = "committed"
            return BudgetOperationResult(ok=True, code="COMMITTED", state="committed")

    def cancel(self, action_ref: str) -> BudgetOperationResult:
        """Cancellation is allowed only before dispatch."""
        with self._lock:
            if type(action_ref) is not str:
                return BudgetOperationResult(ok=False, code="NOT_FOUND")
            reservation = self._reservations.get(action_ref)
            if reservation is None:
                return BudgetOperationResult(ok=False, code="NOT_FOUND")
            if reservation.state == "cancelled":
                return BudgetOperationResult(
                    ok=True, code="IDEMPOTENT", state="cancelled"
                )
            if reservation.state != "reserved":
                return BudgetOperationResult(
                    ok=False, code="INVALID_STATE", state=reservation.state
                )
            for delegation_id in reservation.delegation_ids:
                counter = self._counters.get(delegation_id)
                if counter is None or counter.reserved < reservation.amount:
                    return BudgetOperationResult(
                        ok=False, code="INVALID_STATE", state=reservation.state
                    )
            for delegation_id in reservation.delegation_ids:
                self._counters[delegation_id].reserved -= reservation.amount
            reservation.state = "cancelled"
            return BudgetOperationResult(ok=True, code="CANCELLED", state="cancelled")

    def counter(self, delegation_id: str) -> dict[str, str]:
        with self._lock:
            if type(delegation_id) is not str:
                return {"reserved": "0", "committed": "0"}
            counter = self._counters.get(delegation_id, _Counter())
            return {
                "reserved": str(counter.reserved),
                "committed": str(counter.committed),
            }
