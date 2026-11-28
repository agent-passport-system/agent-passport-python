# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Shared constants, result types and the module exception.

Python port of the TypeScript SDK's src/v2/authority-delegation/types.ts.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Literal, Union

AUTHORITY_DELEGATION_RECORD_TYPE = "aps:authority-delegation:v1"
AUTHORITY_DELEGATION_VERSION = "1.0"

SCOPE_PROFILE_V1 = "aps-hierarchical-v1"
REPUTATION_PROFILE_V1 = "aps-score-0-100-v1"
VALUES_PROFILE_V1 = "aps-values-identifiers-v1"
REVERSIBILITY_PROFILE_V1 = "aps-tci-v1"

# Draft section 2.5 lines 360-364: "At minimum a resolver distinguishes: resolved;
# subject or key not found; ambiguous (including duplicate key identifiers);
# structurally malformed key material; transport unreachability; and an unsupported
# identifier scheme." A verification key resolver may report one of these five
# outcomes, instead of a key string or None, by returning a mapping of the form
# {"outcome": <name below>}. Both verify.py's chain verifier and issue.py's child
# issuer report it under the code named here; the chain verifier gives
# "unsupported_scheme" the state "unsupported" and the other four "indeterminate",
# and the child issuer names whichever one its own resolver gave. A resolver that
# returns None, raises, or answers with anything else has said nothing about why it
# could not resolve, which stays KEY_RESOLUTION_FAILED.
KEY_RESOLUTION_OUTCOME_CODES: dict[str, str] = {
    "unsupported_scheme": "KEY_SCHEME_UNSUPPORTED",
    "not_found": "KEY_NOT_FOUND",
    "ambiguous": "KEY_AMBIGUOUS",
    "unreachable": "KEY_UNREACHABLE",
    "malformed": "KEY_MATERIAL_MALFORMED",
}


@dataclass(frozen=True)
class AuthorityFailure:
    """One reason a delegation, chain or issuance request was rejected.

    ``index`` names the failing member of a chain (``None`` for a failure that
    is not about one particular member). ``facet`` names which of the seven
    authority facets an attenuation failure is about.
    """

    code: str
    message: str
    index: int | None = None
    facet: str | None = None


@dataclass(frozen=True)
class AuthorityValidationResult:
    """Outcome of verifying a delegation or a delegation chain."""

    state: str
    failures: tuple[AuthorityFailure, ...]

    @property
    def valid(self) -> bool:
        return self.state == "valid"


@dataclass(frozen=True)
class BudgetOperationResult:
    """Outcome of one operation against an :class:`InMemoryAuthorityBudgetLedger`."""

    ok: bool
    code: str
    state: str | None = None


class AuthorityDelegationError(ValueError):
    """Raised for every rejection this module produces (parsing and issuance).

    ``code`` is the single code callers should branch on; ``failures`` is the
    full, possibly empty, tuple of :class:`AuthorityFailure` behind it.
    """

    def __init__(self, code: str, failures: tuple[AuthorityFailure, ...] = ()) -> None:
        failures = tuple(failures)
        if failures:
            detail = "; ".join(f"{item.code}: {item.message}" for item in failures)
        else:
            detail = code
        super().__init__(detail)
        self.code = code
        self.failures = failures


FrozenJSON = Union[  # noqa: UP007 - recursive alias on Python 3.10
    str, int, float, bool, None, Mapping[str, "FrozenJSON"], tuple["FrozenJSON", ...]
]


class FrozenMapping(Mapping[str, "FrozenJSON"]):
    """Read-only mapping for verified record data.

    ``types.MappingProxyType`` hands its backing ``dict`` to the other operand's
    ``__eq__`` during comparison, which lets ordinary ``==`` rewrite verified data.
    This mapping compares equal only to another ``FrozenMapping`` and never passes
    its storage to caller code.
    """

    __slots__ = ("_FrozenMapping__items",)
    __items: dict[str, FrozenJSON]

    def __init__(self, items: dict[str, FrozenJSON]) -> None:
        object.__setattr__(self, "_FrozenMapping__items", items)

    def __getitem__(self, key: str) -> FrozenJSON:
        if type(key) is not str:
            raise KeyError(key)
        return self.__items[key]

    def __iter__(self) -> Iterator[str]:
        return iter(tuple(self.__items))

    def __len__(self) -> int:
        return len(self.__items)

    def __contains__(self, key: object) -> bool:
        return type(key) is str and key in self.__items

    def __eq__(self, other: object) -> bool:
        if type(other) is FrozenMapping:
            return self.__items == other.__items
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("FrozenMapping is read-only")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("FrozenMapping is read-only")

    def __repr__(self) -> str:
        return f"FrozenMapping({self.__items!r})"

    def __reduce__(self) -> tuple[object, tuple[object, ...]]:
        return FrozenMapping, (dict(self.__items),)


VerifiedRecords = tuple[Mapping[str, FrozenJSON], ...]
VerificationKeyResolver = Callable[[str, str, str], object]


@dataclass(frozen=True, slots=True)
class AuthorityVerifierConfig:
    policy_id: str
    revocation_source_id: str
    now: Callable[[], str]
    resolve_verification_key: VerificationKeyResolver
    trust_root: Callable[[dict[str, object]], bool]
    resolve_revocation: Callable[[dict[str, object]], str]


@dataclass(frozen=True, slots=True)
class AuthorityRevocationCheck:
    started_at: str
    completed_at: str
    source_as_of: None = None
    source_revision: None = None


@dataclass(frozen=True, slots=True)
class AuthorityVerificationContext:
    policy_id: str
    revocation_source_id: str
    evaluated_at: str
    verified_at: str
    valid_from: str
    valid_until: str
    revocation_check: AuthorityRevocationCheck


class AuthorityChainVerifier:
    """Opaque identity. Only factory-registered instances can verify for budgets."""

    __slots__ = ("__weakref__",)


class _WeakReferenceable:
    __slots__ = ("__weakref__",)


@dataclass(frozen=True, eq=False, slots=True)
class VerifiedAuthorityChain(_WeakReferenceable):
    """Readonly view. Construction or copying does not register a valid handle."""

    records: VerifiedRecords
    context: AuthorityVerificationContext

    def __copy__(self) -> VerifiedAuthorityChain:
        return VerifiedAuthorityChain(self.records, self.context)

    def __deepcopy__(self, memo: dict[int, object]) -> VerifiedAuthorityChain:
        return self.__copy__()

    def __reduce__(self) -> tuple[object, tuple[object, ...]]:
        from .verify import _restore_unregistered_chain, _thaw

        return _restore_unregistered_chain, (_thaw(self.records), self.context)


@dataclass(frozen=True, slots=True)
class VerifiedChainSuccess:
    result: AuthorityValidationResult
    chain: VerifiedAuthorityChain
    ok: Literal[True] = True


@dataclass(frozen=True, slots=True)
class VerifiedChainFailure:
    result: AuthorityValidationResult
    ok: Literal[False] = False


VerifiedChainResult = VerifiedChainSuccess | VerifiedChainFailure


@dataclass(frozen=True, slots=True)
class VerifiedAuthorityConsumed:
    records: VerifiedRecords
    context: AuthorityVerificationContext
    ok: Literal[True] = True


@dataclass(frozen=True, slots=True)
class VerifiedAuthorityRefusal:
    code: Literal[
        "AUTHORITY_UNVERIFIED", "AUTHORITY_CONTEXT_MISMATCH", "AUTHORITY_STALE"
    ]
    ok: Literal[False] = False


VerifiedAuthorityConsumption = VerifiedAuthorityConsumed | VerifiedAuthorityRefusal
