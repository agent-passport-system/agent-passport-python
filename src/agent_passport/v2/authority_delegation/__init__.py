# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""AuthorityDelegationV1, the draft-pidlisnyi-aps-03 delegated authority record (sections 3.1 to 3.4 and 3.6).

This is a port of the TypeScript SDK's src/v2/authority-delegation package,
following it file by file: the scope grant grammar, the seven-facet
parent/child attenuation comparison, content addressing and Ed25519 signing,
chain verification, strict wire parsing, and the in-memory budget ledger.

It is distinct from the legacy agent_passport.delegation module, which is a
pre-draft compatibility surface and is not the draft-03 record described here.

Both SDKs' child issuers verify the parent before signing: its shape and
delegation_id, its signature through the caller's key resolver, its validity
at the caller's `now`, and a revocation status of exactly "active" (draft
section 3.6).

Both SDKs also refuse to issue from a body that already carries its own
delegation_id or signature member, of any value, before doing anything else
with that body. Draft section 3.1 (lines 484-490) computes delegation_id and
signature from a body without those two members, so such a body would yield
a record whose delegation_id does not recompute from itself; section 3.6
(lines 695-704) enforces signature integrity at issuance and says an issuer
does not leave an invalidity for a later verifier to discover (issue.py).

Points that are deliberately different in behaviour from the TypeScript SDK,
each documented at the function it affects:
- the order chain verification decides between several simultaneous faults
  (verify.py);
- a missing nonce on an issuing body is filled in with 16 random bytes
  rather than required (issue.py);
- every integer in the record is a Python int and nothing else: a float or a
  bool value where the schema calls for an integer is rejected; the
  TypeScript SDK also rejects a bool there, but cannot tell an
  integer-valued float such as 80.0 apart from an integer (schema.py).

Separately, a number of choices are kept identical to the TypeScript SDK in
places where the draft states no rule of its own, each marked provisional at
the point it applies, pending a protocol ruling: the grammar required of a
bounded spend's unit; rejecting a wire number token with a fraction or
exponent even where it denotes an integer; the aps-hierarchical-v1 scope
segment grammar, which is narrower than draft line 516's own requirement
that scope grants use ASCII colon-separated segments; the
aps-values-identifiers-v1 identifier grammar, which is narrower than draft
line 547's own description of a profile-defined identifier; the limits of
256 records per chain, 1024 UTF-8 bytes per identifier, and 1 MiB of wire
input, none of which the draft states; and which body schema, if any, judges
a record whose record_type names some string other than the v1 type, which
is left open rather than settled. record_type, version and facet profiles
are otherwise settled: a record_type or version that is not a string is
invalid; a record whose record_type names the v1 type and whose version
names some other string is unsupported and is not judged by the v1 body
schema at all; a facet's profile that is missing or not a string is invalid;
and a facet's profile naming an unsupported string is unsupported without
its content being judged by the section 3.2 value rules. Those two settled
outcomes, for an unknown version and for an unsupported profile, are both
still subject to the provisional precedence, documented at
validate_authority_delegation_shape, under which a record that is not
I-JSON is reported SCHEMA_INVALID first: a record that fails the I-JSON
check and also names an unknown version or an unsupported profile is
reported invalid on SCHEMA_INVALID, not unsupported. A record whose
non-str dict key the key-type pre-walk finds, that is, a key of a dict
reached through exact dicts and lists only, is reported SCHEMA_INVALID
alone, with no UNSUPPORTED_VERSION or UNSUPPORTED_PROFILE after it: the
pre-walk returns on the first such key, because a key of a dict that the
version or profile lookups reach could run its own code during those
reads. A non-str key held below a container that is not exactly a dict or
a list is not reached by that walk and is reported by the I-JSON walk
instead, with the unsupported code after it.
"""

from __future__ import annotations

from .budget import InMemoryAuthorityBudgetLedger
from .canonical import (
    AUTHORITY_DELEGATION_ID_DOMAIN,
    AUTHORITY_DELEGATION_SIGNATURE_DOMAIN,
    authority_delegation_body,
    authority_delegation_id_input,
    authority_delegation_id_input_for_write,
    authority_delegation_signature_input,
    compute_authority_delegation_id,
    compute_authority_delegation_id_for_write,
    sign_authority_delegation,
    verify_authority_delegation_signature,
)
from .compare import compare_authority
from .issue import issue_authority_delegation, issue_sub_authority_delegation
from .parse import parse_authority_delegation_json
from .schema import (
    compare_canonical_timestamps,
    is_authority_delegation_v1,
    is_canonical_quantity,
    is_canonical_timestamp,
    validate_authority_delegation_shape,
)
from .scope import (
    grants_are_canonical,
    is_valid_scope_grant,
    scope_grant_covers,
    scope_narrows,
)
from .types import (
    AUTHORITY_DELEGATION_RECORD_TYPE,
    AUTHORITY_DELEGATION_VERSION,
    REPUTATION_PROFILE_V1,
    REVERSIBILITY_PROFILE_V1,
    SCOPE_PROFILE_V1,
    VALUES_PROFILE_V1,
    AuthorityChainVerifier,
    AuthorityDelegationError,
    AuthorityFailure,
    AuthorityRevocationCheck,
    AuthorityValidationResult,
    AuthorityVerificationContext,
    AuthorityVerifierConfig,
    BudgetOperationResult,
    FrozenJSON,
    FrozenMapping,
    VerifiedAuthorityChain,
    VerifiedAuthorityConsumed,
    VerifiedAuthorityConsumption,
    VerifiedAuthorityRefusal,
    VerifiedChainFailure,
    VerifiedChainResult,
    VerifiedChainSuccess,
    VerifiedRecords,
)
from .verify import (
    consume_verified_authority_chain,
    create_authority_chain_verifier,
    verify_authority_chain_for_budget,
    verify_authority_delegation,
    verify_authority_delegation_chain,
)

__all__ = [
    "AUTHORITY_DELEGATION_ID_DOMAIN",
    "AUTHORITY_DELEGATION_RECORD_TYPE",
    "AUTHORITY_DELEGATION_SIGNATURE_DOMAIN",
    "AUTHORITY_DELEGATION_VERSION",
    "REPUTATION_PROFILE_V1",
    "REVERSIBILITY_PROFILE_V1",
    "SCOPE_PROFILE_V1",
    "VALUES_PROFILE_V1",
    "AuthorityChainVerifier",
    "AuthorityDelegationError",
    "AuthorityFailure",
    "AuthorityRevocationCheck",
    "AuthorityValidationResult",
    "AuthorityVerificationContext",
    "AuthorityVerifierConfig",
    "BudgetOperationResult",
    "FrozenJSON",
    "FrozenMapping",
    "InMemoryAuthorityBudgetLedger",
    "VerifiedAuthorityChain",
    "VerifiedAuthorityConsumed",
    "VerifiedAuthorityConsumption",
    "VerifiedAuthorityRefusal",
    "VerifiedChainFailure",
    "VerifiedChainResult",
    "VerifiedChainSuccess",
    "VerifiedRecords",
    "authority_delegation_body",
    "authority_delegation_id_input",
    "authority_delegation_id_input_for_write",
    "authority_delegation_signature_input",
    "compare_authority",
    "compare_canonical_timestamps",
    "compute_authority_delegation_id",
    "compute_authority_delegation_id_for_write",
    "consume_verified_authority_chain",
    "create_authority_chain_verifier",
    "grants_are_canonical",
    "is_authority_delegation_v1",
    "is_canonical_quantity",
    "is_canonical_timestamp",
    "is_valid_scope_grant",
    "issue_authority_delegation",
    "issue_sub_authority_delegation",
    "parse_authority_delegation_json",
    "scope_grant_covers",
    "scope_narrows",
    "sign_authority_delegation",
    "validate_authority_delegation_shape",
    "verify_authority_chain_for_budget",
    "verify_authority_delegation",
    "verify_authority_delegation_chain",
    "verify_authority_delegation_signature",
]
