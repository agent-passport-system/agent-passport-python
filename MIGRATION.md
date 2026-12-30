# 5.0.3: a Cycles permit must match the decision of its reserve

If you don't pass `evidence` to `verify_cycles_permit_receipt`, there is nothing to change. No call has a new argument.

With an envelope, a permit is now refused in these cases:

| Reserve envelope | Reason | Start of `detail` |
|---|---|---|
| `payload.reserve.request` is missing or isn't an object | `EVIDENCE_CORRESPONDENCE_FIELD_MISSING` | `payload.reserve.request` |
| `dry_run` is present and isn't a boolean | `EVIDENCE_CORRESPONDENCE_FIELD_MISSING` | `payload.reserve.request.dry_run` |
| `dry_run` is `true` | `EVIDENCE_CORRESPONDENCE_MISMATCH` | `payload.reserve.request.dry_run` |
| `payload.reserve.response.decision` is missing, empty or isn't text | `EVIDENCE_CORRESPONDENCE_FIELD_MISSING` | `payload.reserve.response.decision` |
| The decision differs from the permit's | `EVIDENCE_CORRESPONDENCE_MISMATCH` | `decision` |

- A request that leaves out `dry_run` is a real reserve and is still accepted.
- If you store envelopes, keep the whole signed envelope, with `request`.
- Amount, action and server identity are still not compared. Denials get no correspondence check, and release receipts are checked as before.

# 5.0.2: Changes to task unit validation

`validate_task_unit` needs no new argument, and refuses more. It now checks who signed each record, that
submitters were assigned to the role, and that all records belong to the same task.

- A unit with evidence and no assignment is refused. Assign the agent first with `assign_task`.
- Every record needs its required top-level fields, role names have to be text, and a review needs a numeric
  score and threshold. A missing list of records still counts as an empty one.
- `get_task_status` still reads what the records say and verifies nothing. Call `validate_task_unit` first.
- The operator is whoever the brief names. Compare `unit["brief"]["createdBy"]` with the operator you accept.
- This is not a full schema check. The contents of `metadata` and `metrics`, and the type of fields the check
  only carries, are what the signer wrote.
- A malformed unit is reported as invalid instead of raising. Code that caught `KeyError` can read `errors`.

In compatibility testing, a complete task unit was generated with each of the 42 previously published PyPI
versions that provide the task API. The units from the 34 versions 0.10.0 to 5.0.1 passed the new validator.
The units from the 8 versions 0.3.0 to 0.9.0 failed on the completion signature, and 5.0.1 refuses those too.

Review earlier decisions that relied on this result.

# 5.0.0, verified chains for budget reservations

This is a breaking API change matching the TypeScript 9.0.0 budget boundary.

Share one configured verifier between verification, chain selection and the ledger.
Replace record list arguments to `reserve` with a handle from successful verification.

```python
from agent_passport import (
    AuthorityVerifierConfig,
    InMemoryAuthorityBudgetLedger,
    create_authority_chain_verifier,
    verify_authority_chain_for_budget,
)

verifier = create_authority_chain_verifier(AuthorityVerifierConfig(
    policy_id="application-policy-v1",
    revocation_source_id="application-revocations",
    now=clock,  # Callable returning canonical UTC millisecond timestamps
    resolve_verification_key=resolve_verification_key,
    trust_root=trust_root,
    resolve_revocation=resolve_revocation,
))
ledger = InMemoryAuthorityBudgetLedger(verifier, now=clock)
checked = verify_authority_chain_for_budget(raw_chain, verifier)
if checked.ok:
    reservation = ledger.reserve(checked.chain, action_ref, unit, amount_string)
else:
    validation = checked.result
```

`AuthorityVerifierConfig` captures `policy_id`, `revocation_source_id`, `now`,
`resolve_verification_key`, `trust_root` and `resolve_revocation` once.
The key resolver receives issuer, verification method and historical issuance time.
Trust and revocation callbacks receive mutable copies of records. Create a new
verifier when replacing policy, clock or callbacks. Equal policy and source
identifiers do not make two verifier identities interchangeable.

`select_chain_for_action` and `select_with_fallback` now take `verifier=` instead
of `now=`, `resolve_verification_key=`, `trust_root=` and `resolve_revocation=`.
Selection checks scope on the verified snapshot and reserves using the exact same
handle, without verification again. Boundary refusals produce an undecided
selection. Ordinary selection still stops on the first scope-covered chain.
Authorized fallback retains its existing explicit switch behavior.

Handles expose `records` as tuples and read-only mappings, and `context` as frozen
records. Caller edits and callback edits do not change the registered data.
Constructing a `VerifiedAuthorityChain`, copying it with `copy.copy` or
`copy.deepcopy`, and a pickle round trip all produce unregistered objects.
Deserialized dictionaries, wrapped objects and handles from another module
instance also fail membership. To transport records, convert the tuples and
mappings to plain JSON data and verify the records locally after decoding.
The result-only `verify_authority_delegation_chain` retains its existing output
and does not issue a handle.

Custom `AuthorityBudgetReserver` implementations accept `VerifiedAuthorityChain`
and call the following helper before checking arguments, returning idempotent
success or changing state.

```python
from agent_passport import BudgetOperationResult, consume_verified_authority_chain

consumed = consume_verified_authority_chain(candidate, verifier, now=clock)
if not consumed.ok:
    return BudgetOperationResult(ok=False, code=consumed.code)
records = consumed.records
```

Use only the helper's registered immutable records after success. The returned
consumption result is not a new handle.

The ledger constructor and consumption helper accept keyword-only `now` and
`max_verification_age_ms`. The default consumer clock returns the current UTC
millisecond timestamp. No age limit applies unless configured. An age exactly at
the limit is allowed. Negative or nonfinite maximum ages are refused.

Refusal checks run in this order and do not change ledger state.

1. An unregistered object returns `AUTHORITY_UNVERIFIED`, before reading candidate
   properties or the consumer clock.
2. A handle from another verifier returns `AUTHORITY_CONTEXT_MISMATCH`, before
   reading the consumer clock.
3. An invalid or throwing clock, time before verification completion, time outside
   `[valid_from, valid_until)`, or an exceeded maximum verification age returns
   `AUTHORITY_STALE`.
4. Arguments, footprint, idempotency and budget limits follow these checks,
   including on retries of an existing action.

`evaluated_at` is evaluation time and `verified_at` is completion time. The
validity window intersects all chain members. `revocation_check.started_at` and
`completed_at` record observed query times. `source_as_of` and `source_revision`
remain `None` because the resolver supplies neither. These timestamps establish
no revocation source freshness assurance. Verify current authority and revocation
again before dispatch. `mark_dispatched` does not verify authority.

A successful `verify_authority_chain_for_budget` result is historical. It says the
chain was valid at `evaluated_at` and that every check passed by `verified_at`. A
chain can expire between those two times, so a handle can describe authority that
had already ended when verification completed. The ledger refuses such a handle with
`AUTHORITY_STALE`. Chain selection without a spend requirement also checks the handle
at `verified_at` and reports `AUTHORITY_STALE` as undecided instead of `scope_covered`.

Verified records are `FrozenMapping` objects and tuples, nested to any depth. A
`FrozenMapping` compares equal to another `FrozenMapping` with equal contents. Compared
with any other object it returns `NotImplemented`, so Python then asks the other
operand, which may have its own equality. A `FrozenMapping` never passes its storage
to that code. `dict(record)` converts only the top level, and nested values stay
`FrozenMapping` objects and tuples. To get plain JSON-shaped data, convert recursively,
for example:

```python
from collections.abc import Mapping

def to_plain(value):
    if isinstance(value, Mapping):
        return {key: to_plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [to_plain(item) for item in value]
    return value
```

The registry keeps its own copies of the records and context, and
`consume_verified_authority_chain` returns fresh copies, so changes to the handle's
public view do not change what is checked or reserved. Python privacy is still
conventional, as described below.

The ledger reads its consumer clock while holding its own lock. A `now` callback must
return the time and nothing else. It must not call back into the same ledger, which
would deadlock.

Python privacy is conventional. Module registries and frozen objects enforce the
supported API boundary, including copy and pickle refusal. Python cannot match
JavaScript private fields or TypeScript's compile-time readonly guarantees against
code deliberately using module internals, monkeypatching or `object.__setattr__`.
This API is not an isolation boundary against hostile code in the same interpreter.

Historical cross-language vector bytes remain unchanged. Their old budget results
are replayed through verified handles using the recorded signing keys. The TypeScript
vector generator remains a historical source tool for its pinned pre-9.0.0 API.
The Lean F7 replay now applies its verifier and raw-record refusal checks.
