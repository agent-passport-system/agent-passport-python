# Changelog

## Unreleased

## 5.0.3 (2026-12-30)

This release refuses some Cycles permits that earlier versions accepted. It matters only if you verify Cycles permit receipts together with their evidence envelope. It matches version 10.0.5 of the TypeScript SDK. Review the [migration instructions](https://github.com/agent-passport-system/agent-passport-python/blob/v5.0.3/MIGRATION.md) before upgrading.

### Fixed

- `verify_cycles_permit_receipt` refuses a reserve envelope with a different decision. Before, a permit that says `ALLOW` was accepted with an envelope that says `ALLOW_WITH_CAPS` or `DENY`.
- `verify_cycles_permit_receipt` refuses a dry run, because a dry run reserves nothing. Before, a dry run that carried the permit's `reservation_id` was accepted.
- A reserve envelope without `payload.reserve.request` is refused for a permit. The Cycles evidence schema requires that object, and without it nothing says whether the reserve was a dry run. A request that leaves out `dry_run` is still accepted.

Both cases come from [amavashev's review of the correspondence rule](https://github.com/runcycles/cycles-protocol/issues/166). The shared test vectors grow from 13 to 23, and the first 13 are unchanged.

## 5.0.2 (2026-12-26)

This security release changes how `validate_task_unit` handles trust. Some units that passed in earlier versions will now be refused, because it checks additional signatures and relationships between records.

Review the [migration instructions](https://github.com/agent-passport-system/agent-passport-python/blob/v5.0.2/MIGRATION.md) before upgrading.

### Security

- `validate_task_unit` checks the operator's signature on assignments and handoffs, the agent's acceptance signature, that evidence and deliverables come from the agent assigned to that role, that reviews are the operator's, that every record belongs to the task, and that each id is used once. Releases 0.3.0 through 5.0.1 accepted an assignment with a forged signature and evidence from an agent nobody had assigned. A unit that holds evidence and no assignment used to pass and is now refused. The operator is whoever the brief names, so compare `brief["createdBy"]` with the operator you accept.

### Fixed

- `validate_task_unit` reports a malformed unit as invalid instead of raising, and refuses records without the fields it compares or the other required top-level fields. It is not a full schema check: it does not look inside evidence `metadata` or completion `metrics`, or at the type of fields it only carries. A missing list of records still counts as an empty one.

## 5.0.1 (2026-12-11)

### Security

- The opt-in predecessor check of `verify_receipt_with_decision_v1`, through `verify_receipt_predecessor_v1`, adds the previously missing stage continuity checks of draft-pidlisnyi-aps-06 section 7.6 step 9 (GHSA-mcp4-j4vr-hmxm, Medium, GHSA-57qq-v96c-gwgm for the npm package 9.0.5). Releases 4.1.0 through 5.0.0 compared only the predecessor's recomputed `receipt_id` and its `decision_ref`. They reported `predecessor_bound` True for an action-result whose `subject_agent`, `action_ref` or `delegation_ref` differs from its policy-decision, and for an action-result that follows a deny, although the check was documented as binding the result to the policy-decision record it names. Each case is now refused under its own code: `predecessor_subject_agent_mismatch`, `predecessor_action_ref_mismatch`, `predecessor_delegation_ref_mismatch` and `predecessor_is_deny`. This correction does not change the behavior of callers that do not request predecessor verification.
- `verify_activation` counts a repeated attestation once toward the threshold (GHSA-f5vp-78hg-j4f4, Medium, GHSA-87jf-43v5-hx3h for the npm package 9.0.5). Releases 4.2.0 through 5.0.0 counted every presented record that passed the checks, so one signed attestation presented twice met a threshold of two. Two records are the same attestation when they carry the same signed bytes, which is the wording of draft-pidlisnyi-aps-05 section 8.3.1. Under a caller's preimage function that leaves decision members out of the signed bytes, one set of signed bytes that gives two different findings is now `CONDITION_EVIDENCE_CONFLICT` in either presentation order.
- `InMemoryAuthorityRevocationStore` keeps a deep copy of an accepted revocation record and returns deep copies from `get()` and the insertion result, so a reference the caller still holds can no longer change accepted evidence (GHSA-xvqf-44f4-p5r4, Low, GHSA-vf6f-xm6h-rvq5 for the npm package 9.0.5). Releases 4.1.0 through 5.0.0 are affected. In the maintainers' tests the resolver re-verified an edited record and answered `unknown`, which is refused. First-wins acceptance, serialized bytes, signatures and resolver behavior are unchanged.

### Changed

- A policy-decision record verified with a `predecessor` argument is now checked against the action-intent it names under the same rule, and a predecessor of another stage is refused with `predecessor_not_action_intent`. Earlier releases reported `not_applicable` for it. A policy-decision verified with `predecessor=None` now reports `not_established` and an `indeterminate` composite, as an action-result already did.
- This correction does not make the composite verifier conform to every requirement of section 7.6. It takes no action input, no authority chain and no actor relation, does not report approval consumption, and does not verify the predecessor's own signatures.

### Added

- `FrozenMapping`, the read-only mapping type of verified records, is exported from the package root and from `agent_passport.v2.authority_delegation`.
- A CI job builds the wheel, installs it into a fresh environment and runs `scripts/verify_installed_wheel.py` from outside the source tree, covering the verified-chain budget API as a consumer imports it.

### Documentation

- MIGRATION.md states how `FrozenMapping` comparison works and shows a recursive conversion to plain data, since `dict()` converts only the top level.

## 5.0.0 (2026-11-28)

### Breaking change

- Budget reservations require an opaque verified chain from the ledger's own configured verifier, matching TypeScript 9.0.0. Create the verifier with `create_authority_chain_verifier`, verify with `verify_authority_chain_for_budget`, and pass the successful result's `chain` to `reserve`. Record lists no longer qualify.
- The ledger checks registered handle identity, verifier identity and consumer time before arguments, footprint and idempotency. Refusals return `AUTHORITY_UNVERIFIED`, `AUTHORITY_CONTEXT_MISMATCH` or `AUTHORITY_STALE` without changing ledger state. Optional `now` and `max_verification_age_ms` control consumption time.
- Selection takes `verifier` in place of separate verification options and carries the same verified snapshot into reservation. Custom reservers use `consume_verified_authority_chain` before reads or mutations. Existing budget arithmetic and lifecycle behavior remain in place.
- Verification context records policy and revocation source identifiers, evaluation and completion times, the validity intersection and revocation query intervals. Query times do not establish source freshness. Reverify current authority and revocation before dispatch. `mark_dispatched` does not verify authority.
- Chain selection without a spend requirement no longer reports `scope_covered` for a chain that expired before its verification completed. It checks the handle at the verification completion time and reports `AUTHORITY_STALE` as undecided. TypeScript has the same correction.
- A maximum verification age of an unexpected type is refused with `AUTHORITY_STALE` without running any caller equality code.
- The consumer clock runs under the ledger lock and must not call back into the same ledger.
- Verified records are `FrozenMapping` objects instead of `types.MappingProxyType`, whose comparison hands the backing `dict` to the other operand. The registry keeps records and context separate from the handle's public view, and consumption returns copies.
- Chain selection checks dictionary key types before its presentation lookup and reads a custom reserver's result inside the exception guard, so neither runs caller code unguarded.
- See [MIGRATION.md](MIGRATION.md).

## 4.3.2 (2026-11-28)

### Corrections

- Attribution and settlement timestamps are checked as real instants, not shape only. `assert_canonical_timestamp` rejects a value such as `2026-01-01T00:00:99.000Z` or day `32`. `verify_settlement_record` and `verify_attribution_primitive` report such a value as `MALFORMED` instead of raising, `aggregate_attribution_primitives` and `construct_attribution_primitive` refuse it, and `verify_settlement_record` requires each axis period to equal the record period. Earlier releases already refused these values, but by raising an error. This matches the TypeScript SDK 8.2.2.

## 4.3.1 (2026-11-28)

### Timestamp conformance correction

APS timestamp fields now consistently reject second 60, as the APS timestamp profile of draft-pidlisnyi-aps-04 sections 4.3 and 5.2 requires. This profile is narrower than RFC 3339, which permits second 60 for an actual leap second. Earlier versions accepted `23:59:60` on the last day of a month on the surfaces listed under Corrections below. Those inputs are now rejected rather than accepted. This correction aligns the implementation with the existing protocol requirements. Historical signed artifacts are unchanged, and the vector files that recorded the earlier acceptance remain unchanged at tag `v4.3.0`, where they describe what that release did. Regression tests keep valid month-end and year-boundary timestamps with second 59 accepted.

This release also carries two corrections the TypeScript SDK shipped in 8.2.0, listed next.

### Behavior change

- `InMemoryAuthorityBudgetLedger.reserve`: under an `action_ref` whose reservation was cancelled, a request with a different unit, amount or set of bounded ancestors now returns `CONFLICT`, as draft-pidlisnyi-aps-04 section 4.4 requires. Earlier releases treated any request after cancellation as a fresh reservation. A request with the same footprint still reserves again, with every limit checked against the current counters. The ancestor set is compared without regard to order. A failed reserve leaves every counter and reservation unchanged.
- `verify_authority_delegation_chain` applies the rule that a non-root record's `not_before` must not predate its `issued_at` in the child issuance time phase, as draft-pidlisnyi-aps-04 section 4.3 orders it, instead of in the schema phase. A chain with this fault and an earlier-phase fault now reports the earlier one: an unreachable signing key or a trust policy that cannot decide gives `indeterminate`, an untrusted root gives `ROOT_UNTRUSTED`, a recomputed `delegation_id` mismatch gives `ID_MISMATCH`. Earlier releases reported `invalid` `SCHEMA_INVALID` in all of these cases. A chain with only this fault still reports `invalid` `SCHEMA_INVALID` at the child's index. `validate_authority_delegation_shape` keeps checking the rule by default and takes `child_issuance_time=False` to defer it. This mirrors the same change in the TypeScript SDK.

### Corrections

- Every timestamp check now rejects the second value 60 wherever it appears, including 23:59:60 on the last day of a month, as draft-pidlisnyi-aps-04 section 4.3 requires. Section 5.2 gives the external action-ref timestamp seconds 00 through 59 as well. Releases up to 4.3.0 accepted 23:59:60 at month end. Second 59 is still accepted. The affected checks are `is_canonical_timestamp` (delegation and revocation records), `validate_action_reference_input_v2` and `compute_action_ref_v2` (`bad_timestamp`), `compute_external_action_ref_v1` (`bad_timestamp`) and the receipt envelope `issued_at` check. A record or reference that carries 23:59:60 and verified before now fails, so a caller holding one has to reissue it with a timestamp in seconds 00 through 59. This mirrors the same change in the TypeScript SDK.
- Cross-implementation vectors follow the correction. Each case that expected a month-end 23:59:60 to be accepted is now a rejection case with a new identifier, and its note names the former identifier and the former expected value. EX-P10 and EX-P12 are EX-N17 and EX-N18. AR-P17, AR-P19 and AR-P20 are AR-N45, AR-N46 and AR-N47. AD-P16 and AD-P22 are AD-N-S68 and AD-N-S69. AD-N-F14 is AD-N-S70. RC-E16 is RC-E26. New cases AD-P23, AD-N-F15 and RC-E27 keep the month-end and year-boundary coverage with second 59.

## 4.3.0 (2026-10-14)

Adds the Cycles budget-authority rail, offline path. This is a port of the behaviour of
`agent-passport-system` 8.0.0 (TypeScript, `src/v2/payment-rails/cycles`). Cycles is an
external budget authority protocol with a reserve, commit and release lifecycle. APS signs
receipts that bind by content hash to a signed Cycles evidence envelope. The Python SDK had
no payment rails before this release.

Nothing existing changes. The new code is in `agent_passport.v2.payment_rails.cycles` and is
also exported from the package root. A caller that does not import it sees 4.2.1 behaviour.

### In scope

* Types for the permit receipt, the release receipt, the denial, the evidence reference and
  the evidence envelope input.
* `map_cycles_denial_to_foundation`, with the 15 ErrorCode and 6 DecisionReasonCode tables
  ported entry for entry from the TypeScript SDK.
* `sign_cycles_permit_receipt`, `sign_cycles_release_receipt` and `sign_cycles_denial`.
* `verify_cycles_permit_receipt`, `verify_cycles_release_receipt` and `verify_cycles_denial`,
  synchronous, with the options `evidence`, `expected_signer`, `now` and `ttl_seconds`.
* With a supplied envelope, the checks run in the TypeScript order. The envelope content hash
  is recomputed (`evidence_id` and `signature` set to the empty string, JCS, sha256) and must
  equal both the envelope's `evidence_id` and the receipt's `cycles_evidence_id_sha256`
  (`EVIDENCE_REF_HASH_MISMATCH`). The envelope's own Ed25519 signature is then checked
  (`EVIDENCE_SIGNATURE_INVALID`). For permit and release, the 8.0.0 correspondence check
  follows (`EVIDENCE_CORRESPONDENCE_FIELD_MISSING`, `EVIDENCE_CORRESPONDENCE_MISMATCH`). It
  compares stage and `reservation_id` only. Denials get no correspondence check. A pass
  reports `evidence_authenticity` as `signature_valid`, or `pinned_issuer` when
  `expected_signer` is set.
* A malformed receipt or envelope returns a structured failure and does not raise. This covers
  input that is not a dict, that has no JSON form (datetime, set, bytes, NaN, non-string keys,
  unpaired surrogates), that nests deeper than 200 levels or holds more than 200000 values,
  and that refers to itself.
* The cross-language vectors: `tests/cross_impl/cycles-correspondence-vectors.json`, vendored
  byte for byte from `agent-passport-system` commit `ababe0f`, all 13 cases. The test also
  re-signs each receipt body and each re-signed envelope and compares the signatures byte
  for byte.

### Out of scope

* The async `*WithDID` variants. A receipt whose `signer` is a DID URI returns
  `DID_RESOLVER_MISSING`, as the TypeScript sync path does.
* The `*WithEvidence` fetch and resolver path, and the `correspondence` result it reports.
* did:cycles and JWKS key resolution, and `verifyCyclesEvidenceSignerAuthority`.
* A `signer_did` that is not a bare 64 character hex public key fails
  `EVIDENCE_SIGNATURE_INVALID`.

### Differences from the TypeScript functions

* Options are keyword arguments. `now` is a `datetime`, and a naive one is read as UTC.
* `issued_at` is parsed with the SDK's strict RFC 3339 parser, not `Date.parse`.
* The denial verifier captures its inputs as the permit and release verifiers do. The
  TypeScript denial verifier reads them directly and can throw on input with no JSON form.
* The DID detail text names the offline verifier. The reason code is the same.
* `map_cycles_denial_to_foundation` raises `ValueError` for a view it cannot read, where the
  TypeScript function throws a `TypeError`.

## 4.2.1 (2026-10-02)

First release from the agent-passport-system organization. No library code changes from 4.2.0.

- Package metadata points at the repository's new home, `agent-passport-system/agent-passport-python`.
- The publish workflow runs from the organization repository through PyPI trusted publishing, with release guards and tests that require each guard to run and to stop the job when it fails.

## 4.2.0 (2026-09-24)

One conformance fix and seven opt-in experimental modules for the authority lifecycle,
Python parity for the TypeScript SDK's 7.2.0.

**Existing behaviour is byte identical.** `verify_authority_delegation_chain` returns what
it returned in 4.1.0 for every record, the four-valued chain result is unchanged, the
authority vector is unchanged, and a caller that imports none of the new modules sees
exactly 4.1.0 behaviour. **The conformance suite output is unchanged**: the Agent
Authority Conformance suite produces byte-identical output under the published SDKs and
under this build, and all 86 of its family runners and probes exit 0 under both.

What did move is how much of that suite the two reference SDKs can decide by themselves.
Across the 29 lifecycle families, 633 vectors and 635 decision units, an SDK call
reproduced the expected result for **50 of 635 units under the published SDKs and 161 of
635 under this build**: 111 units across 12 families, with **0 fail and 0 regressions**.
The remaining 474 units are `not_supported`, meaning no SDK API decides them and a
family's own harness supplies the deciding step. `not_supported` is not a failure and not
a claim the expected answer is wrong.

### Fixed

- **`agent_passport.v2.chain_selection`**: Python parity of the TypeScript SDK's
  `src/v2/chain-selection`, the draft-03 section 3.3 rule that every other authority entry
  point in this SDK had no surface for. Section 3.3 states it: "Each action selects one
  root-to-leaf authority chain.  A verifier MUST NOT union scopes or budgets from multiple
  chains.  Cross-principal composition requires a separate profile."
  `verify_authority_delegation_chain` and `InMemoryAuthorityBudgetLedger.reserve` each take
  exactly one chain, so an implementation that evaluated an action against three chains and
  pooled the answers, and one that selected a single chain, were indistinguishable through
  this SDK. `select_chain_for_action()` and `select_with_fallback()` take the whole set of
  chains an agent holds and return the name of the ONE chain the action was decided against.

  New public surface, importable from `agent_passport` and from
  `agent_passport.v2.chain_selection`: `select_chain_for_action`, `select_with_fallback`,
  the dataclasses `HeldChain`, `RequiredSpendV1`, `ChainEvaluation`,
  `FallbackAuthorizationV0` and `SelectionOutcome`, the `AuthorityBudgetReserver` protocol,
  and the constants `CHAIN_SELECTION_EVALUATION_CODES`, `CHAIN_SELECTION_FAILURE_CODES` and
  `HELD_SET_CEILING`.

  **Additive. Nothing existing changed.** The four-valued chain result is
  unchanged, the authority vector is unchanged, `verify_authority_delegation_chain` returns
  exactly what it returned before for every draft-03 record, and a consumer that never
  imports the module sees today's behaviour. There is no wall clock anywhere in it. `now`
  and the three resolvers are the caller's keyword arguments, the budget reserver is
  injected, and neither entry point raises.

  **No union, held by construction rather than by a check.** One private function judges one
  chain and is the only place a chain is judged, so no code path lets two chains' scope
  grants or spend ceilings meet in one comparison. A result names one `chain_id`, never a
  set. A held entry that is two or more chains concatenated into one list, the shape a
  caller reaches for to have two chains evaluated together, is refused by name as
  `chain_set_presented_as_one` before verification rather than being reported as the broken
  parent link chain verification would otherwise call it.

  **Selection rule, this implementation's own, identical to the TypeScript SDK's.** draft-03
  states that an action selects one chain and does not state how. Candidates are evaluated
  in held order, the first that verifies `valid` and covers every needed scope grant is
  selected, the action's spend is then reserved against that chain and no other, and a spend
  refusal is that chain's refusal and ends the call. Continuing past a spend refusal to a
  chain with a larger ceiling would be a fallback in everything but name.

  **Not established is kept apart from refused.** A candidate whose revocation answer is
  unknown, whose facet profile is unsupported, or whose spend could not be checked because
  no ledger was supplied, is `undecided`, never `refuses`, and one undecided candidate makes
  the whole outcome `selection_undecided` rather than "no chain covers the action". Section
  3.3 forbids collapsing indeterminate or unsupported into valid, and collapsing them into a
  denial reason would be the opposite error.

- **PROPOSED, not draft-03: the fallback surface.** `select_with_fallback`'s `fallback`
  argument and the `switched_from`, `fallback_ref` and `fallback_considered` members of
  `SelectionOutcome` are the one part of this module that is not
  specified. draft-03 says nothing about what an implementation does
  after the chain it selected turns out to be unusable. `fallback=None` reads no held chain
  other than the preferred one, so a refusal cannot hide a switch. An authorization object
  permits the switch and the result then names the chain switched away from. Nothing
  specified defines what makes a fallback explicitly authorized, so `authorization_ref` is an
  opaque reference this SDK records and never interprets, and its presence is not a claim
  that anything authorized anything. Every symbol carrying this half says so in its
  docstring.

- **Cross-language parity.** `tests/cross_impl/chain-selection-v0-vectors.json` is the
  TypeScript SDK's own vector file, vendored byte for byte with its provenance and SHA-256
  recorded beside it. 19 cases over three single-hop chains from three roots to one leaf.
  From the file's inputs alone, Python reproduces every recorded outcome member for member:
  which chain was selected, the chain's own verification state, every candidate's outcome
  and code, and the fallback members. No Node runs and nothing calls into the TypeScript SDK.

### Naming

- **`AttestorRoleResolver` is exported from the package root under two qualified names.**
  `agent_passport.v2.activation` and `agent_passport.v2.bounds` each define a resolver
  protocol that was called `AttestorRoleResolver`, and the two have incompatible
  signatures: the activation one takes one `role: str` and answers `holds` /
  `does_not_hold` / `unknown`, the bounds one takes a sequence of roles and answers
  `holds_role` / `does_not_hold_role` / `unknown`. Imported into the package root under one
  name, the second would have shadowed the first silently and nothing would have
  complained. Both are exported from the root as `ActivationAttestorRoleResolver` and
  `BoundAttestorRoleResolver`, matching the TypeScript root. Inside
  `agent_passport.v2.activation` and `agent_passport.v2.bounds` the bare name is
  unchanged.

### Experimental (proposed, not specified)

Seven opt-in modules and one new module port, none of which is required by
draft-pidlisnyi-aps-03. **Implemented does not mean specified.** Each module says so in its
own docstring, every new record type carries a `proposed:` namespace rather than `aps:`,
and every reason code is module-local. These names are a proposal for the schema owner to
rule on or replace, not minted vocabulary. Nothing here is a conformance claim about
draft-03, and nothing here claims that any legal doctrine applies to AI agents.

- **`agent_passport.v2.lifecycle_state`, the lifecycle state vocabulary. PROPOSED and
  OPT-IN.** Python parity of the TypeScript SDK's `src/v2/lifecycle-state/`, name for name
  with snake_case adapted to Python convention. A second verdict vocabulary, reported
  alongside chain verification and never merged into it. Nothing here is required by
  draft-pidlisnyi-aps-03, whose section 3.3 says verbatim: "Verification returns one of
  valid, invalid, indeterminate, or unsupported with a stable failure code." That
  enumeration is closed and this change does not touch it. `AuthorityValidationResult` and
  everything `verify_authority_delegation_chain` and `verify_authority_delegation` return
  are exactly what they were, and a caller that does not import the new module sees no
  change at all.

  Concept source: the aeoess/agent-authority-lifecycle concept document, invariant L8
  (suspension is not revocation) and invariant candidates BROAD-L7, CAND-04 and CAND-05.
  Each is proposed, with no published specification text behind it, and every exported
  symbol says so in its docstring.

  New public surface, all re-exported from the package root: `LIFECYCLE_VERDICTS` (the six
  artifact verdicts `valid`, `invalid`, `not_established`, `not_yet_effective`,
  `suspended`, `restricted`), `BOUNDARY_OUTCOMES` (the separate subject: what an
  enforcement point decides about one action at one authorization boundary),
  `ESTABLISHMENT_GAPS` (`source`, `freshness`, `coverage`, at least one of which a
  `not_established` verdict must name), `ESTABLISHED_NEGATIVE_SHAPES` with
  `resolve_established_negative()` (the split between the two uses of "not established":
  the evidential sense keeps the name, an established negative resolves to
  `not_yet_effective` or to a denial at a boundary and never to `not_established`),
  `LifecycleStateResult`, `OutstandingCause`, `EstablishedNegativeResolution`,
  `CompositeAuthorityResult`, `LifecycleStateError`, `lifecycle_state()`,
  `not_established()`, the four vocabulary predicates, and
  `map_authority_validation_to_lifecycle()`, the opt-in read-only view of an existing
  `AuthorityValidationResult` in the new vocabulary.

  `LifecycleStateResult` deliberately carries no `valid` property.
  `AuthorityValidationResult` has one and it is correct there, but here `not_established`
  is not a boolean's false branch and a truthiness shortcut invites exactly the collapse
  the vocabulary exists to prevent.

  One reading in the mapping is worth naming: a result whose only failure is
  `NOT_YET_VALID` stays `invalid` by default, because the concept document has not decided
  whether a waiting grant is invalid or not yet effective, and a base module several other
  surfaces build on should not embed a contested reading as a default.
  `not_yet_valid_as_not_yet_effective=True` takes CAND-04's reading, under which such a
  grant is `not_yet_effective`.

  Cross-language parity: `conformance/lifecycle-state/v0/vectors.json`, 38 hand-specified
  cases, is vendored byte for byte from the TypeScript SDK where it is authored, with its
  provenance and SHA-256 recorded beside it. Both repositories pin that digest inside their
  own test, so a one-sided edit fails on the side that was edited. Tests live at
  `tests/test_lifecycle_state.py`, and both ports run the same 47 assertions.

- **`agent_passport.v2.activation`, activation conditions and condition attestation.
  PROPOSED and OPT-IN.** Python parity of the TypeScript SDK's `src/v2/activation/`, name for
  name with snake_case adapted to Python convention. A grant can be validly issued and still
  wait on a date or a recorded event. This module decides whether such a condition is
  established for one action at one instant, and reports the answer alongside a chain result
  rather than inside it.

  Nothing here is required by draft-pidlisnyi-aps-03. The published text states no
  activation-condition rule, no attestor role and no attestation-acceptance rule: a
  case-insensitive search of it for `activation`, `attestor` and `contingen` returns nothing.
  Its section 3.2 also says verbatim: "authority contains exactly seven required facets:
  scope, spend, depth, time, reputation, values, and reversibility. A missing facet is
  invalid rather than an implicit unconstrained value." That closes the authority vector, so
  an activation condition can never be a facet, and this module models it as a SEPARATE
  artifact referencing a `delegation_id`. `AuthorityValidationResult` and everything
  `verify_authority_delegation_chain` returns are unchanged, and a caller that does not import
  the new module sees no change at all.

  Concept source: the aeoess/agent-authority-lifecycle concept document, which carries
  "Activation condition" as proposed with no case testing it, and its invariant candidates
  CAND-04 (activation is established, not yet effective, or not established), CAND-13
  (replacement authority may be pre-committed at issuance) and BROAD-L7. All proposed, with
  no published specification text behind them, and every exported symbol says so in its
  docstring.

  New public surface:

  - `verify_activation(...)`, returning `valid`, `not_yet_effective` or `not_established` in
    the `agent_passport.v2.lifecycle_state` vocabulary, and NEVER `invalid`. An unmet
    activation condition does not make a grant invalid, and whether the grant is valid at all
    is chain verification's answer rather than this module's.
  - The split the module exists for. `not_yet_effective` is an established negative: an
    accepted record says the condition had not occurred, or puts its first occurrence after
    the action, and the remedy is to wait. `not_established` is ignorance, names which of
    `source` and `coverage` was missing, and its remedy is a better source. A rejected
    attestation is not evidence in either direction, so a record from a source the model does
    not accept leaves the condition unestablished rather than unmet.
  - No retroactive activation, keyed on the CONDITION's own instant rather than on the instant
    someone wrote the record. A record putting the first occurrence after the action leaves
    that action `not_yet_effective`, and the same record establishes the condition for any
    later action.
  - `compose_activation(chain, activation, mapping=None)`, which returns the chain result
    untouched and asks activation only when the chain is valid. That ordering keeps invariant
    L1 intact for CAND-13's pre-committed replacement grant: a revoked pre-committing
    instrument leaves the replacement's chain invalid, and no activation evidence can make it
    exercisable.
  - Two condition kinds. A `date` condition needs no evidence at all, so an unreached date is
    always a known negative. A `recorded_event` condition names `required_attestor_roles`,
    which are ROLES and never principals.
  - `AttestorRoleResolver`, a caller-supplied callable returning `holds`, `does_not_hold` or
    `unknown`. Exported from the package root as `ActivationAttestorRoleResolver`; see
    Naming above. Three values, not a boolean: "this registry does not know" is a distinct answer
    from "this party does not hold that role", and collapsing the first into the second turns
    ignorance into a denial. Role standing is resolved OUTSIDE the record, always. An
    attestation's `attestor_role` is the attestor's claim about itself, and the module checks
    that claim against the resolver rather than believing it.
  - `validate_activation_condition`, the canonical-bytes helpers
    (`activation_attestation_body`, `activation_attestation_signature_input`,
    `compute_activation_attestation_id`, `activation_condition_signature_input`), three
    distinct domain tags that each carry `PROPOSED` so nothing signed under them can be
    replayed as a specified record, and `ActivationError` for shape rules broken at the call
    site.

  THREE PARAMETERS ARE DELIBERATELY UNDEFAULTED, because the concept text has not decided
  them and a default in an SDK is a ruling made by whoever wrote the SDK: `instant_basis`,
  `threshold`, and role standing. Vector `AC-14` is the pair that proves the first is load
  bearing: one record, one action instant, and opposite verdicts under the two readings.

  `conformance/activation/v0/vectors.json` is vendored byte for byte from the TypeScript SDK,
  where it is authored, with its provenance and SHA-256 recorded beside it. Both repositories
  pin that digest inside their own test, so a one-sided edit fails on the side that was
  edited. Both ports run the same 12 condition-shape cases, 34 verify cases and 7 composition
  cases. Byte parity is checked directly as well: every attestation in the shared vectors was
  signed by the TypeScript module over its own domain-tagged RFC 8785 preimage, and this
  port's tests verify each of those signatures and recompute each content-bound identifier.

- **`agent_passport.v2.bounds`, non-time bounds on a grant. PROPOSED and OPT-IN.**
  Python parity of the TypeScript SDK's `src/v2/bounds/`, name for name with snake_case
  adapted to Python convention. Purpose, use-count and budget bounds, and the state "this
  bound has been reached". Nothing here is required by draft-pidlisnyi-aps-03 and nothing
  existing changed. Two of that document's sentences constrain the whole module. Section
  3.2, verbatim: "authority contains exactly seven required facets: scope, spend, depth,
  time, reputation, values, and reversibility.  A missing facet is invalid rather than an
  implicit unconstrained value." The facet set is closed, so a purpose bound or a use-count
  bound cannot live inside a signed authority delegation, and this module declares a
  separate artifact that references a delegation by its content address. Section 3.3,
  verbatim: "Verification returns one of valid, invalid, indeterminate, or unsupported with
  a stable failure code." That set is closed too and this change does not touch it: a bound
  evaluation is reported alongside a chain result, in the vocabulary
  `agent_passport.v2.lifecycle_state` owns. A caller that does not import the new module
  sees no change at all.

  draft-03 has zero occurrences of `exhaust` and zero of `use_count`. It uses "single-use"
  only of an approval in section 4.3, never of a grant. The concept source is the
  aeoess/agent-authority-lifecycle concept document: invariant L10 (expiry is not
  revocation), whose "Expiry or exhaustion" concept entry names a use count, a budget and a
  purpose as bounds whose being reached ends authority, and invariant candidates CAND-01 (an
  external event is authority-changing only when established) and CAND-02 (later evidence
  does not rewrite earlier evidence). All three are proposed, with no published
  specification text behind them, and every exported symbol says so in its docstring.

  New public surface, all re-exported from the package root:

  - `AuthorityBound`, a bound declared on one delegation: a kind, a value, and the
    fulfilment-attestor ROLES who may say it was reached. Roles rather than principals,
    because whoever may attest that a compressor was installed is whoever holds the role
    now, not whoever held it when the grant was signed. The module does not authenticate
    the bound declaration itself and says so: that is the caller's step, by whatever means
    its authority model provides.
  - `issue_authority_bound_fulfilment`, a signed attestation that a purpose bound was
    reached. Modelled on what section 3.5.1 requires of a revocation record, which is the
    nearest published shape for "a party with standing recorded that an authority
    artifact's state changed".
  - `assess_fulfilment`, which assesses ONE record. Standing is asked BEFORE authenticity,
    and each produces its own reason code, because "authenticated by somebody who may not
    say this" and "not authenticated at all" are different failures. A record from a party
    with standing saying the purpose was NOT met is the one rejection that carries no
    missing limbs: the verifier reached a conclusion, so there is no gap to name.
  - `evaluate_bound`, which answers `not_reached`, `exhausted` or `not_established` at an
    instant, alongside the same conclusion in the lifecycle vocabulary and an `ending` field
    that is `exhaustion` or `None` and never `expiry` or `revocation`. An unauthenticated
    fulfilment claim gives `not_established`, never `exhausted` and never `not_reached`. An
    exhaustion that was established is not downgraded by a later claim nobody could
    authenticate, and the verdict does not depend on the order the records arrive in.
  - `issue_authority_exhaustion` and `verify_authority_exhaustion`, the OPTIONAL signed
    exhaustion record, shaped like the section 3.5.1 revocation record so the two endings
    are comparable evidence. It attests the enforcement boundary's own finding and not the
    state of the world, on the model section 5.3.3 uses for an action result, verbatim: "An
    action-result record attests to what the enforcement boundary observed after dispatch.
    External occurrence or settlement requires separately resolved evidence." Issuance
    REFUSES for any state other than `exhausted`, with no override.
  - `is_purpose_permitted` and `purpose_category`, the Python port of the TypeScript SDK's
    long-standing functions of the same name, which that SDK now also re-exports from its
    own bounds module. This SDK had no port of either, and putting the same primitive at
    two unrelated paths in the two languages would become a cross-language annoyance the
    first time a vector referenced it. Purpose membership is not purpose exhaustion: it
    answers the same for the second purchase as for the first, which is why it can never
    decide exhaustion.
  - The `budget` kind delegates to `InMemoryAuthorityBudgetLedger` and never reimplements
    it. It reads the `{"committed", "reserved"}` shape `counter()` already returns.
    draft-03 section 3.4 already states the rule, verbatim: "Signatures establish static
    limits; they do not establish the current cumulative total."

  Cross-language parity: `conformance/authority-bounds/v0/vectors.json`, 53 cases, is the
  shared fixture, authored in the TypeScript SDK and vendored here byte for byte. Both
  repositories pin the file's SHA-256 inside their own test, so a one-sided edit fails on
  the side that was edited. Every verdict, reason code and refusal code in it is hand
  specified, and the signature and identifier byte values are there so the two ports can be
  shown to emit the same characters. Tests live at `tests/test_bounds.py`.

- **`agent_passport.v2.capability_binding`, capability pins and identifier binding.
  PROPOSED and OPT-IN.** Python parity of the TypeScript SDK's
  `src/v2/capability-binding/`, name for name with snake_case adapted to Python
  convention. Whether an action through a named tool is established under a grant that pins
  that tool, and whether an authority path that depends on an off-chain identifier still
  depends on the same party. Nothing here is required by draft-pidlisnyi-aps-03, which
  defines no pin syntax and states no rule pinning a tool to an implementation digest or a
  schema. Its nearest text is the section 4.1 action reference, verbatim: "target is the
  exact resource, tool, or endpoint against which the action will be dispatched; a profile
  MUST define its target string construction." A target carries no digest, so it cannot
  tell two revisions of one tool behind one endpoint apart. Proposed -04 excludes
  capability binding by name.

  `AuthorityValidationResult` is unchanged, `verify_authority_delegation_chain` returns
  exactly what it returned, and the authority vector gains no eighth facet (section 3.2
  closes it at seven and makes a missing facet invalid). Every result here is a boundary
  outcome from the lifecycle state vocabulary, reported alongside a chain result and never
  merged into it. Nothing in this module makes any delegation invalid. A caller that does
  not import it sees exactly today's behaviour.

  The concept source is the aeoess/agent-authority-lifecycle concept document, invariant
  candidate CAND-07 as rewritten, whose statement is a verdict rule: where nothing pins a
  referent, the verdict records that referent continuity was not established rather than
  admitting silently, and where something pins it and the pin does not match, the action is
  denied with a mismatch reason rather than reported as not established. Also the
  `AUTHORITY-LIFECYCLE.md` concepts "Action or capability binding", "Target binding" and
  "Authority path and dependency". All proposed, with no published specification text
  behind them, and every exported symbol says so in its doc comment.

  New public surface: `evaluate_capability_binding`, `evaluate_identifier_continuity`,
  `observe_tool_attestation`, `capability_implementation_digest`,
  `capability_metadata_digest`, `parse_capability_pin_from_scope_grants`,
  `capability_pin_scope_grants`, `capability_pin_is_empty`, `tool_scope_grant`,
  `implementation_pin_prefix`, `metadata_pin_prefix`, `identifier_record_signed_bytes`,
  `identifier_dependency_scope_grant`, `identifier_controller_pin_scope_grant`,
  `parse_identifier_controller_pins`, `referent_binding_result`,
  `identifier_continuity_result`, `project_boundary_outcome_to_candidate_v0`, the
  `CapabilityPin`, `ReferentBindingResult`, `IdentifierContinuityResult` and
  `ToolAttestationObservation` dataclasses, `CapabilityBindingError`, and the two
  reason-code tuples.

  `ReferentBindingResult` carries no `valid` property, on the same reasoning as
  `LifecycleStateResult`: `not_established` is not a boolean's false branch.

  `capability_metadata_digest` is over `domain || 0x00 || JCS(metadata)` with a REQUIRED
  domain and no default. It uses `canonicalize_jcs`, which keeps `None` members, not the
  legacy `canonicalize`, which strips them. The two are not interchangeable for this
  preimage.

  `conformance/capability-binding/v0/vectors.json` is a byte-for-byte copy of the
  TypeScript SDK's file, which is where it is authored, with its SHA-256 pinned in both
  repositories' own tests. 18 capability cases, 15 identifier cases and the digest,
  scope-grant and canonical-byte known answers. The identifier records are stored unsigned
  and signed by each runner over its own canonical bytes, so a canonical-byte divergence
  shows up as a failed signature check rather than as two runners agreeing on a blob
  neither produced. Tests live at `tests/test_capability_binding.py`.

- **`agent_passport.v2.status_coverage`, multiple trusted status sources with freshness
  bounds. PROPOSED, EXPERIMENTAL and OPT-IN.** Python parity of the TypeScript SDK's
  `src/v2/status-coverage/`, name for name with snake_case adapted to Python convention.
  Decides what one authorization boundary can establish about one `authority_ref` from a SET
  of status answers, each measured against the freshness bound declared for its own source.
  Conflict between accepted sources, or staleness past a declared bound, gives not
  established. An offline verifier holding a snapshot inside a bound it declared in advance
  may admit, and the record names the snapshot and the age it admitted at.

  Nothing here is required by draft-pidlisnyi-aps-03. Section 3.3 rules one revocation
  result per chain member and closes verification at, verbatim: "Verification returns one of
  valid, invalid, indeterminate, or unsupported with a stable failure code." It says nothing
  about two sources answering about the same member, nothing about a per-source freshness
  bound, nothing about coverage over a declared source set, and nothing about an offline
  admission on a snapshot. `AuthorityValidationResult` and everything
  `verify_authority_delegation_chain` returns are exactly what they were. This decision is
  reported alongside a chain result, never merged into it, and a caller that does not import
  the new module sees no change at all.

  Concept source: the aeoess/agent-authority-lifecycle concept document, invariant L7
  (unknown revocation state is not active), which is the published-text half, and invariant
  candidate BROAD-L7, all three limbs, which broadens L7 to any current lifecycle state
  claim. BROAD-L7 is proposed, and every exported symbol says so in its docstring.

  New public surface: `decide_multi_source_status`, `StatusTrustPolicy`,
  `RequiredSourceSet`, `DeclaredStatusSource`, `SnapshotSource`, `StaleAnswerPolicy`,
  `StatusAnswerInput`, `StatusSourceLine`, `StatusConflict`, `StatusCoverage`,
  `AdmittedSnapshot`, `MultiSourceStatusBasis`, `MultiSourceStatusDecision`,
  `StatusCoverageError`, and the vocabulary tuples `STATUS_ANSWERS`,
  `DETERMINATE_STATUS_ANSWERS`, `STATUS_USE_BASES`, `STATUS_COVERAGE_REASON_CODES`,
  `SILENCE_POLICIES`, `CONFLICT_POLICIES`, `VERIFIER_MODES` and `COVERAGE_DENOMINATORS`.

  `conflict_policy`, `stale_policy` and `RequiredSourceSet.silence_is` are required with no
  defaults. That is unusual for an SDK and it is deliberate: each has two defensible
  readings of the proposed text, the readings give opposite verdicts on the
  deployment-relevant case, and a default would be this SDK making a specification decision
  in code.

  `StatusCoverage` reports coverage over a DECLARED required-source set. It is NOT a
  completeness claim. Invariant L12 is open, and a `complete=True` block must not be read as
  a statement that the declared set was every source that mattered.

  Cross-language parity: `conformance/status-coverage/v0/vectors.json`, 24 hand-specified
  decision cases and 16 refusal cases, is a byte-identical copy of the TypeScript SDK's
  authoring file. Both repositories pin its SHA-256 inside their own test, so a one-sided
  edit fails on the side that was edited. Tests live at `tests/test_status_coverage.py`.

- **`agent_passport.v2.authority_state`, authority state markers, write fencing, and
  revocation withdrawal. PROPOSED and OPT-IN.** Python parity of the TypeScript SDK's
  `src/v2/authority-state/`, name for name with snake_case adapted to Python convention.
  Three surfaces the authority-lifecycle work needs and draft-pidlisnyi-aps-03 does not
  contain. The published text has no occurrence of `epoch`, `fencing`, `snapshot`, `replica`
  or `restore`, and defines no record for withdrawing a revocation. What draft-03 does fix
  stays fixed: section 3.5, "Revocation is irreversible", and section 3.3's four-value
  result. `AuthorityValidationResult`, the revocation store, the chain verifier's options and
  `create_authority_revocation_resolver` are unchanged, no store gains a removal method, and
  a caller that does not import the new module sees no change at all.

  Concept source: the aeoess/agent-authority-lifecycle concept document: the `Authority
  epoch` concept, invariants L3, L7 and L11, the `Authority rollback` open question, and
  invariant candidates CAND-08 (no silent restoration from rollback or stale state) and
  CAND-02 (later evidence does not rewrite earlier evidence). The open question is open, the
  candidates are proposed, and every exported symbol says so in its docstring.

  New public surface, all re-exported from the package root:

  - `StateMarker` and `state_marker()`, an opaque comparable supplied by the caller: a
    canonical unsigned decimal value as a string, and a scope of `global`, `per_delegation`,
    `per_principal` or `per_store`. Nothing is signed and nothing is a wire field. The
    proposed text says an authority epoch is "where a system uses generations" and stops, so
    this SDK defines only the comparison.
  - `compare_state_marker()` and `advance_high_water_mark()`. Equal is `forward`, behind is
    `regressed`, and a first read or a cross-scope comparison is `unplaceable`, which is
    deliberately not a verdict. The mark only ever moves forward.
  - `RetainedAuthorityState` and `resolve_under_retained_state()`. The retained record set
    and the high-water mark are two inputs, not one "epoch", because a verifier that kept the
    epoch-N revocation records and one that kept only the number give different answers about
    the same restored view. A retained record set answers `revoked` or `unknown` and never
    `active`.
  - `create_monotonic_revocation_resolver()`, which composes a presented view, a mark and a
    retained set into the one-argument resolver `verify_authority_delegation_chain` already
    takes. `on_unplaceable` is required with no default, because choosing between reading a
    first-contact view and refusing it is a question the concept source records as undecided.
  - `FencedAuthorityStateLog`, the fencing gate on an authority-state write. A token that
    went backwards is refused, an equal token is accepted and idempotent, and a refused write
    changes neither the published payload nor the highest token.
  - `RevocationWithdrawalV0`, `evaluate_revocation_withdrawal()`,
    `corrected_revocation_view()` and the injected withdrawal standing resolver. A withdrawal
    references a revocation and never removes it: no path in the module deletes a revocation
    from a store, and the chain verdict after an accepted withdrawal is byte for byte what it
    was. Standing is resolved outside the record, and a standing question the resolver could
    not answer is reported as not established rather than as a denial.
  - `authority_state_report()` and `report_authority_state()`, which carry a chain result, a
    lifecycle verdict, the monotonicity finding and any correction records together without
    any of them rewriting another.

  `conformance/authority-state/v0/vectors.json` is vendored byte for byte from the
  TypeScript SDK, which authors it, and holds 49 hand-specified cases. Both repositories pin
  the file's SHA-256 inside their own test, so the two copies can be shown identical without
  either importing the other. `conformance/authority-state/v0/PROVENANCE.md` records the
  pin.

- **`agent_passport.v2.suspension`, suspension and restriction as a SET OF CAUSES.
  PROPOSED and OPT-IN.** Python parity of the TypeScript SDK's `src/v2/suspension/`, name
  for name with snake_case adapted to Python convention. Nothing here is required by
  draft-pidlisnyi-aps-03. The published draft states no suspension rule, no restriction
  rule, no release rule and no lifecycle-standing rule: a case-insensitive search of its
  plain text returns zero occurrences of `suspend` and `suspension`, and the only status
  answer the protocol has is the revocation resolver's closed set `active`, `revoked`,
  `unknown`. There is nowhere in that type to put one cause, let alone three. Section 3.2
  closes the authority vector at seven facets and calls a missing facet invalid, so no
  cause can ride inside a signed `AuthorityDelegationV1` either. `AuthorityValidationResult`
  and everything `verify_authority_delegation_chain` and `verify_authority_delegation`
  return are exactly what they were, and a caller that does not import the new module sees
  no change at all.

  The concept source is the aeoess/agent-authority-lifecycle concept document: invariant L8
  (suspension is not revocation, which says nothing about ARITY, so an implementation
  holding exactly one suspension at a time conforms to every word of it and is still wrong)
  and invariant candidate CAND-05 (suspension and restriction causes compose), with the
  `OPEN-QUESTIONS.md` entry "Release from suspension" as the paragraph that names the gap:
  lifting one suspension should not clear another or bypass a revocation that happened
  while the agent was suspended, causes probably need to compose with each released
  separately, and none of it is specified. CAND-05 states that composition is forced by the
  corpus and externally unsourced. Every exported symbol says so in its docstring.

  New public surface, all re-exported from the package root:

  - `SuspensionCause`, a lifecycle cause as a SEPARATE SIGNED ARTIFACT referencing a
    `delegation_id`, carrying its `kind` (`suspension` or `restriction`, the two invariant
    L8 separates), who imposed it, when, and a stable reason code.
  - `SuspensionRelease`, a record naming every cause it claims to clear. One release may
    clear several causes, which CAND-05 explicitly does not forbid. What is forbidden is
    releasing cause A having the side effect of clearing cause B, so each named cause is
    decided independently and a record with standing over two of three clears exactly those
    two. A release record is not a list of assertions a verifier accepts wholesale.
  - `evaluate_pause_state(...)`, returning a `LifecycleStateResult` whose `outstanding`
    member is the remaining cause set. NEVER A COUNT AND NEVER A BOOLEAN: that member being
    a tuple is the whole of CAND-05 in one field.
  - `explain_pause_state(...)`, the same computation with the per-record and per-cause
    audit trail, for a caller that has to record why each record did or did not move the
    answer.
  - `compose_chain_and_pause(chain, pause)`, the rule that A RELEASE NEVER CLEARS A
    REVOCATION THAT HAPPENED MEANWHILE. When the chain result is anything other than
    `valid` it is returned unchanged and the pause state is not reported; draft-03 section
    3.5 says verbatim "Revocation is irreversible" and a release record is a later record
    about the causes, not about the chain.
  - `SUSPENSION_CAUSE_TYPE`, `SUSPENSION_RELEASE_TYPE`, `PAUSE_KINDS`, `RELEASE_STANDINGS`,
    `SUSPENSION_REASON_CODES`, `suspension_record_preimage`, `SuspensionCauseError` and the
    disposition types.
  - `suspension_cause_from_mapping()` and `suspension_release_from_mapping()`, the one
    shape difference from the TypeScript port. The TypeScript records are plain objects
    with an index signature and the Python ones are frozen dataclasses carrying an `extra`
    mapping, so Python needs an explicit step from a parsed record to a typed one. The
    signed preimage is identical either way, which the shared vectors check.

  Three design positions worth naming, each of them a reading rather than a rule:

  - **Standing is resolved outside the record, always.** `resolve_release_standing` is a
    caller-supplied callable and the module never reads standing from the artifact
    asserting it. A cause may carry an advisory `release_authority`, and the evaluator does
    not consult it; a negative-control test sets that member to the releasing party and
    asserts the release is still ineffective when the resolver says `no_standing`. Standing
    is also not authorship: CAND-05 says a source may hold standing over a cause it did not
    impose, and an implementer who reads "standing over that cause" as "the source that
    imposed it" gets the superior-authority case wrong.
  - **An unverified claim does not become a lifecycle state.** A cause record whose
    signature does not verify, or whose verification method is not bound to the imposer it
    names, holds nothing. Reporting `suspended` on it would convert an unauthenticated
    assertion into a pause the artifact never carried.
  - **A standing answer of `unknown` gives `not_established`, not `suspended`.** Failing to
    establish that a cause was released is not establishing that it still holds. The other
    reading is available and the proposed text settles neither.

  Three things this module deliberately does not decide, all recorded rather than papered
  over: no precedence order among causes, because CAND-05 defines none and says so; what
  wins in the reverse ordering, a revoked chain with causes still outstanding, where
  `compose_chain_and_pause` reports the chain as a choice of what to report first rather
  than a claim that the causes stopped mattering; and where standing comes from, which no
  published or proposed text answers and which the parity fixture supplies as a fixture
  object.

  Cross-language parity: `conformance/suspension-causes/v0/vectors.json`, 29 evaluation
  cases, 6 composition cases and 6 malformed-input cases, is vendored byte for byte from
  the TypeScript SDK where it is authored, with its provenance and SHA-256 recorded beside
  it. Both repositories pin that digest inside their own test, so a one-sided edit fails on
  the side that was edited. Tests live at `tests/test_suspension.py`, and both ports run
  the same 41 vectors under the same 56 test cases.

- **`agent_passport.tool_integrity`, the tool registry-entry layer. EXPERIMENTAL.** An
  attestor signs that a named tool's implementation bytes are the ones it approved, and a
  verifier later checks that the tool reachable now still hashes to the same value. Ported
  from the TypeScript SDK's `src/core/tool-integrity.ts` at byte parity, including the
  optional `verified_at` override for deterministic fixtures. The Python SDK had no
  tool-integrity surface at all before this, and the capability-binding module above needs
  an attested implementation digest to compare a pin against.

  `create_tool_registry_entry` and `verify_tool_integrity`, with the `ToolRegistryEntry`,
  `ToolRequirements`, `AgentCapabilities` and `ToolIntegrityResult` dataclasses.
  `ToolRegistryEntry` keeps the TypeScript SDK's camelCase field names verbatim, because
  those names are signed: the attestor signature is taken over the canonical JSON of
  `{toolName, implementationHash, attestorId, verifiedAt}`, and renaming any of them would
  produce bytes neither SDK could check.

  draft-pidlisnyi-aps-03 defines no tool registry entry and no tool-integrity check, so
  treat these names as subject to change. NOT PORTED, and stated so no caller assumes
  parity: the TypeScript SDK's file also carries a signed tool manifest layer
  (`createToolManifest`, `verifyToolManifest`, `reviseToolManifest`,
  `reapproveToolManifest`) and a namespace-claim layer (`createNamespaceClaim`,
  `verifyNamespaceClaim`), with publisher identity, `did:web` trust-root resolution and
  metadata-change re-approval. Those are a larger job with their own resolution behaviour,
  and a partial port would be the behavioural drift `AGENTS.md` calls a bug.

### Known gaps in this release

- `agent_passport.v2.activation` (17 errors) and `agent_passport.v2.chain_selection` (11)
  do not pass `mypy --strict`. The other six new modules do. `AGENTS.md` names
  `mypy --strict` as a standard, `pyproject.toml` does not configure mypy, and the tests
  workflow runs `pytest` and nothing else, so the standard is documentation rather than a
  gate. Both counts are identical on the modules' own source branches: the errors are
  inherited, not introduced by this release.

### Where this SDK is deliberately not at parity with the TypeScript SDK

- The tool **manifest** and **namespace-claim** layer is not ported. It is roughly 500
  lines including publisher identity, `did:web` trust-root resolution and metadata-change
  re-approval, and a partial port would be behavioural drift. Stated in
  `agent_passport/tool_integrity.py`'s module docstring. Nothing in the capability-binding
  decision surface needs it: all 21 of that cluster's conformance vectors pass in both SDKs
  without it.
- The single-answer freshness surface below the multi-source module is still absent. There
  is no `FreshnessPolicy`, no `decide_freshness` and no signed revocation-observation
  record in Python. Parity with TypeScript is at the multi-source layer, not the
  single-answer layer, and anything needing a **signed** observation record still has no
  Python path.

## 4.1.0 (2026-09-22)

### New

- **`agent_passport.v2.authority_revocation`**: Python parity of the draft-03 section 3.5.1
  DIRECT revocation of an `AuthorityDelegationV1` (`aps:authority-revocation:v1`), ported
  from the TypeScript SDK's `src/v2/authority-revocation/`. The closed schema; the three
  frozen domain tags, each byte exact with its trailing NUL; issuance under a
  caller-supplied `now` and `nonce`, with no clock and no random source anywhere in it;
  verification with issuer-bound historical key resolution at the record's own `revoked_at`;
  the first-wins store; `record_authority_revocation()`, the verifying mutation path that is
  the one supported way a record enters a store; and the fail-closed
  active / revoked / unknown resolver the Python authority delegation chain verifier already
  takes. Until now a Python consumer could verify a delegation chain but had no way to
  produce or check the record that revokes one.
- The wire format is checked against the TypeScript SDK's own committed vector, vendored byte
  for byte as `tests/cross_impl/authority-revocation-v1-vectors.json` with its provenance and
  SHA-256 recorded beside it. From the vector's seeds and inputs alone, Python issuance
  reproduces the valid record byte for byte under JCS, all three preimages hex for hex, and
  `revocation_id`, `cascade_transaction_id` and `signature`; Python verification returns the
  recorded state and first failure code for each of the nine negative cases. No Node runs and
  nothing calls into the TypeScript SDK.
- **Scope**: the direct revocation path only. No cascade-derived record for a descendant of a
  revoked delegation (0B) and no cascade-completion evidence (0C). Enforcement against
  descendants comes from chain verification, which already rejects a chain carrying a revoked
  ancestor, not from a derived record. Section 3.5.1 makes completion depend on a
  descendant's revocation being persistent, and no store interface here establishes
  persistence.
- **`verify_receipt_with_decision_v1`** (`src/agent_passport/receipt_core/composite.py`): the
  section 5.6 composite check of a receipt together with the decision it references. Parity
  with the TypeScript reference `verifyReceiptWithDecisionV1`: same stage order and
  short-circuit, same per-axis result members, same error code strings, same status
  dominance. Until now the Python SDK had no counterpart to it, so a Python consumer holding
  a receipt and a decision had no way to establish that the two belonged together.
- **`verify_receipt_predecessor_v1`** (`src/agent_passport/receipt_core/predecessor.py`): the
  section 5.3.3 prev binding for an action-result record, against the policy-decision record
  it names. The predecessor's `receipt_id` is RECOMPUTED from its body, never read from the
  claimed field, which sits outside its own preimage (lines 1003-1009). The predecessor's own
  signatures are not verified here; callers verify the predecessor separately.
- The predecessor axis of the composite is **opt-in verifier hardening, off by default**.
  draft-pidlisnyi-aps-03 section 5.3.3 lines 1104-1105 STATES the prev relation and section
  5.6 line 1219 lists prev validation among a verifier's checks, neither with a BCP 14
  keyword, so neither statement requires a verifier to make the comparison. With the
  `predecessor` argument not passed, `predecessor_bound` is `not_checked` and every other
  field of the composite result is what it would be without the axis. Passed as `None`, the
  caller asked for a binding it could not supply the record for: the axis is
  `not_established`, the composite is `indeterminate`, and `predecessor_not_supplied` is in
  the errors.
- `tests/cross_impl/receipt-decision-composite-vectors.json` and its generator: 126 cases
  built from the pinned action-result-binding conformance chain, each carrying the TypeScript
  reference's own result object, replayed field for field against this implementation.

Both entry points are reachable under `agent_passport.receipt_core`, alongside the existing
ReceiptV1 surface, and not from the package root. The 4.0.0 reachability note below says
"there is no composite verifier here, so the decision-binding check exists in TypeScript
alone". That was true of 4.0.0 and is superseded by this section.

## 4.0.0 (2026-09-20)

Reconciles three surfaces against draft-pidlisnyi-aps-03: action references,
AuthorityDelegationV1 and ReceiptV1. Major, because previously accepted inputs can now
return `invalid`, `unsupported` or `indeterminate`, so a caller that branches on
verification state can observe different behaviour without changing its own code. This is
not a claim of complete draft-03 implementation, and it does not close the surface gap with
the TypeScript SDK. See the reachability section below.

### New

- **`compute_action_ref_v2`, `compute_payload_ref_v1` and the other entry points in `src/agent_passport/v2/action_reference/v2.py`** (profile `aps-action-ref-v2`): the draft-pidlisnyi-aps-03 section 4.1 native action reference. The existing `compute_action_ref` stays the pre-draft compatibility digest over a different preimage and is not relabelled as either draft-03 construction.
- **`compute_external_action_ref_v1`** (`src/agent_passport/external_action_ref.py`, label `action-ref-v1-jcs-sha256`): the section 4.2 external correlation form.
- **`verify_authority_delegation_chain`, `issue_authority_delegation`, `issue_sub_authority_delegation` and the rest of `src/agent_passport/v2/authority_delegation/`**: AuthorityDelegationV1, the draft-pidlisnyi-aps-03 section 3 delegated authority record, with chain verification, issuance that checks the parent before signing a child, strict wire parsing and an in-memory spend ledger. Distinct from the legacy delegation functions, which are unchanged.
- `verify_receipt_v1_serialized`, which rejects duplicate object members. `json.loads`
  followed by `verify_receipt_v1` cannot detect them, because by then the later member has
  already overwritten the earlier one.

### Corrected

- The 2.8.0 entry below described `compute_action_ref` as the native APS `action_ref` of draft-pidlisnyi-aps-03 section 4.1. That was wrong: `compute_action_ref` is a pre-draft-03 compatibility digest, unchanged by this release, and must not be presented as an `action_ref` or as `action-ref-v1-jcs-sha256`.

### Breaking

- Receipt verification applies the section 5.3 stage rules. `verify_receipt_v1` and
  `verify_receipt_v1_serialized` return `invalid` for a record that breaks its own stage and
  `unsupported` for a `receipt_type` outside section 5.3.
- `delegation_ref` must be `sha256:` followed by 64 lowercase hex. A bare digest, accepted
  before by both the envelope validator and the issuer, is refused.
- Only required signatures decide the aggregate receipt state. A non-required signature
  appended by a third party can no longer flip a conforming receipt. Because signatures sit
  outside the `receipt_id` preimage, such an append does not change `receipt_id`. A
  malformed signature descriptor still makes the envelope invalid.
- Key resolution is reported on its own axis, with unsupported scheme as `unsupported` and
  not found, ambiguous, malformed key material and unreachable resolution as distinct
  `indeterminate` outcomes. Malformed key material no longer falls through to
  `signature_invalid`.
- The serialized verifier's own nesting-depth and wire-size ceilings return `indeterminate`
  with the code `RESOURCE_LIMIT` rather than `invalid` with `parse_error`. Malformed input
  stays `invalid` with `parse_error`, and an unusable limit argument remains an argument
  error.
- An artifact under another envelope profile is `unsupported`.
- A receipt string containing a Unicode noncharacter is refused. Section 4.1 also rejects
  Unicode noncharacters, and an empty `scope_required` is refused unless applicable profile
  context permits it.
- Trust and revocation callbacks receive a copy of the record rather than the caller's own
  dict, so a callback cannot mutate what later steps inspect and cannot identity-compare
  against what it passed in.
- A reservation made again after cancellation is a fresh reservation and rechecks its
  limits. Container subclasses, inexact types, cycles and integers beyond binary64 range are
  `SCHEMA_INVALID` on the verifier and issuer paths, and the ledger rejects invalid
  reservation input with `CONFLICT`.

### Fixed

- Year 0000 is accepted and the timestamp check no longer depends on the platform's
  `strftime` zero-padding, which closes a silent divergence from the TypeScript SDK.
- The SDK's own recursive walks over receipt content, strict I-JSON validation,
  canonicalization, the snapshot copy and the depth walk, are iterative, so deep input no
  longer escapes as `RecursionError`. On interpreters whose JSON decoder still recurses,
  decoder recursion exhaustion is reported as `indeterminate` with `RESOURCE_LIMIT` rather
  than as malformed input. The decoder itself is not made iterative.

### Unchanged

Timestamp handling accepts second 60 only at 23:59 on the last calendar day of a month, and
no leap-second table is consulted. The new action-reference paths match the TypeScript
implementation byte for byte on the shared vectors.

### What a valid result does not establish

A structurally valid stage result does not bind `delegation_ref` to a supplied chain,
recompute `action_ref`, resolve `prev`, recompute `effect_ref`, or perform section 5.5
evidence resolution.

### Public reachability, and where this differs from the TypeScript SDK

`agent_passport.v2.authority_delegation` exports 36 names and the package root re-exports
21, including both issuers, the verifiers, the parser, the ledger and `compare_authority`.
The action-reference constructions are root-exported. The ReceiptV1 surface is not:
`verify_receipt_v1`, `verify_receipt_v1_serialized` and the stage validator are reachable
under `agent_passport.receipt_core` only. There is no composite verifier here, so the
decision-binding check exists in TypeScript alone.


## 3.0.1 (2026-09-04)

Documentation only. The README published with 3.0.0 still described the package as 2.11.0 and omitted the Rust SDK; the package page now states the current family. No code change.

## 3.0.0 (2026-09-04)

Security release. The full cross-SDK account, including the affected version
ranges and the severity assessment, is in the security advisory for this
release. [The verification boundary](https://github.com/aeoess/agent-passport-python/blob/main/docs/verification-boundary.md)
names the verification APIs that establish authority from caller-supplied trust,
and the trust input each takes.

Several exported verification functions returned a successful verification
result (`valid: true` or an equivalent) without establishing all of the trust,
linkage, context and temporal conditions the result implied. In the affected
paths the verification key came from the artifact itself, the claimed identity
was not bound to the key that signed, chained artifacts were not linked to the
artifacts they claimed to derive from, or an unreadable timestamp compared as
neither expired nor stale. A relying party that treated those results as
authorization could accept an artifact an attacker produced with keys the
attacker controls.

This release changes what the affected functions establish. Trust anchors and
the expected challenge are caller-supplied where the result claims authority;
the presentation domain is signed, and a caller that uses domain as a
relying-party boundary compares it through the expected-domain option.
Identities are bound to keys. Chains are linked. Invalid time fails closed.
Creators refuse to mint artifacts their own verifiers reject. The affected
verifiers return a rejection on a malformed timestamp or a missing chain
instead of raising; creators and `assign_role` raise.

### Affected surfaces

One row per exported surface and defect class; a surface with two defect classes
appears twice. Copied from the security advisory for this release.

| exported name | module path | defect class | consumer change |
|---|---|---|---|
| `verify_passport` | src/agent_passport/passport.py | authority false accept | Two keyword-only params with defaults, so positional calls still bind, but the answer changes: a self-signed passport now returns valid False. Callers establishing issuer authority pass trusted_issuers; allow_self_signed=True explicitly accepts a self-signed passport and is appropriate only where issuer authority is not being established.|
| `assign_role` | src/agent_passport/intent.py | authority false accept | Two keyword-only params added. A call that omits both now raises ValueError instead of returning a role assignment |
| `commerce_preflight` | src/agent_passport/commerce.py | authority false accept | Two keyword-only params added; positional calls still bind. Calls that previously reported permitted True on a self-signed passport now report permitted False until trust is supplied |
| `commerce_with_intent` | src/agent_passport/integration.py | authority false accept | Two keyword-only params added after evaluator_private_key; positional calls still bind but a self-signed passport no longer yields a permitted preflight |
| `verify_verifiable_credential` | src/agent_passport/vc_wrapper.py | artifact key used as trust root | Result gains key_authority (verified/rejected/unresolved), issuer_did (empty unless binding succeeded) and proof_of_possession. Non-self-certifying issuers such as did:web now return unresolved and valid False. Credentials issued under the old body-only preimage no longer verify |
| `verify_verifiable_presentation` | src/agent_passport/vc_wrapper.py | identity not bound to key | Signature widens to (vp, expected_challenge=None, expected_domain=None); a one-argument call now returns valid False. Result gains key_authority, holder_did, proof_of_possession, challenge and domain. Presentations made under the old preimage no longer verify |
| `create_verifiable_presentation` | src/agent_passport/vc_wrapper.py | identity not bound to key | Signature gains a required challenge and an optional domain; omitting challenge raises TypeError: omitting it raises TypeError instead of minting an artifact. Presentations it emits do not verify against a before the fixed version verifier and vice versa |
| `passport_to_verifiable_credential` | src/agent_passport/vc_wrapper.py | identity not bound to key | No signature change. The artifact changes: credentials it emits are a new preimage that before the fixed version verifiers reject, and credentials it produced before the fixed version no longer verify. The signed preimage is identical in the TypeScript and Python SDKs. |
| `fulfill_credential_request` | src/agent_passport/credential_request.py | identity not bound to key | No signature change. Responses it emits are a new preimage: before the fixed version verify_credential_response rejects them and responses produced before the fixed version no longer verify |
| `verify_credential_response` | src/agent_passport/credential_request.py | identity not bound to key | Signature unchanged, but a call that omits expected_challenge now returns valid False. Result gains holder_did, empty unless the binding held. Non-self-certifying holders and issuers now fail as unresolved |
| `verify_policy_receipt` | src/agent_passport/policy.py | chain not linked | Third parameter chain added. A two-argument call now returns valid False with chain_verified False, not an exception. Result gains envelope_signature_valid and chain_verified. Callers that only want envelope integrity should move to verify_policy_receipt_envelope |
| `verify_policy_receipt_envelope` | src/agent_passport/policy.py | chain not linked | New export added to src/agent_passport/__init__.py. A caller that does not need the chain checked must now name this function; it cannot get that answer by accident from verify_policy_receipt |
| `verify_policy_decision` | src/agent_passport/policy.py | invalid time fails open | An expiresAt outside strict RFC 3339 (zone-less, space separator, hour 24, leap second, lowercase t/z, sub-millisecond over 9 digits) now yields valid False with a stated reason instead of an exception or a silent pass |
| `verify_attestation` | src/agent_passport/values.py | invalid time fails open | Returns valid False with a reason instead of raising. Attestations carrying a non-RFC-3339 expiresAt no longer verify |
| `negotiate_common_ground` | src/agent_passport/values.py | invalid time fails open | Returns a refusal reason instead of raising. Two agents whose attestations carry non-RFC-3339 expiries no longer reach common ground |
| `FloorValidatorV1.evaluate` | src/agent_passport/policy.py | invalid time fails open | Delegations carrying a non-RFC-3339 expiresAt now fail Auditability under whatever enforcement mode is configured (inline, audit or warn). evaluate_intent and request_action, which call the validator, inherit the new verdict |
| `verify_attribution_consent` | src/agent_passport/v2/attribution_consent/verify.py | artifact key used as trust root | Signature unchanged. Behavioural break: receipts whose parties are named by opaque identifiers (agent:citer, did:web:...) no longer verify. Reissuance under did:key is the migration. The signed preimage did not move: both the did:key and the opaque-identifier fixtures still hash to the same id |
| `check_artifact_citations` | src/agent_passport/v2/attribution_consent/verify.py | artifact key used as trust root | Signature unchanged. Artifacts citing receipts with opaque party identifiers stop passing the gate; same reissuance migration as verify_attribution_consent |
| `compute_action_ref` | src/agent_passport/action_ref.py | invalid time fails open | The two spellings now raise ValueError instead of returning a hash. Every input that produced an address before still produces the same one: one instant written six ways still hashes to f00d48a5c11c16a535d93c4b2daeed15fefbb5943ac3b4ca58698d2c8bf918f5, and the shared cross-language vectors are unaffected. One divergence remains by decision: lowercase t/z, which TypeScript accepts and Python refuses |

### Migration

| package | old call shape | new call shape | unmigrated call | artifacts reissued |
|---|---|---|---|---|
| python | `verify_passport(signed_passport) returned valid True for a self-minted passport` | `verify_passport(signed_passport, trusted_issuers=[...]) or verify_passport(signed_passport, allow_self_signed=True)` | valid false: the additions are keyword-only with defaults so every positional call still binds; result carries issuer_trust_checked and self_signed_accepted | no: no artifact shape changes; issuer_signature_preimage is exported so an issuer can countersign an existing passport |
| python | `assign_role(signed_passport, role, autonomy_level, scope, assigner_private_key, assigner_public_key, department=None)` | `same call plus trusted_issuers=[...] or allow_self_signed=True` | exception: raises ValueError, as it already did for an invalid passport | no: no artifact changes |
| python | `commerce_preflight(signed_passport, delegation, merchant_name, estimated_total)` | `same call plus trusted_issuers=[...] or allow_self_signed=True` | valid false: Gate 1 reports passed False, which makes permitted False | no: no artifact changes |
| python | `commerce_with_intent(..., evaluator_private_key) with no trust input` | `same call plus trusted_issuers=[...] or allow_self_signed=True` | valid false: it threads the trust input to the preflight, so permitted is False without one | no: no artifact changes |
| python | `verify_attribution_consent(receipt) accepted citer and cited_principal as opaque identifiers with any key beside them` | `same call, with each party named by a did:key or a multibase did:aps that commits to the key beside it` | valid false: reason is 'unresolved' or 'rejected'; check_artifact_citations inherits it | yes: receipts naming parties by opaque identifiers must be reissued under did:key; both fixtures still hash to the same id, so the signed preimage did not move |
| python | `compute_action_ref(..., timestamp) accepted the space separator '2026-04-05 03:39:31Z' and rolled '2026-04-05T24:00:00Z' into the next day` | `compute_action_ref(..., timestamp) with the uppercase T separator and an hour of 23 or less` | exception: ValueError naming the rule, raised from _normalize_timestamp | no: every input that produced an address still produces the same one, and one instant written six ways still hashes to f00d48a5c11c16a535d93c4b2daeed15fefbb5943ac3b4ca58698d2c8bf918f5 |
| python | `verify_verifiable_credential(vc) and verify_verifiable_presentation(vp) over a proof signed on the body only, with created written by datetime.isoformat` | `same calls; the proof configuration is inside the signed bytes and created is written by format_rfc3339` | valid false: there is no dual-verification path, so a before the fixed version artifact does not verify | yes: every Python-minted VC and VP issued before the fixed version must be reissued |
| python | `verify_verifiable_presentation(vp) and verify_credential_response(vp) with no expected challenge (the comparison was skipped entirely)` | `verify_verifiable_presentation(vp, expected_challenge) and verify_credential_response(vp, expected_challenge)` | valid false: the parameters still default to None so the call binds, but a presentation verified against no challenge is refused | no reissue for the expected-challenge change itself; credential responses minted under the previous signed preimage must be reissued (see the fulfill_credential_request row) |
| python | `create_verifiable_presentation(credentials, holder_private_key) minted a presentation carrying no challenge` | `create_verifiable_presentation(credentials, holder_private_key, challenge, domain=None)` | exception: TypeError; creators raise where verifiers return | yes: a challenge-less presentation is one this package's own verifier always rejects |
| python | `verify_policy_receipt(policy_receipt, verifier_public_key) returned valid True with three fake inner signature strings` | `verify_policy_receipt(policy_receipt, verifier_public_key, chain: PolicyReceiptChainInputs), or verify_policy_receipt_envelope for the envelope-only check` | valid false: chain is still Optional with a None default so the call binds; the result carries chain_verified False and no exception is raised | no: receipts unchanged; the caller must present the intent, decision and action receipt plus an anchor for each |
| python | `FloorValidatorV1 swallowed an unreadable expiresAt and produced no Auditability finding; verify_policy_decision, verify_attestation, negotiate_common_ground, verify_verifiable_credential and verify_credential_response parsed with no guard at all` | `all six route through _time.parse_rfc3339 and report the refusal in the vocabulary the site already uses` | valid false: a present-but-unreadable expiresAt now produces a finding where it produced none; an absent or empty expiresAt still means no stated end | yes: artifacts whose expiresAt is present but unreadable; every spelling this package emits is inside the grammar, so conforming artifacts are unaffected |

## 2.11.0 (2026-08-20)

### Fixed / Security

- **`canonicalize_jcs` serializes `int` through the RFC 8785 number domain, so canonical bytes agree with the TypeScript and Go SDKs.** RFC 8785 section 3.2.2.3 defines the JCS number domain as IEEE 754 binary64 serialized under ECMAScript `Number::toString`. Python's `int` is arbitrary precision and the previous code emitted it verbatim, keeping a decimal spelling the double does not have: 2^60 emitted as `1152921504606846976` where the binary64 serialization is `1152921504606847000`. Where those two spellings differ, a digest or signature computed over `canonicalize_jcs` output disagreed with the same object canonicalized by the TypeScript or Go SDK, both of which already emitted the binary64 form, so such an artifact verified in this SDK and failed for a peer that recomputed the bytes through the RFC 8785 number domain. The `int` branch now widens to binary64 first and takes the same path a `float` takes. An integer beyond the binary64 range raises `JCSCanonicalizationError` with reason `number_out_of_double_range`, since RFC 8785 defines no representation for it. The generic `canonicalize` is untouched.

### Behavior change

- **Canonical JCS bytes move for integers whose decimal spelling differs from the binary64 serialization of the same value, which is why the minor version moves rather than the patch.** Not every large integer is affected. `9007199254740992` and `9007199254740994` are unchanged, while `9007199254740993` now emits `9007199254740992`, 2^60 emits `1152921504606847000` and 2^68 emits `295147905179352830000`. A signature made by 2.10.0 or earlier over an affected value does not verify against bytes recomputed by 2.11.0. Those artifacts were already unverifiable outside Python for the reason above, so this release makes the failure visible in one place instead of leaving it to the peer. The pinned canonicalization baselines are unchanged and the generic `canonicalize` keeps its previous output.
- **Signing and new-write boundaries refuse integer-valued numbers outside the interoperable IEEE 754 range.** RFC 7493 section 2.2 says an I-JSON sender cannot expect a receiver to treat an integer whose absolute value exceeds 9007199254740991 as an exact value, and recommends encoding such a value as a JSON string. A new-write value carrying such an integer now raises `UnsafeIntegerError`, a `ValueError` subclass carrying the JSON path of the offending member. Only integer-valued numbers are bounded. Verification and recompute paths keep calling the unrestricted canonicalizer, so this rule refuses nothing on the verification side: where a pre-2.11.0 artifact stops verifying, the cause is the canonicalization change above and not this rule. The guard is internal: no write-policy name is exported from `agent_passport`, and `write_policy.py` ships in the wheel for internal use. One limit worth knowing at the call site: a documented set of exported helpers both mint and re-derive a value through the same function and stay unrestricted, so that re-derivation of a value minted before the rule keeps working. Minting an unsafe integer through one of those helpers is not covered. Scope, the call-site inventory and the proofs are in #6.

## 2.10.0 (2026-07-26)

### Added
- **receipt-core v1 module.** The Python port of the receipt-core module lands with the same shapes and the same canonical bytes as the TypeScript SDK.

### Behavior change
- **`scope_required` now rejects duplicate elements after NFC normalization.** Section 4.1 defines `scope_required` as a duplicate-free array. The canonicalizer normalized and sorted but neither deduplicated nor rejected, so `["a","a"]` and `["a"]` produced different action references while the specification admits one form. `canonicalize_scope_required` now raises `DuplicateScopeRequiredError`, a `ValueError` subclass carrying category `invalid_scope_required` and reason `duplicate_scope_required`, before any identity is computed. Detection runs after NFC, so two spellings that collide only under normalization also reject. Input that previously produced an `action_ref` now raises, and only duplicated input is affected.

### Fixed
- **`decision_ref` construction now normalizes before hashing.** The decision reference was computed over unnormalized input on one path, so two byte-different encodings of the same decision could produce different references.
- **`valid_until` is now bound in `CoreDecisionOutputV1`.** The field was carried but not covered by the signed material, so a validity window could be altered without invalidating the signature.

## 2.9.0 (2026-07-13)

### Fixed / Security
- **JCS canonicalization now rejects lone surrogates (RFC 8785).** `canonicalize` and `canonicalize_jcs` previously accepted strings carrying an unpaired UTF-16 surrogate and let it reach the canonical output, so input that is not valid Unicode could be signed and could diverge across implementations. It is now rejected before hashing with a stable error, matching the TS and Go SDKs.

### Behavior change
- Input that was previously accepted is now rejected. A value carrying a lone surrogate on a canonicalization or signing path raises instead of producing a signature. Callers that never emit unpaired surrogates see no change. This is why the minor version moves rather than the patch.

## 2.8.1 (2026-07-10)

### Fixed / Security (audit 2026-07-10)
- **Expiry fail-open on Python < 3.11 (authority).** `verify_delegation`, `is_expired`, and `sub_delegate` parsed `expiresAt` with `datetime.fromisoformat`, which did not accept a trailing `Z` until 3.11, and swallowed the resulting error so the expiry check silently no-opped on the declared minimum interpreter. Added `_time.parse_iso_utc` (correct on 3.9+) and made an unparseable expiry fail closed (treated as expired), not open.
- **Canonical-byte divergence from RFC 8785 / the TS SDK (cross-language signatures).** `canonicalize` and `canonicalize_jcs` serialized floats with Python `repr`/`json.dumps` (e.g. `1e21`, `1e-07`, `1e-06`) and sorted object keys by code point. Both now use `_es_number` (ECMAScript `Number::toString`, validated byte-identical to Node over 20k values) and a UTF-16 code-unit key sort, matching the TS reference on floats and astral-plane keys. The JCS non-container fallback also now sets `ensure_ascii=False`.
- **action_ref naive-timestamp divergence.** `compute_action_ref` assumed UTC for offsetless timestamps while the TS reference parses them as local time; it now rejects naive timestamps (spec 4.1 requires an explicit `Z`/offset) and formats the year with explicit zero-padding.

## 2.8.0 (2026-07-10)

### Added
- **`compute_action_ref(agent_id, action_type, scope_required, timestamp)`** (`action_ref.py`): the native APS action_ref of draft-pidlisnyi-aps-03 section 4.1, SHA-256 over the strict RFC 8785 canonicalization of `{agentId, actionType, scopeRequired, timestamp}` with NFC per scope string and a Unicode code-point sort of the scope list on a copy. **Cross-language byte parity with the TS SDK (npm v3.3.0) and the Go implementation**, pinned by the shared vectors in `tests/cross_impl/actionref-canonical-vectors.json` (4 of 4 byte-identical hex). Distinct from `compute_attribution_action_ref` (attribution preimage with nonce and params); that function is untouched.

## 2.7.0 (2026-07-04)

- Release/version bump only: synced the package version and the description's cross-language parity line to the current TS SDK. No functional or byte-level changes to the protocol primitives (README.md, pyproject.toml).

## 2.6.0 (2026-07-04)

### Added
- **`trace_beneficiary(receipt, delegations, beneficiary_map)`** (`attribution.py`) and **`verify_action_receipt(receipt, agent_public_key)`** (`delegation.py`): parity with the TypeScript beneficiary-verified-honesty change. `verified` is a real cryptographic check (the receipt signature verifies at the chain tail via `verify_action_receipt`, and every delegation in the lineage verifies via `verify_delegation`), not a lookup; a new `resolved` field carries the lookup-only semantics (lineage maps to known records and a known beneficiary, no cryptographic claim). The reported lineage is deterministic (valid-first, then `delegationId`) with the tail hop tied to `receipt.delegationId`. A forged or tampered chain reports `resolved` true but `verified` false. Reuses the existing Ed25519 verifiers; no crypto reimplemented.
- **APS Composition Check Receipt v0** (`v2/composition_check/`): port of the carrier and stateless ANCHOR verifier `verify_composition_check`. Verifies the signature, the `(chain_hash, action_ref, context_hash)` binding, freshness (caller-supplied `now_ms`, fails closed on a non-finite value), well-formedness, and attestor trust for the opaque `policy_profile_ids`; surfaces `independence_is_second_anchor` corroborated from the trust context (`registered_by_operator` is False) and gated on `anchor_verified`. No policy grammar, no detection logic, no aggregate, and no `safe` boolean: detection stays in the private gateway. `result_per_check` is a fixed enum (`pass | fail | indeterminate | not_checked`). **Cross-language signature compatible with the TS SDK**: a receipt signed by either SDK verifies under the other (the canonical signing bytes are `f"APS-COMPCHECK-V0.{canonicalize_jcs(receipt-without-signature)}"`, byte-matching the TS `canonicalizeJCS`). Conformance vectors in `conformance/composition-check/v0/` are the TS-signed vectors, verified here. Additive: new functions and a new module, no existing type changed.

## 2.5.0

### Added
- **`record_spend(commerce_delegation, amount)`** (`commerce.py`): the stateless write primitive for
  commerce spend. It returns a new CommerceDelegation with `spentAmount` incremented, refusing a
  non-finite or negative amount and refusing a spend that would exceed `spendLimit`. It pairs with the
  spend gate: check before a purchase, record after, persist the returned object. The SDK does not
  persist spend between calls; cumulative enforcement across purchases is the caller's or the gateway's
  responsibility. This is the parity primitive for the TypeScript `recordSpend`.

### Fixed / Security
- **Spend-accumulation no-op closed.** `spentAmount` was read by the spend check but never written, so a
  single delegation passed unlimited purchases against its cap. `record_spend` is the write half; the
  signed core delegation's `spentAmount` is documented as an immutable spend-at-issue value (always 0),
  not a running total.
- **`sub_delegate` now verifies the parent and narrows correctly** (`delegation.py`). It verifies the
  parent before minting a child, caps the child's expiry to the parent's, rejects a child whose spend
  exceeds the parent's remaining budget, and computes depth-exceeded rather than hardcoding it false.
- **`commerce_preflight` spend gate denies a currency mismatch** (`commerce.py`). The gate compared
  amounts without checking currency, so a purchase in one currency passed a budget denominated in
  another (the SDK does no conversion). A declared currency mismatch is now denied; an absent currency
  on either side stays unconstrained.

### Behavior changes (operations previously permitted now fail closed)
- A cross-currency commerce spend (purchase currency differs from the budget currency) is now denied
  instead of passing.
- A sub-delegation that widens authority (spend above the parent remaining, expiry beyond the parent,
  or depth past the limit) or that derives from a parent that does not verify is now rejected instead of
  produced.
