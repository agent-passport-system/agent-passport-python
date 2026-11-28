# `lean-ledger-sequences.json` provenance

Vendored byte for byte from the TypeScript SDK. Do not edit or regenerate this
file in the Python repository.

| field | value |
|---|---|
| source repository | `agent-passport-system/agent-passport-system` |
| source path | `tests/v2/fixtures/lean-ledger-sequences.json` |
| generator | `formal/lean/LedgerVectors.lean`, using `APSFormal/ChainLedger.lean` |
| source commit | `c597fe0654ff1283f55479cae52a328f76bfd40b` |
| commit last changing the corpus | `262f657b88d0a7c54bc86248f0b37f8711d793fc` |
| replay reference | `tests/v2/lean-ledger-sequences.test.ts` at the source commit |
| SHA-256 | `cc275dafb10077c9a60a46c2dbbd2bef3875f331cf44180afaf6f33913634187` |

`test_lean_ledger_sequences.py` checks this digest before replaying the corpus.
Recover the pinned bytes with:

```
git -C <agent-passport-system> show c597fe0654ff1283f55479cae52a328f76bfd40b:tests/v2/fixtures/lean-ledger-sequences.json
```

The contribution brief for this replay is:

- Source and case: the pinned Lean corpus and TypeScript replay define every
  expected result and state. Each sequence starts with a fresh Python ledger.
- Controls: replay the positive and negative cases unchanged, then require the
  same replay to reject a corrupted counter and a corrupted result code.
- Failure stage: model `REFUSED` chains must return `CONFLICT` from Python's
  existing structural reserve checks and leave the full ledger state unchanged.
- Indeterminate checks and boundary: Python has no TypeScript 9.x verified-chain
  reserve boundary. This replay does not assert that a verifier issues or refuses
  an opaque chain, or that reserve rejects raw records as `AUTHORITY_UNVERIFIED`.
  It supplies signed registry records directly to the current Python reserve API.
  All other result codes, counters, reservation fields and map key checks match
  the TypeScript replay. This is correspondence testing, not a refinement proof
  or verification of authorization at reserve.
- Provenance: the TypeScript repository supplies the Lean generator, corpus and
  reference replay. This repository supplies the Python adapter and executes it
  locally. This is a reproduction by the same project, not independent validation.
- Ownership: Tima assigned this bounded Python work to `conformance/f7-footprint-parity`.
  The inspected local commitment record identifies this worktree as its owner.
  Live issues and pull requests were not queried under the task's network ban.

The existing Python cancelled-footprint behavior and regression tests were
already present at base `c0af2736e1eefe6c4c15a275ee83829a54890575`, introduced
by `456cb28` (#31). They mirror TypeScript `20aff38` (#283), including changed
footprints in every state, reordered-chain rejection, identical retries and
limit rechecks against both reserved and committed competing spend.
