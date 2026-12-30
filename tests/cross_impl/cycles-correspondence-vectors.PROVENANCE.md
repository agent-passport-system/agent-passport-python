# `cycles-correspondence-vectors.json` provenance

Vendored byte for byte from the TypeScript SDK. Nothing in this repository
generates or edits it. A change to its bytes is a change to what both
implementations are asserted to do, and it belongs upstream, in the repository
named below, not here.

| field | value |
|---|---|
| source repository | `agent-passport-system/agent-passport-system` (TypeScript SDK) |
| source path | `tests/v2/payment-rails/cycles-correspondence-vectors/vectors.json` |
| generator | `tests/v2/payment-rails/cycles-correspondence-vectors/generate.ts` in that repository |
| source commit | `b219e736410e86c70415d970ec6a92fdecf944d6` |
| stage and reservation rule since | `agent-passport-system` 8.0.0, and 4.3.0 of this package |
| dry run and decision rules for a permit since | `agent-passport-system` 10.0.5, and 5.0.3 of this package |
| SHA-256 of the file as vendored | `203ab43b587f9892ac5b7708593b34279b6821d6e10841e8f03432746f3a937d` |

`tests/cross_impl/test_cycles_correspondence_vectors.py` asserts that SHA-256
against the file on disk, so the vendored copy cannot drift from the bytes this
port was checked against without a test saying so.

To re-fetch the exact bytes:

```
git -C <agent-passport-system> show b219e73:tests/v2/payment-rails/cycles-correspondence-vectors/vectors.json
```

## Renamed on vendoring

`vectors.json` upstream, `cycles-correspondence-vectors.json` here, matching the
`<name>-vectors.json` shape the other vendored vector files in this directory
use.

## What it covers

The receipt to envelope correspondence rule for Cycles permit and release
receipts, 23 cases: four positive controls, seventeen correspondence failures, the
rule that the hash check runs before correspondence, and the rule that denials
get no correspondence check. The unaltered envelopes were signed by the Cycles
server. Cases that alter an envelope re-sign it with a published, test-only key
derived from a fixed seed in `generate.ts`. The receipt issuer key is derived the
same way, so the signatures are reproducible, and the Python test re-signs every
receipt body and compares the signature byte for byte.
