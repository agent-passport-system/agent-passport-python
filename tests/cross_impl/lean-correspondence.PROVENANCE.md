# `lean-correspondence.json` provenance

Vendored byte for byte from the TypeScript SDK. Do not edit or regenerate this
file in the Python repository.

| field | value |
|---|---|
| source repository | `agent-passport-system/agent-passport-system` |
| source branch | `main` |
| source commit | `eb9feb04c862c1682714d3aabb6f6dfe80d731bd` |
| commit last changing the corpus | `0384195ed28483b9a3de8830762daf42d5099361` |
| source path | `tests/v2/fixtures/lean-correspondence.json` |
| generator | `formal/lean/Vectors.lean`, using `APSFormal/Scope.lean`, `Spend.lean` and `Authority.lean` |
| replay reference | `tests/v2/authority-lean-correspondence.test.ts` at the source commit |
| SHA-256 | `1511b9f6a7dd09d4ad654b74dfd96a117513c110590ccd778a412236bb1083eb` |

The generator's command, run from `formal/lean` in the source repository, is:

```sh
lake env lean --run Vectors.lean > ../../tests/v2/fixtures/lean-correspondence.json
```

The command is recorded from the generator, not executed by this Python port.
`test_lean_authority_correspondence.py` checks the digest before replaying any case.

The expected values come from the Lean model, not from either SDK. A disagreement
is a finding to report, not a reason to change the corpus or the Lean relation.
