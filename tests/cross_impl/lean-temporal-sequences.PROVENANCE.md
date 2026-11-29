# `lean-temporal-sequences.json` provenance

Vendored byte for byte from the TypeScript SDK. Do not edit or regenerate this
file in the Python repository.

| field | value |
|---|---|
| source repository | `agent-passport-system/agent-passport-system` |
| source branch | `f8d-correspondence` |
| source commit | `d2657aa9696297502bbca75d6476b9491488bf4b` |
| source path | `tests/v2/fixtures/lean-temporal-sequences.json` |
| generator | `formal/lean/TemporalVectors.lean`, using `formal/lean/APSFormal/Temporal.lean` |
| replay reference | `tests/v2/lean-temporal-sequences.test.ts` at the source commit |
| SHA-256 | `d04701426efd0ad9b8eea5592a50c8556fa0d893c20ad265257ba937d8d6ab37` |

The generator's command, run from `formal/lean` in the source repository, is:

```sh
lake env lean --run TemporalVectors.lean > ../../tests/v2/fixtures/lean-temporal-sequences.json
```

The command is recorded from the generator, not executed by this Python port.
`test_lean_temporal_sequences.py` checks the digest before signing the registry
or replaying any trace.
