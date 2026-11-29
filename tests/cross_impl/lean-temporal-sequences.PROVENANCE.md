# `lean-temporal-sequences.json` provenance

Vendored byte for byte from the TypeScript SDK. Do not edit or regenerate this
file in the Python repository.

| field | value |
|---|---|
| source repository | `agent-passport-system/agent-passport-system` |
| source branch | `f8d-correspondence` |
| source commit | `671f1c1701b8b19062942b80d8f8e399e09e4b62` |
| source path | `tests/v2/fixtures/lean-temporal-sequences.json` |
| generator | `formal/lean/TemporalVectors.lean`, using `formal/lean/APSFormal/Temporal.lean` |
| replay reference | `tests/v2/lean-temporal-sequences.test.ts` at the source commit |
| SHA-256 | `7c26fbb5a99c0b357ef2c9e2bb7bd48b6c36f1b6a352e657e2d733263a860d04` |

The generator's command, run from `formal/lean` in the source repository, is:

```sh
lake env lean --run TemporalVectors.lean > ../../tests/v2/fixtures/lean-temporal-sequences.json
```

The command is recorded from the generator, not executed by this Python port.
`test_lean_temporal_sequences.py` checks the digest before signing the registry
or replaying any trace.
