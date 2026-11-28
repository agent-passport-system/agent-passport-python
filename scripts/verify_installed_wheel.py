# Copyright (c) 2026 Tymofii Pidlisnyi
# SPDX-License-Identifier: Apache-2.0
"""Outside consumer of the installed wheel.

Run with ``python -I`` from a directory outside the source tree, after installing
the built wheel into a fresh environment. It imports only from the package root,
checks that the import resolves to site-packages and that the version matches
the wheel, and exercises the verified-chain budget API the way a consumer would.
"""

from __future__ import annotations

import copy
import pickle
import sys
from collections.abc import Mapping

import agent_passport as aps
from agent_passport import (
    AuthorityVerifierConfig,
    FrozenMapping,
    HeldChain,
    InMemoryAuthorityBudgetLedger,
    RequiredSpendV1,
    consume_verified_authority_chain,
    create_authority_chain_verifier,
    generate_key_pair,
    issue_authority_delegation,
    select_chain_for_action,
    verify_authority_chain_for_budget,
)

expected_version = sys.argv[1]
assert "site-packages" in aps.__file__, aps.__file__
assert aps.__version__ == expected_version, (aps.__version__, expected_version)

START, NOW, END = (
    "2026-07-18T22:00:00.000Z",
    "2026-07-18T22:10:00.000Z",
    "2026-07-18T23:00:00.000Z",
)
UNIT = "iso4217:USD:minor"
key = generate_key_pair()
root = issue_authority_delegation(
    {
        "record_type": "aps:authority-delegation:v1",
        "version": "1.0",
        "parent_delegation_id": None,
        "issuer": "did:example:root",
        "subject": "did:example:a",
        "verification_method": "did:example:root#key",
        "issued_at": START,
        "nonce": "1" * 32,
        "authority": {
            "scope": {"profile": "aps-hierarchical-v1", "grants": ["commerce:*"]},
            "spend": {
                "mode": "bounded",
                "unit": UNIT,
                "per_action": "100",
                "cumulative": "100",
            },
            "depth": {"remaining": 1},
            "time": {"not_before": START, "not_after": END},
            "reputation": {"profile": "aps-score-0-100-v1", "ceiling": 100},
            "values": {"profile": "aps-values-identifiers-v1", "required": []},
            "reversibility": {"profile": "aps-tci-v1", "ceiling": "irreversible"},
        },
    },
    key["privateKey"],
)


def config(policy: str) -> AuthorityVerifierConfig:
    return AuthorityVerifierConfig(
        policy,
        "local",
        lambda: NOW,
        lambda _issuer, _method, _at: key["publicKey"],
        lambda _candidate: True,
        lambda _record: "active",
    )


verifier = create_authority_chain_verifier(config("consumer"))
checked = verify_authority_chain_for_budget([root], verifier)
assert checked.ok, checked.result
chain = checked.chain
assert isinstance(chain.records[0], FrozenMapping)

ledger = InMemoryAuthorityBudgetLedger(verifier, now=lambda: NOW)
assert ledger.reserve(chain, "a" * 64, UNIT, "60").code == "RESERVED"
assert ledger.reserve(chain, "b" * 64, UNIT, "60").code == "CUMULATIVE_EXCEEDED"
for forged in (
    [root],
    copy.copy(chain),
    copy.deepcopy(chain),
    pickle.loads(pickle.dumps(chain)),
):
    assert ledger.reserve(forged, "c" * 64, UNIT, "1").code == "AUTHORITY_UNVERIFIED"
other = create_authority_chain_verifier(config("consumer"))
assert (
    InMemoryAuthorityBudgetLedger(other, now=lambda: NOW)
    .reserve(chain, "d" * 64, UNIT, "1")
    .code
    == "AUTHORITY_CONTEXT_MISMATCH"
)
assert (
    consume_verified_authority_chain(chain, verifier, now=lambda: END).code
    == "AUTHORITY_STALE"
)

picked = select_chain_for_action(
    held=[HeldChain("one", [root])],
    required_grants=["commerce:checkout"],
    verifier=verifier,
    required_spend=RequiredSpendV1(UNIT, "10", "e" * 64),
    reserve_budget=InMemoryAuthorityBudgetLedger(verifier, now=lambda: NOW),
)
assert picked.selected and picked.chain_id == "one", picked


def to_plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {k: to_plain(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [to_plain(v) for v in value]
    return value


assert to_plain(chain.records[0]) == root
print("installed wheel consumer ok", aps.__version__)
