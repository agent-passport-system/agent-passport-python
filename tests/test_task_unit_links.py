# Copyright (c) 2026 Tymofii Pidlisnyi
# SPDX-License-Identifier: Apache-2.0
"""validate_task_unit: each refusal starts from a unit that is accepted."""

import json

import pytest

from agent_passport import (
    accept_task, canonicalize, sign, assign_task, complete_task, create_task_brief, create_task_unit,
    generate_key_pair, handoff_evidence, review_evidence, submit_deliverable,
    submit_evidence, validate_task_unit,
)

OP, RES, ANA, STRANGER = (generate_key_pair() for _ in range(4))
ZERO = "00" * 64


def pub(k):
    return k["publicKey"]


def priv(k):
    return k["privateKey"]


def evidence(task_id, key=RES):
    claim = {"dimension": "d", "subject": "s", "claim": "c", "quote": "three words here",
             "sourceUrl": "https://example.com", "confidence": "high"}
    return submit_evidence(task_id, pub(key), priv(key), "researcher", [claim], "m")


def review(task_id, packet, key=OP):
    return review_evidence(task_id, packet, pub(key), priv(key), "approve", 90, 70, "r")


def deliver(task_id, spec_id, packets, key=ANA):
    return submit_deliverable(task_id, spec_id, pub(key), priv(key), "analyst", "c", packets, 1, 0)


def build():
    def role(name):
        return {"role": name, "description": name, "allowedScopes": ["x"], "forbiddenScopes": []}

    draft = create_task_brief("t", "d", pub(OP), priv(OP), [role("researcher"), role("analyst")],
                              [{"name": "n", "description": "d", "format": "json", "producedBy": "analyst"}], ["a"])
    one = assign_task(draft, "researcher", "r", pub(RES), "d1", priv(OP))
    two = assign_task(one["updatedBrief"], "analyst", "a", pub(ANA), "d2", priv(OP))
    u = create_task_unit(two["updatedBrief"])
    tid = u["brief"]["taskId"]
    u["assignments"] = [accept_task(one["assignment"], priv(RES)), accept_task(two["assignment"], priv(ANA))]
    packet = evidence(tid)
    rev = review(tid, packet)
    u["evidencePackets"], u["reviews"] = [packet], [rev]
    u["handoffs"] = [handoff_evidence(tid, packet, rev, "researcher", "analyst", pub(ANA), priv(OP))]
    u["deliverables"] = [deliver(tid, u["brief"]["deliverables"][0]["deliverableId"], [packet["packetId"]])]
    u["completion"] = complete_task(u["brief"], u, pub(OP), priv(OP), "completed")
    return u


def spec(u):
    return u["brief"]["deliverables"][0]["deliverableId"]


def tid(u):
    return u["brief"]["taskId"]


def other_packet(u):
    p = evidence(tid(u))
    u["evidencePackets"].append(p)
    u["handoffs"][0]["packetId"] = p["packetId"]


def test_accepts_a_complete_unit_also_after_json():
    u = build()
    assert validate_task_unit(u) == {"valid": True, "errors": []}
    assert validate_task_unit(json.loads(json.dumps(u)))["valid"]


def test_accepts_an_assignment_not_accepted_yet():
    u = build()
    for field in ("acceptedAt", "agentSignature"):
        del u["assignments"][0][field]
    assert validate_task_unit(u)["valid"]


@pytest.mark.parametrize("change, expected", [
    (lambda u: u["assignments"][0].update(operatorSignature=ZERO), "invalid operator signature"),
    (lambda u: u["assignments"][0].update(agentSignature=ZERO), "invalid agent acceptance"),
    (lambda u: u["assignments"][0].pop("agentSignature"), "invalid agent acceptance"),
    (lambda u: u["assignments"][0].update(agentPublicKey=pub(STRANGER)), "invalid operator signature"),
    (lambda u: u["evidencePackets"].append(evidence(tid(u), STRANGER)), "submitter is not assigned"),
    (lambda u: u["evidencePackets"].append(u["evidencePackets"][0]), "used more than once"),
    (lambda u: u["reviews"].append(review(tid(u), u["evidencePackets"][0], STRANGER)), "not signed by the operator"),
    (lambda u: u["handoffs"][0].update(operatorSignature=ZERO), "Invalid operator signature on handoff"),
    (other_packet, "review is for another packet"),
    (lambda u: u.update(deliverables=[deliver("task-other", spec(u), [])]), "taskId mismatch"),
    (lambda u: u.update(deliverables=[deliver(tid(u), "nope", [])]), "not in brief"),
    (lambda u: u.update(deliverables=[deliver(tid(u), spec(u), [], STRANGER)]), "submitter is not assigned"),
    (lambda u: u.update(completion=build()["completion"]), "Completion: taskId mismatch"),
    (lambda u: u["deliverables"].append(deliver(tid(u), spec(u), [])), "do not match the deliverables"),
])
def test_refuses(change, expected):
    u = build()
    change(u)
    result = validate_task_unit(u)
    assert not result["valid"]
    assert any(expected in e for e in result["errors"]), result["errors"]


def test_refuses_a_signed_review_without_a_threshold():
    u = build()
    open_review = {**u["reviews"][0], "threshold": None}
    del open_review["signature"]
    u["reviews"][0] = {**open_review, "signature": sign(canonicalize(open_review), priv(OP))}
    assert validate_task_unit(u)["errors"] == ["Review 0 threshold is missing or unusable"]


def test_reads_null_acceptance_fields_as_not_accepted_yet():
    u = build()
    u["assignments"][0].update(acceptedAt=None, agentSignature=None)
    assert validate_task_unit(u)["valid"]


@pytest.mark.parametrize("bad", [None, {}, {"brief": None}, [], "x"])
def test_refuses_what_is_not_a_unit(bad):
    assert not validate_task_unit(bad)["valid"]


def test_refuses_deep_nesting_and_huge_numbers_without_raising():
    deep = []
    for _ in range(100_000):
        deep = [deep]
    for field, value in (("score", 10**400), ("score", deep), ("rationale", deep), ("role", deep), ("role", 10**5000)):
        u = build()
        u["assignments" if field == "role" else "reviews"][0][field] = value
        assert not validate_task_unit(u)["valid"], field


def signed_again(record, key, **changes):
    body = {k: v for k, v in {**record, **changes}.items() if k != "signature" and v is not ...}
    return {**body, "signature": sign(canonicalize(body), priv(key))}


@pytest.mark.parametrize("change, expected", [
    (lambda u: u.update(deliverables=[signed_again(u["deliverables"][0], ANA, content=...)]), "Deliverable 0 content"),
    (lambda u: u.update(completion=signed_again(u["completion"], OP, status=...)), "Completion status"),
    (lambda u: u.update(evidencePackets=[signed_again(u["evidencePackets"][0], RES, claims=[
        {k: v for k, v in u["evidencePackets"][0]["claims"][0].items() if k != "claim"}])]), "Evidence 0 claim 0 claim"),
    (lambda u: u.update(brief=signed_again(u["brief"], OP, roles=[*u["brief"]["roles"], {"description": "d"}])), "Brief role 2 role"),
    (lambda u: u.update(brief=signed_again(u["brief"], OP, roles=[{**u["brief"]["roles"][0], "role": True}, u["brief"]["roles"][1]])), "Brief role 0 role"),
])
def test_refuses_a_signed_record_without_a_required_field(change, expected):
    u = build()
    change(u)
    assert validate_task_unit(u)["errors"] == [f"{expected} is missing or unusable"]


@pytest.mark.parametrize("key", [..., None, "", True, {}])
def test_refuses_an_open_assignment_without_an_agent_key(key):
    draft = create_task_brief("t", "d", pub(OP), priv(OP),
                              [{"role": "analyst", "description": "d", "allowedScopes": [], "forbiddenScopes": []}],
                              [{"name": "n", "description": "d", "format": "json", "producedBy": "analyst"}], ["a"])
    a = assign_task(draft, "analyst", "a", pub(ANA), "d", priv(OP))["assignment"]
    u = create_task_unit(draft)
    u["assignments"] = [a]
    assert validate_task_unit(u)["valid"]
    body = {k: v for k, v in {**a, "agentPublicKey": key}.items() if k != "operatorSignature" and v is not ...}
    u["assignments"] = [{**body, "operatorSignature": sign(canonicalize(body), priv(OP))}]
    assert validate_task_unit(u)["errors"] == ["Assignment 0 agentPublicKey is missing or unusable"]


def test_refuses_a_list_that_is_not_a_list():
    for value in ({}, 0, "", False):
        u = create_task_unit(build()["brief"])
        assert validate_task_unit(u)["valid"]
        u["deliverables"] = value
        assert not validate_task_unit(u)["valid"], value


@pytest.mark.parametrize("name", ["assignments", "evidencePackets", "reviews", "handoffs", "deliverables"])
def test_refuses_incomplete_records_without_raising(name):
    for record in (None, {}):
        u = build()
        u[name][0] = record
        assert not validate_task_unit(u)["valid"], record
    for field, value in build()[name][0].items():
        if value is None:
            continue
        u = build()
        del u[name][0][field]
        assert not validate_task_unit(u)["valid"], field
