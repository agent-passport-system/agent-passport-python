"""Settlement and attribution timestamps are read as real instants.

A value with the timestamp shape that names no instant (seconds 99, month 13,
day 32, February 30, hour 24, second 60) is refused. Verification reports it as
MALFORMED instead of raising, matching the TypeScript SDK's result contract.
"""

import json
from pathlib import Path

import pytest

from agent_passport.v2.attribution_primitive.canonical import (
    assert_canonical_timestamp,
    canonical_timestamp_ms,
)
from agent_passport.v2.attribution_settlement import (
    aggregate_attribution_primitives,
    verify_settlement_record,
)

FIXTURE = json.loads(sorted((Path(__file__).parent / "fixtures" / "build-c").glob("*.json"))[0].read_text())

NOT_INSTANTS = [
    "2026-01-01T00:00:99.000Z",
    "2026-13-01T00:00:00.000Z",
    "2026-01-32T00:00:00.000Z",
    "2026-02-30T00:00:00.000Z",
    "2026-01-01T24:00:00.000Z",
    "2026-06-30T23:59:60.000Z",
]


def _agg(receipts, period, **kw):
    return aggregate_attribution_primitives(
        receipts, period, gateway_did=FIXTURE["gateway_did"],
        issued_at=FIXTURE["expected_record"]["issued_at"], **kw,
    )


def _verify(record, receipts):
    return verify_settlement_record(
        record, gateway_public_key_hex=FIXTURE["gateway_public_key"], input_receipts=receipts,
    )


def test_fixture_still_aggregates_and_verifies():
    _agg(FIXTURE["input_receipts"], FIXTURE["period"])
    assert _verify(FIXTURE["expected_record"], FIXTURE["input_receipts"])["valid"]


def test_valid_canonical_timestamp_ms():
    assert canonical_timestamp_ms("2026-01-01T00:00:00.000Z") == 1767225600000


@pytest.mark.parametrize("bad", NOT_INSTANTS)
def test_assert_canonical_timestamp_refuses(bad):
    with pytest.raises(ValueError, match="real instant"):
        assert_canonical_timestamp(bad)


@pytest.mark.parametrize("bad", NOT_INSTANTS)
@pytest.mark.parametrize("field", ["t0", "t1"])
def test_aggregate_refuses_period_bound(bad, field):
    with pytest.raises(ValueError, match="real instant"):
        _agg(FIXTURE["input_receipts"], {**FIXTURE["period"], field: bad})


@pytest.mark.parametrize("bad", NOT_INSTANTS)
@pytest.mark.parametrize("skip", [True, False])
def test_aggregate_refuses_receipt_timestamp(bad, skip):
    receipts = [dict(FIXTURE["input_receipts"][0], timestamp=bad)] + FIXTURE["input_receipts"][1:]
    with pytest.raises(ValueError, match="real instant"):
        _agg(receipts, FIXTURE["period"], skip_out_of_period=skip)


@pytest.mark.parametrize("bad", NOT_INSTANTS)
@pytest.mark.parametrize("field", ["t0", "t1"])
def test_verify_reports_malformed_period_bound(bad, field):
    rec = dict(FIXTURE["expected_record"], period={**FIXTURE["expected_record"]["period"], field: bad})
    v = _verify(rec, FIXTURE["input_receipts"])
    assert v["valid"] is False
    assert v["reason"] == "MALFORMED"


@pytest.mark.parametrize("bad", NOT_INSTANTS)
def test_verify_reports_malformed_input_receipt(bad):
    receipts = [dict(FIXTURE["input_receipts"][0], timestamp=bad)] + FIXTURE["input_receipts"][1:]
    v = _verify(FIXTURE["expected_record"], receipts)
    assert v["valid"] is False
    assert v["reason"] == "MALFORMED"


@pytest.mark.parametrize("bad", NOT_INSTANTS)
def test_aggregate_refuses_issued_at(bad):
    with pytest.raises(ValueError, match="real instant"):
        aggregate_attribution_primitives(
            FIXTURE["input_receipts"], FIXTURE["period"],
            gateway_did=FIXTURE["gateway_did"], issued_at=bad,
        )


def test_verify_reports_malformed_axis_period():
    import copy
    rec = copy.deepcopy(FIXTURE["expected_record"])
    tag = next(iter(rec["axes"]))
    rec["axes"][tag]["period"]["t0"] = "2026-02-30T00:00:00.000Z"
    v = _verify(rec, None)
    assert v["valid"] is False
    assert v["reason"] == "MALFORMED"


@pytest.mark.parametrize("bad", NOT_INSTANTS + ["not-a-date"])
def test_attribution_verify_returns_malformed_instead_of_raising(bad):
    from agent_passport.v2.attribution_primitive import verify_attribution_primitive
    r = dict(FIXTURE["input_receipts"][0], timestamp=bad)
    v = verify_attribution_primitive(r, FIXTURE["gateway_public_key"])
    assert v["valid"] is False
