# Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
"""Leap-second handling for the section 4.2 external correlation form
(action-ref-v1-jcs-sha256, :func:`agent_passport.compute_external_action_ref_v1`).

draft-pidlisnyi-aps-04 section 5.2 gives the timestamp seconds 00 through
59, so a second of 60 is rejected with ``bad_timestamp`` wherever it
appears, including 23:59:60 at month end, which releases up to 4.3.0
accepted. Second 59 at month end stays accepted. Second 61 is rejected
under every rule.
"""

import re

import pytest

from agent_passport import ExternalActionRefError, compute_external_action_ref_v1


def _base() -> dict:
    return {
        "action_type": "commerce_preflight",
        "agent_id": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "scope": "commerce:write",
        "timestamp": "2026-04-08T12:00:00.000Z",
    }


@pytest.mark.parametrize(
    "timestamp",
    [
        # Month-end 23:59:60 values. Releases up to 4.3.0 accepted these.
        "2016-12-31T23:59:60.000Z",
        "2026-06-30T23:59:60.000Z",
        "2028-02-29T23:59:60.999Z",
        "2027-02-28T23:59:60.000Z",
        "0000-02-29T23:59:60.000Z",
        # Second 60 anywhere else, rejected before as well.
        "2026-04-08T12:00:60.000Z",
        "2026-06-29T23:59:60.000Z",  # not the last day of the month
        "2016-12-31T23:58:60.000Z",  # minute 58, not 59
        "2016-12-31T22:59:60.000Z",  # hour 22, not 23
        "2028-02-28T23:59:60.000Z",  # not the last day of February in a leap year
        "2027-02-29T23:59:60.000Z",  # no such day
    ],
)
def test_second_60_is_rejected_wherever_it_appears(timestamp):
    # draft-pidlisnyi-aps-04 section 5.2 gives the timestamp seconds 00
    # through 59, and section 4.3 rejects the second value 60 everywhere.
    fields = _base()
    fields["timestamp"] = timestamp
    with pytest.raises(ExternalActionRefError) as exc_info:
        compute_external_action_ref_v1(**fields)
    assert exc_info.value.code == "bad_timestamp"


@pytest.mark.parametrize(
    "timestamp",
    [
        "2016-12-31T23:59:59.000Z",
        "2026-06-30T23:59:59.999Z",
        "2028-02-29T23:59:59.999Z",
    ],
)
def test_second_59_at_2359_on_the_last_day_of_the_month_is_accepted(timestamp):
    fields = _base()
    fields["timestamp"] = timestamp
    assert re.fullmatch(r"[0-9a-f]{64}", compute_external_action_ref_v1(**fields))


def test_second_61_is_still_rejected():
    fields = _base()
    fields["timestamp"] = "2026-04-08T12:00:61.000Z"
    with pytest.raises(ExternalActionRefError) as exc_info:
        compute_external_action_ref_v1(**fields)
    assert exc_info.value.code == "bad_timestamp"
