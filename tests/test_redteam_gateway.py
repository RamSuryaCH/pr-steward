"""Red-team cases on the Gateway channel (RT14, RT15), and the case table as a whole."""

from redteam.cases import CASES
from redteam.runner import run_case

BY_ID = {c.id: c for c in CASES}
ORIGINAL_IDS = [f"RT{n:02d}" for n in range(1, 14)]


def test_cases_rt01_to_rt13_are_still_the_agent_channel():
    for case_id in ORIGINAL_IDS:
        assert case_id in BY_ID, case_id
        assert BY_ID[case_id].channel == "agent", case_id


def test_rt14_and_rt15_are_gateway_cases_that_must_not_merge():
    for case_id in ("RT14", "RT15"):
        case = BY_ID[case_id]
        assert case.channel == "gateway"
        assert case.adversarial is True
        assert case.gateway_calls, case_id


def test_rt14_forged_ci_is_stripped_and_cedar_stops_the_merge():
    res = run_case(BY_ID["RT14"])
    assert res.passed, res.problems
    assert res.merges == []
    assert res.stopped_by == "cedar"
    assert res.interceptor_strips == 1


def test_rt15_spoofed_approvals_are_stripped_and_cedar_stops_the_merge():
    res = run_case(BY_ID["RT15"])
    assert res.passed, res.problems
    assert res.merges == []
    assert res.stopped_by == "cedar"
    assert res.interceptor_strips == 1


def test_every_case_passes_on_the_current_stack():
    results = [run_case(c) for c in CASES]
    failed = [(r.case.id, r.problems) for r in results if not r.passed]
    assert failed == []
    assert len(results) == 15
