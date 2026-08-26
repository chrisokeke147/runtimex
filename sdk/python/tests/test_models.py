"""Unit tests for the decision parsing and predicates."""

from __future__ import annotations

from runtimex import Decision, ALLOW, DENY, REQUIRE_APPROVAL, ALLOW_WITH_OBLIGATIONS


def test_permits_execution_matches_engine_vocabulary():
    assert Decision._from({"verdict": ALLOW}).permits_execution
    assert Decision._from({"verdict": ALLOW_WITH_OBLIGATIONS}).permits_execution
    assert not Decision._from({"verdict": DENY}).permits_execution
    assert not Decision._from({"verdict": REQUIRE_APPROVAL}).permits_execution


def test_permits_execution_is_computed_locally_not_from_allowed_flag():
    # A wire that says allowed=True but carries a non-permitting verdict must not
    # fool the predicate: the verdict is authoritative.
    d = Decision._from({"verdict": DENY, "allowed": True})
    assert not d.permits_execution


def test_partial_payload_parses_with_defaults():
    d = Decision._from({"verdict": ALLOW})
    assert d.reasons == ()
    assert d.obligations == ()
    assert d.approval is None
    assert d.risk.score == 0
    assert d.evidence.sequence == 0


def test_reason_codes_extracted_in_order():
    d = Decision._from(
        {
            "verdict": DENY,
            "reasons": [{"code": "IDENTITY.ROLE_MISMATCH"}, {"code": "TOOL.SENSITIVITY"}],
        }
    )
    assert d.reason_codes == ("IDENTITY.ROLE_MISMATCH", "TOOL.SENSITIVITY")
