"""Unit tests for Hackathon 303 Zero-Friction Pre-Flight Guard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from judol_hunter.domain.dossier_guard import evaluate_dossier_guard


def test_dossier_guard_clean_pass() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    res = evaluate_dossier_guard(
        seed_domain="slot88indo.cfd",
        selected_codes=["EVID_BASIC", "KLASTER_SIG2", "PAY_BANK", "ACT_TICKET"],
        found_at="2026-12-06T10:00:00+00:00",
        abuse_tickets=[{"ref_id": "TCK-123"}],
        screenshot_slots={"main", "deposit", "abuse"},
        investigation={"cluster": {"total_domains": 4, "has_two_independent_classes": True}},
        netra_configured=True,
        cooldown_remaining_s=0,
        now_utc=now,
    )
    assert res.ok is True
    assert res.blockers == ()
    assert res.warnings == ()


def test_dossier_guard_four_fatal_blockers() -> None:
    bad_seed = evaluate_dossier_guard(seed_domain="not a domain", selected_codes=["EVID_BASIC"])
    assert bad_seed.ok is False
    assert {b.code for b in bad_seed.blockers} == {"INVALID_SEED_DOMAIN"}

    no_codes = evaluate_dossier_guard(seed_domain="slot88.cfd", selected_codes=[])
    assert {b.code for b in no_codes.blockers} == {"NO_CLAIMS_SELECTED"}

    missing_ref = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "ACT_TICKET"],
        abuse_tickets=[{"ref_id": ""}],
    )
    assert {b.code for b in missing_ref.blockers} == {"ACT_MISSING_REF_ID"}

    dropped_rev = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC"],
        previous_codes=["EVID_BASIC", "KLASTER_SIG2"],
        is_revision=True,
        next_revision=2,
    )
    assert {b.code for b in dropped_rev.blockers} == {"REVISION_DROPPED_CLAIMS"}
    assert dropped_rev.dropped_from_previous == ("KLASTER_SIG2",)

    rev_limit = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC"],
        previous_codes=["EVID_BASIC"],
        is_revision=True,
        next_revision=7,
        already_submitted=True,
    )
    assert {b.code for b in rev_limit.blockers} == {"REVISION_LIMIT_EXCEEDED"}


def test_dossier_guard_allows_act_milestone_upgrade_on_revision() -> None:
    res = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "ACT_ACK"],
        previous_codes=["EVID_BASIC", "ACT_TICKET"],
        abuse_tickets=[{"ref_id": "TCK-1"}],
        is_revision=True,
        next_revision=2,
    )
    assert res.ok is True
    assert res.blockers == ()


def test_dossier_guard_non_blocking_warnings_for_mistakes() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    stale_time = (now - timedelta(hours=25)).isoformat()
    res = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "KLASTER_10", "PAY_BANK", "ACT_TICKET"],
        found_at=stale_time,
        abuse_tickets=[{"ref_id": "TCK-88"}],
        screenshot_slots=set(),
        investigation={"cluster": {"total_domains": 3, "has_two_independent_classes": False}},
        conflicting_dossier={"submission_id": "SUB-000001"},
        netra_configured=False,
        cooldown_remaining_s=125,
        now_utc=now,
    )
    assert res.ok is True
    warn_codes = {w.code for w in res.warnings}
    assert {
        "MISSING_MAIN_SCREENSHOT",
        "MISSING_DEPOSIT_EVIDENCE",
        "MISSING_ABUSE_SCREENSHOT",
        "CLUSTER_REQUIREMENT_UNMET",
        "STALE_FOUND_AT",
        "DUPLICATE_CLUSTER_OR_SEED",
        "NETRA_NOT_CONFIRMED",
        "COOLDOWN_ACTIVE",
    }.issubset(warn_codes)
