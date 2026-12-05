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
        abuse_tickets=[{"ticket_id": "reg1", "jalur": "Abuse registrar", "ref_id": "TCK-123"}],
        screenshot_slots={"main", "deposit", "abuse_ticket_reg1__proof"},
        investigation={
            "cluster": {"total_domains": 4, "has_two_independent_classes": True},
            "payment_candidates": [{"metode": "Bank"}],
        },
        netra_configured=True,
        cooldown_remaining_s=0,
        now_utc=now,
    )
    assert res.ok is True
    assert res.blockers == ()
    assert res.warnings == ()


def test_dossier_guard_required_blockers() -> None:
    fresh = datetime.now(timezone.utc).isoformat()
    bad_seed = evaluate_dossier_guard(seed_domain="not a domain", selected_codes=["KLASTER_SIG1"], found_at=fresh)
    assert bad_seed.ok is False
    assert {b.code for b in bad_seed.blockers} == {"INVALID_SEED_DOMAIN"}

    no_codes = evaluate_dossier_guard(seed_domain="slot88.cfd", selected_codes=[], found_at=fresh)
    assert {b.code for b in no_codes.blockers} == {"NO_CLAIMS_SELECTED"}

    juri_only = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["PAY_DOSSIER"],
        found_at=fresh,
    )
    assert "NO_SCORABLE_CLAIMS" in {b.code for b in juri_only.blockers}

    missing_ref = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["ACT_TICKET"],
        found_at=fresh,
        abuse_tickets=[{"ref_id": ""}],
    )
    assert "ACT_MISSING_REF_ID" in {b.code for b in missing_ref.blockers}

    dropped_rev = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["KLASTER_SIG1"],
        found_at=fresh,
        previous_codes=["KLASTER_SIG2"],
        is_revision=True,
        next_revision=2,
    )
    assert {b.code for b in dropped_rev.blockers} == {"REVISION_DROPPED_CLAIMS"}
    assert dropped_rev.dropped_from_previous == ("KLASTER_SIG2",)

    rev_limit = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["KLASTER_SIG1"],
        found_at=fresh,
        previous_codes=["KLASTER_SIG1"],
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
        abuse_tickets=[{
            "ticket_id": "reg1",
            "jalur": "Abuse registrar",
            "ref_id": "TCK-1",
            "status": "Dibalas",
        }],
        screenshot_slots={"main", "abuse_ticket_reg1__reply"},
        found_at="2026-12-06T10:00:00+00:00",
        is_revision=True,
        next_revision=2,
        now_utc=datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc),
    )
    assert res.ok is True
    assert res.blockers == ()


def test_dossier_guard_requires_two_active_documented_routes_for_multirail() -> None:
    tickets = [
        {"ticket_id": "reg1", "jalur": "Abuse registrar", "ref_id": "REG-1", "status": "Terkirim"},
        {"ticket_id": "host1", "jalur": "Abuse hosting", "ref_id": "HOST-1", "status": "Dibalas"},
    ]
    valid = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "ACT_MULTIRAIL"],
        found_at=datetime.now(timezone.utc).isoformat(),
        abuse_tickets=tickets,
        screenshot_slots={"main", "abuse_ticket_reg1__sent", "abuse_ticket_host1__reply"},
    )
    assert valid.ok is True

    same_route = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "ACT_MULTIRAIL"],
        found_at=datetime.now(timezone.utc).isoformat(),
        abuse_tickets=[
            tickets[0],
            {"ticket_id": "reg2", "jalur": "Abuse registrar", "ref_id": "REG-2", "status": "Terkirim"},
        ],
        screenshot_slots={"main", "abuse_ticket_reg1__sent", "abuse_ticket_reg2__sent"},
    )
    assert "ACT_MULTIRAIL_EVIDENCE_REQUIRED" in {issue.code for issue in same_route.blockers}


def test_dossier_guard_requires_reply_status_for_act_ack() -> None:
    res = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "ACT_ACK"],
        found_at=datetime.now(timezone.utc).isoformat(),
        abuse_tickets=[{
            "ticket_id": "reg1",
            "jalur": "Abuse registrar",
            "ref_id": "REG-1",
            "status": "Terkirim",
        }],
        screenshot_slots={"main", "abuse_ticket_reg1__sent"},
    )
    assert "ACT_ACK_EVIDENCE_REQUIRED" in {issue.code for issue in res.blockers}


def test_dossier_guard_non_blocking_warnings_for_mistakes() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    stale_time = (now - timedelta(hours=25)).isoformat()
    res = evaluate_dossier_guard(
        seed_domain="slot88.cfd",
        selected_codes=["EVID_BASIC", "KLASTER_10", "PAY_BANK", "ACT_TICKET"],
        found_at=stale_time,
        abuse_tickets=[{"ticket_id": "reg1", "jalur": "Abuse registrar", "ref_id": "TCK-88"}],
        screenshot_slots=set(),
        investigation={"cluster": {"total_domains": 3, "has_two_independent_classes": False}},
        conflicting_dossier={"submission_id": "SUB-000001"},
        netra_configured=False,
        cooldown_remaining_s=125,
        now_utc=now,
    )
    assert res.ok is False
    blocker_codes = {b.code for b in res.blockers}
    assert {
        "MISSING_MAIN_SCREENSHOT",
        "MISSING_DEPOSIT_EVIDENCE",
        "CLUSTER_REQUIREMENT_UNMET",
    }.issubset(blocker_codes)
    assert "ACT_TICKET_EVIDENCE_REQUIRED" in blocker_codes
    assert "STALE_FOUND_AT" in blocker_codes
    warn_codes = {w.code for w in res.warnings}
    assert {
        "DUPLICATE_CLUSTER_OR_SEED",
        "NETRA_NOT_CONFIRMED",
        "COOLDOWN_ACTIVE",
    }.issubset(warn_codes)


def test_dossier_guard_requires_fresh_timezone_aware_found_at() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    common = {"seed_domain": "slot88.cfd", "selected_codes": ["EVID_ACTIVE"], "now_utc": now}

    missing = evaluate_dossier_guard(**common)
    assert "MISSING_FOUND_AT" in {issue.code for issue in missing.blockers}

    no_timezone = evaluate_dossier_guard(**common, found_at="2026-12-06T10:00:00")
    assert "INVALID_FOUND_AT" in {issue.code for issue in no_timezone.blockers}

    future = evaluate_dossier_guard(**common, found_at="2026-12-06T13:00:00+00:00")
    assert "FUTURE_FOUND_AT" in {issue.code for issue in future.blockers}

    stale = evaluate_dossier_guard(
        **common,
        found_at=(now - timedelta(hours=25)).isoformat(),
    )
    assert "STALE_FOUND_AT" in {issue.code for issue in stale.blockers}
