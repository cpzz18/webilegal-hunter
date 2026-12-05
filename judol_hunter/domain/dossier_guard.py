"""Pure Hackathon 303 Zero-Friction Pre-Flight Guard for dossier claims and evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from judol_hunter.domain.fingerprint import ITEM_CATALOG, calculate_cluster_score, normalize_seed_domain


@dataclass(frozen=True, slots=True)
class GuardIssue:
    """Single validation blocker or non-blocking reminder surfaced in UI/API."""

    code: str
    severity: str  # "blocker" | "warning"
    message: str
    action_hint: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "action_hint": self.action_hint,
        }


@dataclass(frozen=True, slots=True)
class GuardResult:
    """Evaluated blockers and non-blocking reminders for a dossier build."""

    blockers: tuple[GuardIssue, ...]
    warnings: tuple[GuardIssue, ...]
    dropped_from_previous: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.blockers

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "blockers": [b.to_dict() for b in self.blockers],
            "warnings": [w.to_dict() for w in self.warnings],
            "dropped_from_previous": list(self.dropped_from_previous),
        }


def parse_found_at_age_hours(found_at: str, now_utc: datetime | None = None) -> float | None:
    raw = (found_at or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    ref = now_utc or datetime.now(timezone.utc)
    return (ref - dt.astimezone(timezone.utc)).total_seconds() / 3600.0


def _dropped_previous_claims(previous_codes: list[str], selected_codes: list[str]) -> list[str]:
    """Return prior claims missing in a revision while allowing ACT_* milestone upgrades."""
    prev_clean = [c for c in dict.fromkeys(previous_codes) if c in ITEM_CATALOG]
    if not prev_clean:
        return []
    curr_set = {c for c in selected_codes if c in ITEM_CATALOG}
    dropped = [c for c in prev_clean if not c.startswith("ACT_") and c not in curr_set]

    prev_acts = [c for c in prev_clean if c.startswith("ACT_")]
    if prev_acts:
        prev_max_pts = max(ITEM_CATALOG[c][0] for c in prev_acts)
        curr_acts = [c for c in curr_set if c.startswith("ACT_")]
        curr_max_pts = max((ITEM_CATALOG[c][0] for c in curr_acts), default=-1)
        if curr_max_pts < prev_max_pts:
            dropped.extend(c for c in prev_acts if ITEM_CATALOG[c][0] > curr_max_pts)
    return dropped


def _ticket_has_evidence(ticket: dict[str, Any], screenshot_slots: set[str]) -> bool:
    ticket_id = str(ticket.get("ticket_id") or "").strip().lower()
    if ticket_id and any(slot.startswith(f"abuse_ticket_{ticket_id}__") for slot in screenshot_slots):
        return True
    if not ticket_id or ticket_id.startswith("legacy_"):
        return "abuse" in screenshot_slots or any(slot.startswith("abuse__") for slot in screenshot_slots)
    return False


def _active_ticket(ticket: dict[str, Any]) -> bool:
    return (
        bool(str(ticket.get("jalur") or "").strip())
        and bool(str(ticket.get("ref_id") or "").strip())
        and str(ticket.get("status") or "Terkirim").strip().casefold() != "selesai"
    )


def _route_key(route: str) -> str:
    normalized = " ".join(route.casefold().replace("/", " ").replace("-", " ").split())
    tokens = set(normalized.split())
    if "komdigi" in normalized or "trustpositif" in normalized:
        return "regulator"
    if "registrar" in normalized or "domain" in normalized:
        return "registrar"
    if "hosting" in normalized or "host" in normalized:
        return "hosting"
    if any(token in normalized for token in ("cdn", "waf", "cloudflare")):
        return "cdn"
    if any(token in normalized for token in ("payment", "gateway")) or "pg" in tokens:
        return "payment"
    if any(token in normalized for token in ("ads", "iklan", "platform", "store")):
        return "platform"
    return normalized


def evaluate_dossier_guard(
    *,
    seed_domain: str,
    selected_codes: list[str],
    found_at: str = "",
    abuse_tickets: list[dict[str, Any]] | None = None,
    screenshot_slots: set[str] | list[str] | None = None,
    investigation: dict[str, Any] | None = None,
    previous_codes: list[str] | None = None,
    is_revision: bool = False,
    next_revision: int = 1,
    already_submitted: bool = False,
    conflicting_dossier: dict[str, Any] | None = None,
    netra_configured: bool = True,
    cooldown_remaining_s: int = 0,
    now_utc: datetime | None = None,
) -> GuardResult:
    """Block dossiers that violate submission requirements and surface actionable reminders."""
    blockers: list[GuardIssue] = []
    warnings: list[GuardIssue] = []

    clean_seed = normalize_seed_domain(seed_domain)
    if not clean_seed:
        blockers.append(
            GuardIssue(
                code="INVALID_SEED_DOMAIN",
                severity="blocker",
                message="Seed domain kosong atau tidak valid (contoh valid: contoh-slot123.xyz).",
            )
        )

    valid_selected = [c for c in dict.fromkeys(c.strip() for c in selected_codes) if c in ITEM_CATALOG]
    if not valid_selected:
        blockers.append(
            GuardIssue(
                code="NO_CLAIMS_SELECTED",
                severity="blocker",
                message="Pilih minimal 1 item_code pada checklist Lampiran A.",
            )
        )
    age_h = parse_found_at_age_hours(found_at, now_utc=now_utc)
    if not str(found_at or "").strip():
        blockers.append(
            GuardIssue(
                code="MISSING_FOUND_AT",
                severity="blocker",
                message="found_at wajib diisi dengan waktu observasi ISO 8601 beserta zona waktu.",
            )
        )
    elif age_h is None:
        blockers.append(
            GuardIssue(
                code="INVALID_FOUND_AT",
                severity="blocker",
                message="found_at harus berupa waktu ISO 8601 yang valid dan menyertakan zona waktu.",
            )
        )
    elif age_h < 0:
        blockers.append(
            GuardIssue(
                code="FUTURE_FOUND_AT",
                severity="blocker",
                message="found_at tidak boleh berada di masa depan.",
            )
        )
    elif age_h > 24.0:
        blockers.append(
            GuardIssue(
                code="STALE_FOUND_AT",
                severity="blocker",
                message=f"found_at berumur {age_h:.1f} jam; batas submit adalah 24 jam.",
            )
        )

    tickets = [t for t in (abuse_tickets or []) if isinstance(t, dict)]
    act_codes = [c for c in valid_selected if c.startswith("ACT_")]
    referenced_tickets = [
        t for t in tickets
        if str(t.get("jalur") or "").strip() and str(t.get("ref_id") or "").strip()
    ]
    if act_codes and not referenced_tickets:
        blockers.append(
            GuardIssue(
                code="ACT_MISSING_REF_ID",
                severity="blocker",
                message=f"Item {', '.join(act_codes)} butuh jalur dan nomor tiket/aduan (ref_id) asli.",
            )
        )

    dropped_prev: list[str] = []
    if is_revision:
        if already_submitted and next_revision > 6:
            blockers.append(
                GuardIssue(
                    code="REVISION_LIMIT_EXCEEDED",
                    severity="blocker",
                    message="Batas maksimal 5 revisi bukti per submission telah tercapai.",
                )
            )
        dropped_prev = _dropped_previous_claims(previous_codes or [], valid_selected)
        if dropped_prev:
            blockers.append(
                GuardIssue(
                    code="REVISION_DROPPED_CLAIMS",
                    severity="blocker",
                    message=(
                        "Revisi dilarang menghapus bukti versi sebelumnya: "
                        + ", ".join(dropped_prev)
                    ),
                    action_hint="restore_previous_claims",
                )
            )

    shots = {str(s).strip().lower() for s in (screenshot_slots or []) if str(s).strip()}
    inv = investigation or {}
    cluster = inv.get("cluster") or {}
    selected_set = set(valid_selected)

    has_main = "main" in shots or any(slot.startswith("main__") for slot in shots)
    if "EVID_BASIC" in selected_set and not has_main:
        blockers.append(
            GuardIssue(
                code="MISSING_MAIN_SCREENSHOT",
                severity="blocker",
                message="EVID_BASIC membutuhkan screenshot utama yang menampilkan URL dan waktu.",
            )
        )
    pay_selected = [c for c in valid_selected if c.startswith("PAY_")]
    has_deposit = "deposit" in shots or any(slot.startswith("deposit__") for slot in shots)
    if pay_selected and not has_deposit and not (inv.get("payment_candidates") or []):
        blockers.append(
            GuardIssue(
                code="MISSING_DEPOSIT_EVIDENCE",
                severity="blocker",
                message=f"{', '.join(pay_selected)} dicentang tanpa Screenshot Deposit atau ekstraksi rekening otomatis.",
            )
        )

    total_doms = int(cluster.get("total_domains") or 0)
    two_cls = bool(cluster.get("has_two_independent_classes"))
    if ("KLASTER_SIG2" in selected_set or "KLASTER_3" in selected_set) and not two_cls:
        blockers.append(
            GuardIssue(
                code="CLUSTER_REQUIREMENT_UNMET",
                severity="blocker",
                message="Klaster belum mencapai >=2 kelas sinyal independen untuk KLASTER_SIG2/KLASTER_3.",
            )
        )
    if "KLASTER_3" in selected_set and total_doms < 3:
        blockers.append(
            GuardIssue(
                code="CLUSTER_REQUIREMENT_UNMET",
                severity="blocker",
                message=f"KLASTER_3 membutuhkan minimal 3 domain terverifikasi; saat ini {total_doms}.",
            )
        )
    if "KLASTER_10" in selected_set and total_doms < 10:
        blockers.append(
            GuardIssue(
                code="CLUSTER_REQUIREMENT_UNMET",
                severity="blocker",
                message=f"KLASTER_10 dicentang, tetapi klaster saat ini baru {total_doms} domain.",
            )
        )

    def ticket_for(
        *,
        route_match: Callable[[str], bool] | None = None,
        status_match: Callable[[str], bool] | None = None,
        outcome: str = "",
    ) -> list[dict[str, Any]]:
        return [
            t for t in referenced_tickets
            if _ticket_has_evidence(t, shots)
            and (route_match is None or route_match(str(t.get("jalur") or "")))
            and (status_match is None or status_match(str(t.get("status") or "Terkirim")))
            and (not outcome or str(t.get("outcome") or "") == outcome)
        ]

    action_requirements = (
        ("ACT_TICKET", ticket_for(), "ACT_TICKET membutuhkan tiket abuse beserta bukti pengiriman yang tertaut."),
        ("ACT_ADUAN", ticket_for(route_match=lambda route: "komdigi" in route.casefold() or "trustpositif" in route.casefold()), "ACT_ADUAN membutuhkan tiket Komdigi/TrustPositif dan bukti pengiriman."),
        ("ACT_ACK", ticket_for(status_match=lambda status: status.casefold() == "dibalas"), "ACT_ACK membutuhkan tiket berstatus Dibalas dan bukti balasan resmi."),
        ("ACT_AD", ticket_for(status_match=lambda status: status.casefold() in {"ditindaklanjuti", "selesai"}, outcome="ad_action"), "ACT_AD membutuhkan status tindak lanjut dan bukti bahwa iklan/app/payment gateway ditindak."),
        ("ACT_NXDOMAIN", ticket_for(status_match=lambda status: status.casefold() in {"ditindaklanjuti", "selesai"}, outcome="nxdomain"), "ACT_NXDOMAIN membutuhkan status tindak lanjut dan bukti NXDOMAIN atau 5xx permanen."),
        ("ACT_BLOCK", ticket_for(status_match=lambda status: status.casefold() in {"ditindaklanjuti", "selesai"}, outcome="block"), "ACT_BLOCK membutuhkan status tindak lanjut dan bukti blokir dari jejaring Indonesia."),
    )
    for code, matching_tickets, message in action_requirements:
        if code in act_codes and not matching_tickets:
            blockers.append(GuardIssue(code=f"{code}_EVIDENCE_REQUIRED", severity="blocker", message=message))

    if valid_selected and not calculate_cluster_score(valid_selected).valid_codes:
        blockers.append(
            GuardIssue(
                code="NO_SCORABLE_CLAIMS",
                severity="blocker",
                message="Klaim terpilih belum memenuhi gerbang skor; tambahkan item AUTO dan bukti dasar yang valid.",
            )
        )

    if "ACT_MULTIRAIL" in act_codes:
        active_with_proof = [t for t in referenced_tickets if _active_ticket(t) and _ticket_has_evidence(t, shots)]
        routes = {_route_key(str(t.get("jalur") or "")) for t in active_with_proof}
        if len(routes) < 2:
            blockers.append(
                GuardIssue(
                    code="ACT_MULTIRAIL_EVIDENCE_REQUIRED",
                    severity="blocker",
                    message="ACT_MULTIRAIL membutuhkan minimal dua jalur berbeda yang masih aktif, masing-masing dengan ref_id dan bukti.",
                )
            )

    if "ACT_FULL" in act_codes:
        takedowns = ticket_for(
            status_match=lambda status: status.casefold() in {"ditindaklanjuti", "selesai"},
            outcome="ad_action",
        )
        has_payment = bool(inv.get("payment_candidates")) or any(c.startswith("PAY_") for c in valid_selected)
        if total_doms < 10 or not has_payment or len(takedowns) < 2:
            blockers.append(
                GuardIssue(
                    code="ACT_FULL_EVIDENCE_REQUIRED",
                    severity="blocker",
                    message="ACT_FULL membutuhkan klaster >=10 domain, jalur pembayaran, dan minimal dua takedown terverifikasi.",
                )
            )

    mirrors = inv.get("mirror_links") or []
    if "LINK_ALT" in selected_set and len(mirrors) < 2:
        blockers.append(
            GuardIssue(
                code="LINK_ALT_EVIDENCE_REQUIRED",
                severity="blocker",
                message="LINK_ALT membutuhkan minimal dua mirror/link alternatif yang terdeteksi.",
            )
        )

    # --- Non-blocking reminders ---
    if age_h is not None and 18.0 <= age_h <= 24.0:
        warnings.append(
            GuardIssue(
                code="FOUND_AT_EXPIRING_SOON",
                severity="warning",
                message=f"Umur found_at ({age_h:.1f} jam) mendekati batas 24 jam.",
                action_hint="reinvestigate",
            )
        )

    if not is_revision and conflicting_dossier:
        cid = conflicting_dossier.get("submission_id", "")
        warnings.append(
            GuardIssue(
                code="DUPLICATE_CLUSTER_OR_SEED",
                severity="warning",
                message=(
                    f"Klaster/domain ini sudah ada di {cid}. Buat baru berisiko kredit 0,1x; "
                    f"lebih baik pakai mode Revisi."
                ),
                action_hint=f"switch_revision:{cid}",
            )
        )

    if not netra_configured:
        warnings.append(
            GuardIssue(
                code="NETRA_NOT_CONFIRMED",
                severity="warning",
                message="NETRA_API_KEY belum terdeteksi di .env — pastikan Netra DeepSeek aktif saat lomba resmi.",
            )
        )

    if not is_revision and cooldown_remaining_s > 0:
        mins, secs = divmod(int(cooldown_remaining_s), 60)
        warnings.append(
            GuardIssue(
                code="COOLDOWN_ACTIVE",
                severity="warning",
                message=f"Jeda submit 5 menit di portal masih tersisa {mins}m {secs:02d}s (draft tetap bisa di-generate).",
            )
        )

    return GuardResult(
        blockers=tuple(blockers),
        warnings=tuple(warnings),
        dropped_from_previous=tuple(dropped_prev),
    )
