"""Pure Hackathon 303 Zero-Friction Pre-Flight Guard for dossier claims and evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from judol_hunter.domain.fingerprint import ITEM_CATALOG, normalize_seed_domain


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


def _parse_iso_age_hours(found_at: str, now_utc: datetime | None = None) -> float | None:
    raw = (found_at or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ref = now_utc or datetime.now(timezone.utc)
    return max(0.0, (ref - dt.astimezone(timezone.utc)).total_seconds() / 3600.0)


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
    """Evaluate zero-friction guardrails: only 4 fatal blockers + instant non-blocking reminders."""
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

    tickets = abuse_tickets or []
    has_ref_id = any(str(t.get("ref_id") or "").strip() for t in tickets if isinstance(t, dict))
    act_codes = [c for c in valid_selected if c.startswith("ACT_")]
    if act_codes and not has_ref_id:
        blockers.append(
            GuardIssue(
                code="ACT_MISSING_REF_ID",
                severity="blocker",
                message=f"Item {', '.join(act_codes)} butuh nomor tiket/aduan (ref_id) asli.",
                action_hint="focus_ref_id",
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

    # --- Non-blocking reminders (0 extra clicks required) ---
    shots = {str(s).strip().lower() for s in (screenshot_slots or []) if str(s).strip()}
    inv = investigation or {}
    cluster = inv.get("cluster") or {}
    selected_set = set(valid_selected)

    if "EVID_BASIC" in selected_set and "main" not in shots:
        warnings.append(
            GuardIssue(
                code="MISSING_MAIN_SCREENSHOT",
                severity="warning",
                message="Screenshot Utama (bar URL + jam OS) belum dipilih untuk EVID_BASIC.",
            )
        )

    pay_selected = [c for c in valid_selected if c.startswith("PAY_")]
    if pay_selected and "deposit" not in shots and not (inv.get("payment_candidates") or []):
        warnings.append(
            GuardIssue(
                code="MISSING_DEPOSIT_EVIDENCE",
                severity="warning",
                message=f"{', '.join(pay_selected)} dicentang tanpa Screenshot Deposit atau ekstraksi rekening otomatis.",
            )
        )

    if act_codes and "abuse" not in shots:
        warnings.append(
            GuardIssue(
                code="MISSING_ABUSE_SCREENSHOT",
                severity="warning",
                message="Screenshot konfirmasi tiket abuse belum dilampirkan untuk klaim ACT_*.",
            )
        )

    total_doms = int(cluster.get("total_domains") or 0)
    two_cls = bool(cluster.get("has_two_independent_classes"))
    if ("KLASTER_SIG2" in selected_set or "KLASTER_3" in selected_set) and inv and not two_cls:
        warnings.append(
            GuardIssue(
                code="CLUSTER_REQUIREMENT_UNMET",
                severity="warning",
                message="Klaster belum mencapai >=2 kelas sinyal independen untuk KLASTER_SIG2/KLASTER_3.",
            )
        )
    if "KLASTER_10" in selected_set and inv and total_doms < 10:
        warnings.append(
            GuardIssue(
                code="CLUSTER_REQUIREMENT_UNMET",
                severity="warning",
                message=f"KLASTER_10 dicentang, tetapi klaster saat ini baru {total_doms} domain.",
            )
        )

    age_h = _parse_iso_age_hours(found_at, now_utc=now_utc)
    if age_h is not None and age_h > 24.0:
        warnings.append(
            GuardIssue(
                code="STALE_FOUND_AT",
                severity="warning",
                message=f"Umur found_at ({age_h:.1f} jam) lewat batas 24 jam — disarankan klik Investigasi ulang.",
                action_hint="reinvestigate",
            )
        )
    elif age_h is not None and age_h >= 18.0:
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
