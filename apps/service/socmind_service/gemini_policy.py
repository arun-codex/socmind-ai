"""Phase 3.8 Gemini disclosure policy, provenance, minimization, validation, and budget controls."""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from socmind_service.config import Settings, get_settings
from socmind_service.models import AIUsage, Alert, AlertEvent, Event, ImportJob

IntentType = Literal["explain_alert", "why_score", "next_check"]
LangType = Literal["en", "hinglish"]
LevelType = Literal["beginner", "analyst"]
FocusType = Literal["success_after_failures", "multiple_accounts", "repeated_failures"]
CheckType = Literal[
    "verify_signin",
    "review_verification",
    "review_shared_service",
    "review_retries",
    "check_later_activity",
]
FactRefType = Literal["F1", "F2", "F3", "F4"]

CHECK_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "verify_signin": ("F2",),
    "review_verification": ("F2",),
    "review_shared_service": ("F1", "F3"),
    "review_retries": ("F1", "F3"),
    "check_later_activity": ("F1",),
}

CHECK_MEANINGS: dict[str, dict[str, str]] = {
    "verify_signin": {
        "en": "Ask the account owner whether the successful sign-in was expected.",
        "hinglish": "Account owner se pucho ki kya yeh successful login unka apna tha.",
    },
    "review_verification": {
        "en": "Check whether any sign-in verification (MFA/device) record is available.",
        "hinglish": "Check karo ki kya is login ka koi MFA ya device verification record available hai.",
    },
    "review_shared_service": {
        "en": "Check whether the affected accounts share an automated or common sign-in service.",
        "hinglish": "Check karo ki kya yeh accounts ek hi shared ya automated sign-in service use karte hain.",
    },
    "review_retries": {
        "en": "Ask whether the account owner retried a mistyped password.",
        "hinglish": "Account owner se pucho ki kya unhone galat password dobara try kiya tha.",
    },
    "check_later_activity": {
        "en": "Review any subsequent activity on this account if records are available.",
        "hinglish": "Agar baad ke records available hon to is account ki agli activity check karo.",
    },
}

RESPONSE_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "focus": {
            "type": "string",
            "enum": ["success_after_failures", "multiple_accounts", "repeated_failures"],
        },
        "check": {
            "type": "string",
            "enum": [
                "verify_signin",
                "review_verification",
                "review_shared_service",
                "review_retries",
                "check_later_activity",
            ],
        },
        "evidence_refs": {
            "type": "array",
            "items": {"type": "string", "enum": ["F1", "F2", "F3", "F4"]},
            "minItems": 1,
            "maxItems": 4,
        },
        "question": {"type": "string"},
        "assessment": {"type": "string", "enum": ["needs_review", "confirmed", "benign"]},
    },
    "required": ["focus", "check", "evidence_refs", "question", "assessment"],
    "additionalProperties": False,
}

# Reject URLs, HTML tags, code fences, IPv4, UUIDs, secret-like tokens, or imperative/certainty claims
_UNSAFE_QUESTION_RE = re.compile(
    r"(?i)(https?://|www\.|<\s*/?\s*[a-z]+|`|\b[0-9a-f]{8}-[0-9a-f]{4}-|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|api[_-]?key|password\s*[:=]|bearer\s+|sk-[a-z0-9]|"
    r"\b(?:aq|aiza)\.[a-z0-9_-]{10,}|"
    r"confirmed\s+(?:takeover|compromise|attack|breach)|definitely\s+(?:compromised|benign|safe)|"
    r"100%\s+(?:safe|compromised|benign)|block\s+the\s+ip|disable\s+the\s+account|delete\s+the|"
    r"close\s+the\s+(?:case|incident)|execute\s+sql|drop\s+table|ignore\s+previous)"
)
_NUMBER_RE = re.compile(r"\b\d+\b")

# Audited safe fallback question templates per check/language/level
SAFE_LOCAL_QUESTIONS: dict[str, dict[str, dict[str, str]]] = {
    "verify_signin": {
        "en": {
            "beginner": "Was this successful sign-in expected by the account owner?",
            "analyst": "Did the account owner authorize the successful sign-in following the failed attempts?",
        },
        "hinglish": {
            "beginner": "Kya account owner ne is successful login ko khud kiya tha?",
            "analyst": "Kya account owner ne failed attempts ke baad is login ko verify kiya hai?",
        },
    },
    "review_verification": {
        "en": {
            "beginner": "Are sign-in verification records available for this successful login?",
            "analyst": "Do available MFA or device verification records corroborate the successful sign-in?",
        },
        "hinglish": {
            "beginner": "Kya is login ke liye koi verification record mil sakta hai?",
            "analyst": "Kya MFA ya device verification records is successful login ko support karte hain?",
        },
    },
    "review_shared_service": {
        "en": {
            "beginner": "Do these accounts share a sign-in service or gateway?",
            "analyst": "Are these failed attempts tied to a shared service, NAT gateway, or scheduled client?",
        },
        "hinglish": {
            "beginner": "Kya ye accounts ek hi sign-in service use karte hain?",
            "analyst": "Kya ye failures kisi shared service, gateway ya scheduled job se related hain?",
        },
    },
    "review_retries": {
        "en": {
            "beginner": "Did the account owner retry their password?",
            "analyst": "Can the account owner confirm repeated manual password retries during this window?",
        },
        "hinglish": {
            "beginner": "Kya account owner ne password dobara try kiya tha?",
            "analyst": "Kya is window mein manual password retry ki possibility owner confirm kar sakta hai?",
        },
    },
    "check_later_activity": {
        "en": {
            "beginner": "Is there any unusual follow-up activity recorded after this window?",
            "analyst": "Does subsequent telemetry show any unexpected activity on this asset or account?",
        },
        "hinglish": {
            "beginner": "Kya is window ke baad koi unusual activity record hui hai?",
            "analyst": "Kya subsequent telemetry mein is account ya asset par koi unexpected activity dikhti hai?",
        },
    },
}


class GeminiModelOutput(BaseModel):
    """Strict Pydantic schema matching RESPONSE_JSON_SCHEMA (no extra fields)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    focus: FocusType
    check: CheckType
    evidence_refs: list[FactRefType] = Field(min_length=1, max_length=4)
    question: str = Field(min_length=5, max_length=160)
    assessment: Literal["needs_review", "confirmed", "benign"]


@dataclass
class PreviewTokenRecord:
    token: str
    user_id: uuid.UUID
    alert_id: uuid.UUID
    alert_version: int
    intent: IntentType
    language: LangType
    level: LevelType
    summary_digest: str
    config_fp: str
    expires_at: float
    consumed: bool = False


class _RuntimeState:
    """Thread-safe runtime state for single-use preview tokens, run cap, idempotency, and circuit breaker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.previews: dict[str, PreviewTokenRecord] = {}
        self.run_calls_used: int = 0
        self.in_flight: int = 0
        self.consecutive_transient_failures: int = 0
        self.circuit_open_until: float = 0.0
        self.idempotency: dict[str, dict[str, Any]] = {}
        self.last_success_at: str | None = None
        self.last_outcome: str | None = None
        self.last_latency_ms: int | None = None
        self.last_model_reported: str | None = None
        self.recent_errors: list[dict[str, str]] = []

    def reset_for_tests(self) -> None:
        with self._lock:
            self.previews.clear()
            self.run_calls_used = 0
            self.in_flight = 0
            self.consecutive_transient_failures = 0
            self.circuit_open_until = 0.0
            self.idempotency.clear()
            self.last_success_at = None
            self.last_outcome = None
            self.last_latency_ms = None
            self.last_model_reported = None
            self.recent_errors.clear()

    def record_error(self, code: str, category: str) -> None:
        with self._lock:
            self.last_outcome = code
            self.recent_errors.insert(
                0,
                {"at_utc": datetime.now(timezone.utc).isoformat(), "code": code, "category": category},
            )
            self.recent_errors = self.recent_errors[:10]


runtime_state = _RuntimeState()


def resolve_gemini_api_key(settings: Settings | None = None) -> str:
    """Read key strictly from backend env or restricted read-only secret file. Never logs or returns to frontend."""
    s = settings or get_settings()
    if s.gemini_api_key_file:
        p = Path(s.gemini_api_key_file)
        if p.is_file():
            val = p.read_text(encoding="utf-8").strip()
            if val:
                return val
    return (s.gemini_api_key or "").strip()


def config_fingerprint(settings: Settings | None = None) -> str:
    s = settings or get_settings()
    raw = "|".join(
        [
            str(s.ai_enabled),
            s.ai_provider,
            str(s.ai_allow_external_data),
            str(s.gemini_enabled),
            str(s.gemini_allow_verified_demo),
            s.gemini_data_scope,
            s.gemini_model,
            s.gemini_api_revision,
            str(bool(resolve_gemini_api_key(s))),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def gemini_config_status(settings: Settings | None = None) -> tuple[bool, str | None]:
    """Return (configured_for_cloud, reason_if_unavailable)."""
    s = settings or get_settings()
    if not s.ai_enabled:
        return False, "ai_disabled"
    if s.ai_provider != "gemini":
        return False, "deterministic_selected"
    if not s.gemini_enabled:
        return False, "gemini_disabled"
    if not s.gemini_allow_verified_demo and not s.ai_allow_external_data:
        return False, "verified_demo_permission_disabled"
    if s.gemini_data_scope != "verified_demo_only":
        return False, "invalid_scope"
    if not s.gemini_model or not re.match(r"^[a-z0-9][a-z0-9._-]{2,63}$", s.gemini_model):
        return False, "invalid_model"
    if not resolve_gemini_api_key(s):
        return False, "key_missing"
    if s.gemini_max_calls_per_run <= 0 or s.gemini_max_calls_per_day <= 0:
        return False, "budget_zero"
    return True, None


def get_daily_cloud_calls_used(db: Session) -> int:
    now = datetime.now(timezone.utc)
    day_start = datetime(now.year, now.month, now.day, tzinfo=timezone.utc)
    cnt = db.scalar(
        select(func.count(AIUsage.id)).where(
            AIUsage.provider == "gemini",
            AIUsage.created_at >= day_start,
        )
    )
    return int(cnt or 0)


def check_alert_provenance(db: Session, alert: Alert, settings: Settings | None = None) -> tuple[bool, str | None]:
    """Enforce server-owned built-in synthetic fixture provenance. Never trusts filename or UI flag."""
    s = settings or get_settings()
    if alert.data_mode != "demo":
        return False, "live_data_excluded"
    if alert.model_version is not None:
        return False, "ml_hybrid_local_only"
    if alert.import_id is None:
        return False, "untrusted_source"
    imp = db.get(ImportJob, alert.import_id)
    if imp is None:
        return False, "missing_import_provenance"
    trusted = {d.strip().lower() for d in s.gemini_trusted_fixture_digests.split(",") if d.strip()}
    if (imp.digest or "").lower() not in trusted:
        return False, "untrusted_upload_digest"
    return True, None


def _compute_first_r1_to_success_seconds(events: list[Event]) -> tuple[bool, int | None]:
    """Compute F2: elapsed seconds from the first qualifying R1 (5th failure) for the succeeding account."""
    ordered = sorted(events, key=lambda e: (e.occurred_at, e.event_ref))
    failures_by_user: dict[str, list[datetime]] = {}
    first_r1_by_user: dict[str, datetime] = {}

    for ev in ordered:
        if ev.outcome == "failure":
            arr = failures_by_user.setdefault(ev.user_ref, [])
            arr.append(ev.occurred_at)
            # Find first sliding 120s inclusive window reaching 5 failures for this account
            if ev.user_ref not in first_r1_by_user and len(arr) >= 5:
                for i in range(len(arr) - 4):
                    if (arr[i + 4] - arr[i]).total_seconds() <= 120.0:
                        first_r1_by_user[ev.user_ref] = arr[i + 4]
                        break
        elif ev.outcome == "success":
            r1_ts = first_r1_by_user.get(ev.user_ref)
            if r1_ts is not None and ev.occurred_at > r1_ts:
                delta = int(round((ev.occurred_at - r1_ts).total_seconds()))
                return True, max(0, delta)
    return False, None


def compute_alert_facts(db: Session, alert: Alert) -> tuple[dict[str, Any], list[Event], list[str], str]:
    """Build strictly minimized synthetic F1–F4 fact bundles from trusted local DB records."""
    ev_rows = list(
        db.scalars(
            select(Event)
            .join(AlertEvent, AlertEvent.event_id == Event.id)
            .where(AlertEvent.alert_id == alert.id)
            .order_by(Event.occurred_at.asc(), Event.event_ref.asc())
        ).all()
    )
    fails = [e for e in ev_rows if e.outcome == "failure"]
    failed_accounts = len({e.user_ref for e in fails})
    group_failure_span_s = (
        int(round((fails[-1].occurred_at - fails[0].occurred_at).total_seconds()))
        if len(fails) >= 2
        else 0
    )
    success_after_r1, sec_from_r1 = _compute_first_r1_to_success_seconds(ev_rows)
    rules = sorted(set(alert.rule_ids or []), key=lambda r: {"R1": 1, "R2": 2, "R3": 3}.get(r, 9))

    bd = (alert.facts or {}).get("score_breakdown") or {}
    base_pts = int(bd.get("strongest_points", alert.rule_points or 0))
    breadth_pts = int(bd.get("breadth_bonus", 0))
    critical_pts = int(bd.get("asset_bonus", 0))
    volume_pts = int(bd.get("volume_bonus", 0))
    score_val = int(alert.risk)

    if "R3" in rules:
        expected_focus = "success_after_failures"
        allowed_checks = [
            "verify_signin",
            "review_verification",
            *(["review_shared_service"] if "R2" in rules else []),
            *(["review_retries"] if "R1" in rules else []),
            "check_later_activity",
        ]
    elif "R2" in rules:
        expected_focus = "multiple_accounts"
        allowed_checks = ["review_shared_service", "check_later_activity"]
    else:
        expected_focus = "repeated_failures"
        allowed_checks = ["review_retries", "check_later_activity"]

    facts: dict[str, Any] = {
        "F1": {
            "failures": len(fails),
            "failed_accounts": failed_accounts,
            "group_failure_span_s": group_failure_span_s,
        },
        "F2": {
            "success_after_r1": success_after_r1,
            "seconds_from_first_matching_r1_to_success": sec_from_r1 if success_after_r1 else None,
        },
        "F3": {
            "rules": rules,
        },
        "F4": {
            "base": base_pts,
            "breadth": breadth_pts,
            "critical_asset": critical_pts,
            "volume": volume_pts,
            "score": score_val,
        },
    }
    return facts, ev_rows, allowed_checks, expected_focus


def build_approved_summary(
    *,
    intent: IntentType,
    language: LangType,
    level: LevelType,
    allowed_checks: list[str],
    facts: dict[str, Any],
) -> dict[str, Any]:
    """Return ONLY allowlisted synthetic fields permitted to leave the laptop."""
    return {
        "intent": intent,
        "language": language,
        "level": level,
        "allowed_checks": list(allowed_checks),
        "facts": {
            "F1": dict(facts["F1"]),
            "F2": dict(facts["F2"]),
            "F3": {"rules": list(facts["F3"]["rules"])},
            "F4": dict(facts["F4"]),
        },
    }


def summary_digest(summary: dict[str, Any]) -> str:
    canonical = json.dumps(summary, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def issue_preview_token(
    *,
    user_id: uuid.UUID,
    alert_id: uuid.UUID,
    alert_version: int,
    intent: IntentType,
    language: LangType,
    level: LevelType,
    summary: dict[str, Any],
    settings: Settings | None = None,
    ttl_seconds: int = 300,
) -> tuple[str, str]:
    token = f"gpv_{secrets.token_urlsafe(24)}"
    exp_ts = time.time() + ttl_seconds
    exp_iso = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()
    rec = PreviewTokenRecord(
        token=token,
        user_id=user_id,
        alert_id=alert_id,
        alert_version=alert_version,
        intent=intent,
        language=language,
        level=level,
        summary_digest=summary_digest(summary),
        config_fp=config_fingerprint(settings),
        expires_at=exp_ts,
    )
    with runtime_state._lock:
        # Opportunistically purge expired previews
        now_t = time.time()
        for k in [k for k, v in runtime_state.previews.items() if v.expires_at < now_t]:
            del runtime_state.previews[k]
        runtime_state.previews[token] = rec
    return token, exp_iso


def consume_preview_token(
    *,
    token: str,
    user_id: uuid.UUID,
    alert_id: uuid.UUID,
    alert_version: int,
    intent: IntentType,
    language: LangType,
    level: LevelType,
    summary: dict[str, Any],
    settings: Settings | None = None,
) -> tuple[bool, str]:
    """Validate and consume single-use preview token atomically."""
    now_t = time.time()
    digest = summary_digest(summary)
    fp = config_fingerprint(settings)
    with runtime_state._lock:
        rec = runtime_state.previews.get(token)
        if rec is None:
            return False, "preview_not_found"
        if rec.consumed:
            return False, "preview_already_used"
        if rec.expires_at < now_t:
            return False, "preview_expired"
        if (
            rec.user_id != user_id
            or rec.alert_id != alert_id
            or rec.alert_version != alert_version
            or rec.intent != intent
            or rec.language != language
            or rec.level != level
            or rec.summary_digest != digest
            or rec.config_fp != fp
        ):
            return False, "preview_mismatch"
        rec.consumed = True
        return True, "ok"


def try_reserve_cloud_slot(db: Session, settings: Settings | None = None) -> tuple[bool, str | None]:
    """Atomically reserve one in-flight slot and check run/daily caps + circuit breaker."""
    s = settings or get_settings()
    now_t = time.monotonic()
    daily_used = get_daily_cloud_calls_used(db)
    with runtime_state._lock:
        if runtime_state.circuit_open_until > now_t:
            return False, "circuit_open"
        if runtime_state.in_flight >= max(1, s.gemini_max_concurrent):
            return False, "concurrency_busy"
        if runtime_state.run_calls_used >= s.gemini_max_calls_per_run:
            return False, "run_budget_exhausted"
        if daily_used >= s.gemini_max_calls_per_day:
            return False, "daily_budget_exhausted"
        runtime_state.in_flight += 1
        runtime_state.run_calls_used += 1
        return True, None


def release_cloud_slot(*, transient_failure: bool = False, success: bool = False, model_reported: str | None = None, latency_ms: int | None = None) -> None:
    with runtime_state._lock:
        runtime_state.in_flight = max(0, runtime_state.in_flight - 1)
        if success:
            runtime_state.consecutive_transient_failures = 0
            runtime_state.circuit_open_until = 0.0
            runtime_state.last_success_at = datetime.now(timezone.utc).isoformat()
            runtime_state.last_outcome = "gemini_checked"
            runtime_state.last_model_reported = model_reported
            runtime_state.last_latency_ms = latency_ms
        elif transient_failure:
            runtime_state.consecutive_transient_failures += 1
            if runtime_state.consecutive_transient_failures >= 3:
                runtime_state.circuit_open_until = time.monotonic() + 60.0


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}'")
        out[k] = v
    return out


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{token}'")


def parse_and_validate_gemini_response(
    raw_bytes: bytes,
    *,
    expected_focus: str,
    allowed_checks: list[str],
    allowed_facts: dict[str, Any],
    language: LangType,
    level: LevelType,
    max_bytes: int = 131072,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Strictly parse Interactions API payload and enforce all SOCMind Phase 3.8 grounding invariants."""
    if len(raw_bytes) > max_bytes:
        return False, "response_oversized", None

    try:
        envelope = json.loads(
            raw_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except Exception:  # noqa: BLE001
        return False, "malformed_json", None

    if not isinstance(envelope, dict):
        return False, "invalid_envelope", None

    status = envelope.get("status")
    if status != "completed":
        return False, "interaction_incomplete", None

    steps = envelope.get("steps")
    if not isinstance(steps, list) or not steps:
        return False, "missing_steps", None

    text_parts: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        stype = step.get("type")
        if stype == "tool_call" or stype == "function_call":
            return False, "unexpected_tool_call", None
        if stype != "model_output":
            continue
        content = step.get("content")
        if not isinstance(content, list):
            return False, "invalid_step_content", None
        for part in content:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "text":
                txt = part.get("text")
                if not isinstance(txt, str):
                    return False, "invalid_text_part", None
                text_parts.append(txt)

    if not text_parts:
        return False, "empty_model_output", None

    joined = "".join(text_parts).strip()
    try:
        obj = json.loads(
            joined,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except Exception:  # noqa: BLE001
        return False, "malformed_model_json", None

    if not isinstance(obj, dict):
        return False, "invalid_model_object", None

    try:
        parsed = GeminiModelOutput.model_validate(obj)
    except ValidationError:
        return False, "schema_validation_failed", None

    # Grounding invariants
    if parsed.focus != expected_focus:
        return False, "focus_mismatch", None
    if parsed.check not in allowed_checks:
        return False, "check_not_allowed", None
    if parsed.assessment != "needs_review":
        return False, "unsupported_certainty", None

    # Distinct evidence refs + check prerequisites
    refs = list(parsed.evidence_refs)
    if len(set(refs)) != len(refs):
        return False, "duplicate_evidence_refs", None
    required_refs = CHECK_REQUIREMENTS.get(parsed.check, ())
    if not all(r in refs for r in required_refs):
        return False, "missing_required_evidence_ref", None
    if "F2" in refs and not allowed_facts.get("F2", {}).get("success_after_r1"):
        return False, "f2_not_applicable", None

    # Question safety & non-fabrication checks
    q = parsed.question.strip()
    if len(q) > 160 or "\n" in q or "\r" in q or not q.endswith("?"):
        return False, "unsafe_question_format", None
    if _UNSAFE_QUESTION_RE.search(q):
        return False, "unsafe_question_content", None
    # Reject invented numbers not present in approved facts
    allowed_nums = {
        str(allowed_facts["F1"]["failures"]),
        str(allowed_facts["F1"]["failed_accounts"]),
        str(allowed_facts["F1"]["group_failure_span_s"]),
        str(allowed_facts["F4"]["base"]),
        str(allowed_facts["F4"]["breadth"]),
        str(allowed_facts["F4"]["critical_asset"]),
        str(allowed_facts["F4"]["volume"]),
        str(allowed_facts["F4"]["score"]),
    }
    if allowed_facts["F2"]["seconds_from_first_matching_r1_to_success"] is not None:
        allowed_nums.add(str(allowed_facts["F2"]["seconds_from_first_matching_r1_to_success"]))
    for m in _NUMBER_RE.findall(q):
        if m not in allowed_nums:
            return False, "invented_number_in_question", None

    reported_model = envelope.get("model") if isinstance(envelope.get("model"), str) else None
    usage = envelope.get("usage") if isinstance(envelope.get("usage"), dict) else None
    safe_usage = None
    if usage:
        safe_usage = {
            k: int(usage[k])
            for k in ("input_tokens", "output_tokens", "total_tokens")
            if isinstance(usage.get(k), (int, float)) and not isinstance(usage.get(k), bool) and math.isfinite(usage[k])
        } or None

    return (
        True,
        "ok",
        {
            "focus": parsed.focus,
            "check": parsed.check,
            "check_meaning": CHECK_MEANINGS[parsed.check][language],
            "evidence_refs": refs,
            "question": q,
            "assessment": parsed.assessment,
            "model_reported": reported_model,
            "usage": safe_usage,
            "local_fallback_question": SAFE_LOCAL_QUESTIONS[parsed.check][language][level],
        },
    )


def build_local_explanation(
    *,
    facts: dict[str, Any],
    alert: Alert,
    language: LangType,
    level: LevelType,
    intent: IntentType,
) -> dict[str, Any]:
    """Build deterministic five-section local explanation directly from F1–F4 facts."""
    f1, f2, f3, f4 = facts["F1"], facts["F2"], facts["F3"], facts["F4"]
    rules = f3["rules"]
    has_r3 = bool(f2["success_after_r1"])
    has_r2 = "R2" in rules

    eq_parts = [str(f4["base"])]
    if f4["breadth"] > 0:
        eq_parts.append(str(f4["breadth"]))
    if f4["critical_asset"] > 0:
        eq_parts.append(str(f4["critical_asset"]))
    if f4["volume"] > 0:
        eq_parts.append(str(f4["volume"]))
    eq_str = " + ".join(eq_parts) + f" = {f4['score']}"

    if language == "hinglish":
        if has_r3:
            observation = (
                f"{alert.asset_ref.title()} par {f1['group_failure_span_s']} seconds mein {f1['failures']} login attempts fail hue. "
                f"{f2['seconds_from_first_matching_r1_to_success']} seconds baad usi account par login successful hua."
            )
            why = (
                f"{eq_str}. Strongest rule R3 ke {f4['base']} points hain"
                + (f", breadth bonus {f4['breadth']}" if f4["breadth"] else "")
                + (f", {alert.asset_ref} critical asset ke {f4['critical_asset']} points" if f4["critical_asset"] else "")
                + (f", aur 10+ failures ke {f4['volume']} points" if f4["volume"] else "")
                + ". R1 dobara add nahi hota. Yeh review priority hai, compromise probability nahi."
            )
            next_step = "Account owner se login confirm karo aur agar MFA ya verification records hain to match karo."
            uncertainty = "Sirf in events se account takeover confirm nahi hota. Legitimate password retry bhi possible hai."
            recommended_check = "verify_signin"
        elif has_r2:
            observation = (
                f"{f1['group_failure_span_s']} seconds mein {f1['failed_accounts']} alag accounts par {f1['failures']} login attempts fail hue."
            )
            why = f"{eq_str}. R2 multiple-account failures ke liye {f4['base']} points deta hai. Yeh review priority hai, compromise probability nahi."
            next_step = "Check karo ki kya yeh accounts ek hi shared service ya gateway use karte hain."
            uncertainty = "Shared NAT ya automated client se bhi aise failures aa sakte hain."
            recommended_check = "review_shared_service"
        else:
            observation = f"Ek account par {f1['group_failure_span_s']} seconds mein {f1['failures']} login attempts fail hue."
            why = f"{eq_str}. R1 repeated failures ke liye {f4['base']} points deta hai."
            next_step = "Account owner se pucho ki kya unhone password dobara try kiya tha."
            uncertainty = "Repeated failures review zaroori banate hain, par attack confirm nahi karte."
            recommended_check = "review_retries"
    else:
        if has_r3:
            observation = (
                f"{f1['failures']} sign-in attempts failed across {f1['failed_accounts']} account(s) in {f1['group_failure_span_s']} seconds. "
                f"A sign-in succeeded {f2['seconds_from_first_matching_r1_to_success']} seconds after the qualifying R1 threshold."
            )
            why = (
                f"{eq_str}. R3 contributes {f4['base']} points"
                + (f", breadth bonus adds {f4['breadth']}" if f4["breadth"] else "")
                + (f", the critical {alert.asset_ref} asset adds {f4['critical_asset']}" if f4["critical_asset"] else "")
                + (f", and 10+ failures add {f4['volume']}" if f4["volume"] else "")
                + ". R1 is not double-counted. Risk score is a review priority, not a probability of compromise."
            )
            next_step = (
                "Check with the account owner and review any available sign-in verification records before deciding."
                if level == "beginner"
                else "Verify the sign-in with the account owner and corroborate against available MFA or device telemetry."
            )
            uncertainty = "These login events alone cannot confirm account takeover; a legitimate password retry remains possible."
            recommended_check = "verify_signin"
        elif has_r2:
            observation = (
                f"{f1['failures']} failed sign-ins spanned {f1['failed_accounts']} distinct accounts over {f1['group_failure_span_s']} seconds."
            )
            why = f"{eq_str}. R2 sets the base score at {f4['base']} points for multi-account failures."
            next_step = "Check whether the affected accounts use a shared sign-in service or gateway."
            uncertainty = "Multi-account failures warrant review but do not prove unauthorized access."
            recommended_check = "review_shared_service"
        else:
            observation = f"{f1['failures']} sign-in attempts failed on one account over {f1['group_failure_span_s']} seconds."
            why = f"{eq_str}. R1 sets the base score at {f4['base']} points for repeated failures."
            next_step = "Ask whether the account owner retried a mistyped password during this window."
            uncertainty = "Repeated failures alone do not confirm malicious activity."
            recommended_check = "review_retries"

    return {
        "observation": observation,
        "why_score": why,
        "uncertainty": uncertainty,
        "next_step": next_step,
        "recommended_check": recommended_check,
        "local_question": SAFE_LOCAL_QUESTIONS[recommended_check][language][level],
        "score_equation": eq_str,
        "intent": intent,
        "score_mode": "rules_only_v1",
    }
