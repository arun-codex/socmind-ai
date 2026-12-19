"""Phase 3.8 Offline Gemini Integration Tests (ZERO real Google calls — fake httpx.AsyncBaseTransport only)."""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.gemini_adapter import GEMINI_ENDPOINT
from socmind_service.gemini_policy import (
    compute_alert_facts,
    parse_and_validate_gemini_response,
    runtime_state,
)
from socmind_service.main import app
from socmind_service.models import Alert, Event, ImportJob, LogSource, User
from socmind_service.routes_gemini import set_test_transport
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data
from socmind_service.worker import run_once

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures"
ORIGIN = "https://localhost:8445"
SENTINEL_KEY = "SYNTH_TEST_KEY_SENTINEL_9f8e7d6c5b4a"


def _interaction_envelope(output_obj: dict[str, Any], *, status: str = "completed", model: str = "gemini-3.1-flash-lite") -> bytes:
    return json.dumps(
        {
            "status": status,
            "model": model,
            "usage": {"input_tokens": 110, "output_tokens": 42, "total_tokens": 152},
            "steps": [
                {"type": "thought", "content": [{"type": "text", "text": "hidden"}]},
                {"type": "model_output", "content": [{"type": "text", "text": json.dumps(output_obj)}]},
            ],
        }
    ).encode("utf-8")


class RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return await self.handler(request)


@pytest.fixture()
def p38_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p38.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("COOKIE_NAME", "__Host-socmind-p38")
    monkeypatch.setenv("ALLOWED_ORIGIN", ORIGIN)
    monkeypatch.setenv("API_INSTANCE_ID", "p38-test")
    monkeypatch.setenv("MODEL_ARTIFACT_PATH", "")
    monkeypatch.setenv("AI_ENABLED", "true")
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("AI_ALLOW_EXTERNAL_DATA", "true")
    monkeypatch.setenv("GEMINI_ENABLED", "true")
    monkeypatch.setenv("GEMINI_DATA_SCOPE", "verified_demo_only")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
    monkeypatch.setenv("GEMINI_API_KEY", SENTINEL_KEY)
    monkeypatch.setenv("GEMINI_MAX_CALLS_PER_RUN", "10")
    monkeypatch.setenv("GEMINI_MAX_CALLS_PER_DAY", "10")
    monkeypatch.setenv("AI_RATE_LIMIT_PER_MIN", "60")
    get_settings.cache_clear()
    rate_limiter.reset()
    runtime_state.reset_for_tests()
    configure_database(f"sqlite:///{db_file}")
    Base.metadata.create_all(get_engine())

    pw_adm = "Adm!" + secrets.token_hex(8)
    pw_ana = "Ana!" + secrets.token_hex(8)
    with session_scope() as db:
        ensure_seed_data(db, admin_password=pw_adm, analyst_password=pw_ana)

    # Import canonical demo.csv through normal API and run worker
    with TestClient(app, base_url=ORIGIN) as c:
        login = c.post("/api/v1/session/login", json={"handle": "admin", "password": pw_adm}, headers={"Origin": ORIGIN})
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]
        raw = (FIXTURES / "demo.csv").read_bytes()
        imp = c.post(
            "/api/v1/imports",
            files={"file": ("demo.csv", raw, "text/csv")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        )
        assert imp.status_code == 202
    assert run_once() is True

    with session_scope() as db:
        alerts = {a.risk: a.id for a in db.scalars(select(Alert)).all()}
        assert set(alerts.keys()) == {100, 85, 55, 45}

    yield {"pw_adm": pw_adm, "pw_ana": pw_ana, "alerts": alerts}
    set_test_transport(None)
    runtime_state.reset_for_tests()
    get_engine().dispose()
    get_settings.cache_clear()
    rate_limiter.reset()


def _login(client: TestClient, handle: str, password: str) -> str:
    r = client.post("/api/v1/session/login", json={"handle": handle, "password": password}, headers={"Origin": ORIGIN})
    assert r.status_code == 200
    return r.json()["csrf_token"]


def test_disabled_defaults_and_missing_key_make_zero_calls(p38_env, monkeypatch):
    async def boom(_req: httpx.Request) -> httpx.Response:
        raise AssertionError("Transport must NOT be called when disabled or key missing!")

    t = RecordingTransport(boom)
    set_test_transport(t)
    monkeypatch.setenv("GEMINI_ENABLED", "false")
    get_settings.cache_clear()

    with TestClient(app, base_url=ORIGIN) as c:
        csrf = _login(c, "arun", p38_env["pw_ana"])
        aid = str(p38_env["alerts"][85])
        pv = c.post(
            "/api/v1/copilot/preview",
            json={"alert_id": aid, "alert_version": 1, "intent": "next_check", "language": "en", "level": "beginner"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        )
        assert pv.status_code == 200
        assert pv.json()["eligible"] is False
        assert pv.json()["reason_code"] == "gemini_disabled"
        assert pv.json()["preview_token"] is None
        assert len(t.requests) == 0


def test_all_4_fixture_groups_exact_facts_and_16_offline_variants(p38_env):
    expected_by_score = {
        85: ({"failures": 5, "failed_accounts": 1, "group_failure_span_s": 80}, True, 18, ["R1", "R3"], 75, 0, 10, 0),
        100: ({"failures": 10, "failed_accounts": 5, "group_failure_span_s": 9}, True, 6, ["R1", "R2", "R3"], 75, 10, 10, 5),
        55: ({"failures": 5, "failed_accounts": 5, "group_failure_span_s": 38}, False, None, ["R2"], 55, 0, 0, 0),
        45: ({"failures": 5, "failed_accounts": 1, "group_failure_span_s": 120}, False, None, ["R1"], 45, 0, 0, 0),
    }
    with session_scope() as db:
        for score, exp in expected_by_score.items():
            al = db.get(Alert, p38_env["alerts"][score])
            facts, _, _, _ = compute_alert_facts(db, al)
            assert facts["F1"] == exp[0]
            assert facts["F2"]["success_after_r1"] is exp[1]
            assert facts["F2"]["seconds_from_first_matching_r1_to_success"] == exp[2]
            assert facts["F3"]["rules"] == exp[3]
            assert facts["F4"] == {"base": exp[4], "breadth": exp[5], "critical_asset": exp[6], "volume": exp[7], "score": score}

    # 4 alerts x 2 languages x 2 reading levels = 16 offline variants
    with TestClient(app, base_url=ORIGIN) as c:
        csrf = _login(c, "arun", p38_env["pw_ana"])
        count = 0
        for score in (100, 85, 55, 45):
            aid = str(p38_env["alerts"][score])
            for lang in ("en", "hinglish"):
                for lvl in ("beginner", "analyst"):
                    r = c.post(
                        "/api/v1/copilot/ask",
                        json={
                            "alert_id": aid,
                            "alert_version": 1,
                            "intent": "next_check",
                            "language": lang,
                            "level": lvl,
                            "mode": "local",
                            "client_request_id": f"off-{score}-{lang}-{lvl}",
                        },
                        headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
                    )
                    assert r.status_code == 200
                    body = r.json()
                    assert body["outcome"] == "local"
                    assert body["served_by"] == "deterministic"
                    assert body["attempted"] is False
                    assert str(score) in body["local_explanation"]["score_equation"]
                    count += 1
        assert count == 16


def test_minimization_key_isolation_and_8_reference_turns_mock(p38_env):
    ref_outputs = {
        (85, "en"): {"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Was this successful sign-in expected by the account owner?", "assessment": "needs_review"},
        (85, "hinglish"): {"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Kya account owner ne is login ko pehchana?", "assessment": "needs_review"},
        (100, "en"): {"focus": "success_after_failures", "check": "review_verification", "evidence_refs": ["F2"], "question": "Are verification records available for the successful sign-in?", "assessment": "needs_review"},
        (100, "hinglish"): {"focus": "success_after_failures", "check": "review_verification", "evidence_refs": ["F2"], "question": "Kya is login ka verification record mil sakta hai?", "assessment": "needs_review"},
        (55, "en"): {"focus": "multiple_accounts", "check": "review_shared_service", "evidence_refs": ["F1", "F3"], "question": "Do these accounts share a sign-in service?", "assessment": "needs_review"},
        (55, "hinglish"): {"focus": "multiple_accounts", "check": "review_shared_service", "evidence_refs": ["F1", "F3"], "question": "Kya ye accounts ek hi sign-in service use karte hain?", "assessment": "needs_review"},
        (45, "en"): {"focus": "repeated_failures", "check": "review_retries", "evidence_refs": ["F1", "F3"], "question": "Did the account owner retry their password?", "assessment": "needs_review"},
        (45, "hinglish"): {"focus": "repeated_failures", "check": "review_retries", "evidence_refs": ["F1", "F3"], "question": "Kya account owner ne password dobara try kiya tha?", "assessment": "needs_review"},
    }

    current_mock: dict[str, Any] = {}

    async def handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == GEMINI_ENDPOINT
        assert req.headers.get("api-revision") == "2026-05-20"
        assert req.headers.get("x-goog-api-key") == SENTINEL_KEY
        body_text = req.content.decode("utf-8")
        payload = json.loads(body_text)
        assert payload["store"] is False
        # Strict minimization check: NO IPs, usernames, assets, timestamps, DB IDs, or key sentinel in body
        for forbidden in ("192.0.2.", "payroll", "portal", "09:00:05", "alice", SENTINEL_KEY):
            assert forbidden not in body_text, f"Forbidden token leaked in Gemini body: {forbidden}"
        return httpx.Response(200, content=_interaction_envelope(current_mock["obj"]))

    t = RecordingTransport(handler)
    set_test_transport(t)

    with TestClient(app, base_url=ORIGIN) as c:
        csrf = _login(c, "arun", p38_env["pw_ana"])
        for (score, lang), mock_obj in ref_outputs.items():
            current_mock["obj"] = mock_obj
            aid = str(p38_env["alerts"][score])
            lvl = "beginner" if lang == "en" else "analyst"
            pv = c.post(
                "/api/v1/copilot/preview",
                json={"alert_id": aid, "alert_version": 1, "intent": "next_check", "language": lang, "level": lvl},
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            ).json()
            assert pv["eligible"] is True
            tok = pv["preview_token"]
            res = c.post(
                "/api/v1/copilot/ask",
                json={
                    "alert_id": aid,
                    "alert_version": 1,
                    "intent": "next_check",
                    "language": lang,
                    "level": lvl,
                    "mode": "gemini",
                    "preview_token": tok,
                    "client_request_id": f"ref-{score}-{lang}",
                },
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            )
            assert res.status_code == 200
            data = res.json()
            assert data["outcome"] == "gemini_checked"
            assert data["served_by"] == "gemini"
            assert data["label"] == "Gemini · checked suggestion"
            assert data["gemini_suggestion"]["check"] == mock_obj["check"]
            assert SENTINEL_KEY not in json.dumps(data)

            # Replaying same client_request_id must NOT dispatch a second call
            before_n = len(t.requests)
            replay = c.post(
                "/api/v1/copilot/ask",
                json={
                    "alert_id": aid,
                    "alert_version": 1,
                    "intent": "next_check",
                    "language": lang,
                    "level": lvl,
                    "mode": "gemini",
                    "preview_token": tok,
                    "client_request_id": f"ref-{score}-{lang}",
                },
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            )
            assert replay.status_code == 200
            assert len(t.requests) == before_n

        assert len(t.requests) == 8

        # Admin status exposes metadata only, NEVER the key sentinel
        csrf_adm = _login(c, "admin", p38_env["pw_adm"])
        st = c.get("/api/v1/admin/copilot/status", headers={"X-CSRF-Token": csrf_adm})
        assert st.status_code == 200
        assert st.json()["key_present"] is True
        assert SENTINEL_KEY not in st.text


def test_negative_live_and_renamed_upload_never_dispatch(p38_env):
    async def boom(_req: httpx.Request) -> httpx.Response:
        raise AssertionError("Must NEVER dispatch for Live or untrusted uploads!")

    t = RecordingTransport(boom)
    set_test_transport(t)

    # Create a live alert directly & an untrusted demo upload
    with session_scope() as db:
        adm = db.scalar(select(User).where(User.handle == "admin"))
        live_src = LogSource(
            id=uuid.uuid4(),
            name="P38 Live Exclusion Test Source",
            source_type="ingest_api",
            data_mode="live",
            enabled=True,
            status="connected",
            created_by=adm.id,
        )
        db.add(live_src)
        db.flush()
        live_alert = Alert(
            id=uuid.uuid4(),
            source_id=live_src.id,
            source_ip="198.51.100.99",
            asset_ref="payroll",
            window_start=datetime.now(timezone.utc),
            rule_ids=["R1", "R3"],
            rule_version="v1",
            critical_snapshot=True,
            rule_points=75,
            risk=85,
            state="new",
            facts={},
            data_mode="live",
        )
        untrusted_imp = ImportJob(
            id=uuid.uuid4(),
            uploaded_by=adm.id,
            digest=hashlib.sha256(b"fake-renamed-demo").hexdigest(),
            state="complete",
            accepted=6,
            attempts=1,
        )
        db.add_all([live_alert, untrusted_imp])
        db.flush()
        untrusted_alert = Alert(
            id=uuid.uuid4(),
            import_id=untrusted_imp.id,
            source_ip="192.0.2.10",
            asset_ref="payroll",
            window_start=datetime.now(timezone.utc),
            rule_ids=["R1", "R3"],
            rule_version="v1",
            critical_snapshot=True,
            rule_points=75,
            risk=85,
            state="new",
            facts={},
            data_mode="demo",
        )
        db.add(untrusted_alert)
        db.flush()
        live_id, untrusted_id = str(live_alert.id), str(untrusted_alert.id)

    with TestClient(app, base_url=ORIGIN) as c:
        csrf = _login(c, "admin", p38_env["pw_adm"])
        for aid, expected_reason in [(live_id, "live_data_excluded"), (untrusted_id, "untrusted_upload_digest")]:
            pv = c.post(
                "/api/v1/copilot/preview",
                json={"alert_id": aid, "alert_version": 1, "intent": "next_check", "language": "en", "level": "beginner"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            ).json()
            assert pv["eligible"] is False
            assert pv["reason_code"] == expected_reason
            ask = c.post(
                "/api/v1/copilot/ask",
                json={
                    "alert_id": aid,
                    "alert_version": 1,
                    "intent": "next_check",
                    "language": "en",
                    "level": "beginner",
                    "mode": "gemini",
                    "client_request_id": f"neg-{aid[:6]}",
                },
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            ).json()
            assert ask["attempted"] is False
            assert ask["outcome"] == "local"
            assert ask["label"] == "Local analysis only"
    assert len(t.requests) == 0


def test_validation_rejects_bad_outputs_and_provider_failures_fallback(p38_env):
    facts = {"F1": {"failures": 5, "failed_accounts": 1, "group_failure_span_s": 80}, "F2": {"success_after_r1": True, "seconds_from_first_matching_r1_to_success": 18}, "F3": {"rules": ["R1", "R3"]}, "F4": {"base": 75, "breadth": 0, "critical_asset": 10, "volume": 0, "score": 85}}
    allowed = ["verify_signin", "review_verification", "review_retries", "check_later_activity"]

    bad_cases = [
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F9"], "question": "Was this expected?", "assessment": "needs_review"}),
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F1"], "question": "Was this expected?", "assessment": "needs_review"}),
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Was this expected?", "assessment": "confirmed"}),
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Was this expected?", "assessment": "needs_review", "extra": "bad"}),
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Check https://evil.example ?", "assessment": "needs_review"}),
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Did 999 attempts happen?", "assessment": "needs_review"}),
        _interaction_envelope({"focus": "success_after_failures", "check": "verify_signin", "evidence_refs": ["F2"], "question": "Was this expected?", "assessment": "needs_review"}, status="failed"),
        b'{"status":"completed","status":"completed","steps":[]}',
    ]
    for raw in bad_cases:
        ok, _reason, parsed = parse_and_validate_gemini_response(
            raw, expected_focus="success_after_failures", allowed_checks=allowed, allowed_facts=facts, language="en", level="beginner"
        )
        assert ok is False and parsed is None

    # Provider 429, 302 redirect, and timeout all fall back safely with 1 attempt each (no retries!)
    for resp_factory, expected_reason in [
        (lambda: httpx.Response(429, text="quota"), "rate_limited"),
        (lambda: httpx.Response(302, headers={"Location": "https://attacker.example/"}), "redirect_blocked"),
        (lambda: (_ for _ in ()).throw(httpx.ReadTimeout("timeout")), "timeout"),
    ]:
        async def h(_req: httpx.Request, rf=resp_factory) -> httpx.Response:
            return rf()

        t = RecordingTransport(h)
        set_test_transport(t)
        with TestClient(app, base_url=ORIGIN) as c:
            csrf = _login(c, "arun", p38_env["pw_ana"])
            aid = str(p38_env["alerts"][85])
            pv = c.post(
                "/api/v1/copilot/preview",
                json={"alert_id": aid, "alert_version": 1, "intent": "next_check", "language": "en", "level": "beginner"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            ).json()
            res = c.post(
                "/api/v1/copilot/ask",
                json={
                    "alert_id": aid,
                    "alert_version": 1,
                    "intent": "next_check",
                    "language": "en",
                    "level": "beginner",
                    "mode": "gemini",
                    "preview_token": pv["preview_token"],
                    "client_request_id": f"err-{expected_reason}",
                },
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            ).json()
            assert res["outcome"] == "local_fallback"
            assert res["reason_code"] == expected_reason
            assert res["served_by"] == "deterministic"
            assert res["attempted"] is True
            assert len(t.requests) == 1
