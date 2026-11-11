"""Security check tests against the real lab and loopback stub targets."""
from __future__ import annotations

import json
import time

import pytest
import requests

from webguard_engine.checks import (
    FULL_CHECK_IDS,
    PUBLIC_CHECK_IDS,
    AssessmentEngine,
    parse_session_cookie,
)
from webguard_engine.store import compute_final_status
from tests.helpers import (
    StubResponse,
    StubTarget,
    install_custom_lab,
    json_response,
    make_config,
    make_values,
    wait_for_scan,
)


def _results(origin: str, mode: str = "full", **overrides):
    return AssessmentEngine(make_config(origin, mode, **overrides)).run()


def _by_id(results):
    return {result["check_id"]: result for result in results}


def _catalog_ok(_request):
    return StubResponse(
        200,
        [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Security-Policy", "frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
        ],
        b"<h1>Public catalog</h1>",
    )


def _private_unauth(_request):
    return json_response(401, {"error": "authentication_required"})


def test_secure_lab_all_checks_pass(secure_lab):
    results = _results(secure_lab, "full")
    assert [result["check_id"] for result in results] == list(FULL_CHECK_IDS)
    assert {result["status"] for result in results} == {"pass"}
    assert compute_final_status(results) == "completed"
    results_by_id = _by_id(results)

    mime = results_by_id["WEB-002"]
    assert mime == {
        "check_id": "WEB-002",
        "title": "MIME sniffing protection",
        "resource": "/catalog",
        "auth_context": "public",
        "status": "pass",
        "evidence": "nosniff",
        "explanation": "Required header present.",
        "remediation": "",
    }

    assert results_by_id["WEB-001"]["evidence"] == (
        "Content-Security-Policy: frame-ancestors 'none'; X-Frame-Options: absent"
    )
    assert "Limit:" in results_by_id["WEB-001"]["explanation"]
    assert "HttpOnly present" in results_by_id["WEB-003"]["evidence"]
    assert results_by_id["WEB-003"]["auth_context"] == "analyst"
    assert "SameSite=Lax" in results_by_id["WEB-004"]["evidence"]
    assert "Limit:" in results_by_id["WEB-004"]["explanation"]
    assert results_by_id["WEB-005"]["evidence"] == "HTTP 401"
    role = results_by_id["WEB-006"]
    assert role["auth_context"] == "admin"
    assert "Admin session: HTTP 200 with admin record" in role["evidence"]
    assert "analyst session: HTTP 403" in role["evidence"]
    assert results_by_id["WEB-007"]["evidence"] == "Cache-Control: no-store"
    assert results_by_id["WEB-007"]["auth_context"] == "analyst"
    assert results_by_id["WEB-008"]["evidence"] == "HTTP 500; debug_trace field absent"


def test_insecure_lab_reports_expected_failures(mixed_lab):
    results = _results(mixed_lab, "full")
    results_by_id = _by_id(results)
    assert [result["status"] for result in results] == [
        "pass",  # WEB-001
        "pass",  # WEB-002
        "fail",  # WEB-003
        "pass",  # WEB-004
        "pass",  # WEB-005
        "fail",  # WEB-006
        "fail",  # WEB-007
        "fail",  # WEB-008
    ]
    assert compute_final_status(results) == "completed"

    for result in results:
        if result["status"] == "fail":
            assert result["severity"]
            assert result["rationale"]
        else:
            assert "severity" not in result
            assert "rationale" not in result

    httponly = results_by_id["WEB-003"]
    assert httponly["status"] == "fail"
    assert "HttpOnly absent" in httponly["evidence"]
    assert "SameSite=Lax" in httponly["evidence"]
    serialized = json.dumps(results)
    assert "lab_session=" not in serialized
    assert "analyst-lab" not in serialized
    assert "admin-lab" not in serialized

    role = results_by_id["WEB-006"]
    assert role["status"] == "fail"
    assert "analyst session: HTTP 200 with admin record" in role["evidence"]

    cache = results_by_id["WEB-007"]
    assert cache["status"] == "fail"
    assert cache["evidence"] == "Cache-Control: public, max-age=60"

    diagnostics = results_by_id["WEB-008"]
    assert diagnostics["status"] == "fail"
    assert "debug_trace field present" in diagnostics["evidence"]


def test_public_mode_runs_only_public_checks(mixed_lab):
    results = _results(mixed_lab, "public")
    assert [result["check_id"] for result in results] == list(PUBLIC_CHECK_IDS)
    assert {result["auth_context"] for result in results} == {"public"}
    assert [result["status"] for result in results] == ["pass", "pass", "pass", "fail"]
    assert compute_final_status(results) == "completed"


def test_failed_login_marks_dependent_checks_inconclusive_and_partial(client, mixed_lab):
    bad_password = "wrong-login-secret-123"
    response = client.post(
        "/api/scans",
        json=make_values(mixed_lab, "full", analyst_password=bad_password),
    )
    assert response.status_code == 202
    scan_id = response.get_json()["scan_id"]
    scan = wait_for_scan(client, scan_id)
    assert scan["status"] == "partial"
    results_by_id = _by_id(scan["results"])

    for check_id in ("WEB-003", "WEB-004", "WEB-006", "WEB-007"):
        assert results_by_id[check_id]["status"] == "inconclusive"
        assert results_by_id[check_id]["evidence"] == ""
        assert "was not verified" in results_by_id[check_id]["explanation"]
    assert results_by_id["WEB-001"]["status"] == "pass"
    assert results_by_id["WEB-002"]["status"] == "pass"
    assert results_by_id["WEB-005"]["status"] == "pass"
    assert results_by_id["WEB-008"]["status"] == "fail"

    api_text = json.dumps(scan)
    html = client.get(f"/scans/{scan_id}/report.html")
    csv_report = client.get(f"/scans/{scan_id}/report.csv")
    assert html.status_code == 200 and csv_report.status_code == 200
    for output in (api_text, html.get_data(as_text=True), csv_report.get_data(as_text=True)):
        assert bad_password not in output
        assert "analyst-lab" not in output
        assert "admin-lab" not in output


def test_all_request_failures_mark_scan_failed(client, mixed_lab, monkeypatch):
    def always_timeout(self, method, url, **kwargs):
        raise requests.Timeout("synthetic timeout")

    monkeypatch.setattr(requests.Session, "request", always_timeout)
    response = client.post("/api/scans", json=make_values(mixed_lab, "full"))
    assert response.status_code == 202
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    assert scan["status"] == "failed"
    assert [result["check_id"] for result in scan["results"]] == list(FULL_CHECK_IDS)
    for result in scan["results"]:
        assert result["status"] == "error"
        assert result["evidence"] == ""
        assert "timed out" in result["explanation"].lower()


def test_request_failure_preserves_other_results(client, mixed_lab, monkeypatch):
    real_request = requests.Session.request

    def fail_diagnostics(self, method, url, **kwargs):
        if str(url).endswith("/diagnostics"):
            raise requests.Timeout("synthetic timeout")
        return real_request(self, method, url, **kwargs)

    monkeypatch.setattr(requests.Session, "request", fail_diagnostics)
    response = client.post("/api/scans", json=make_values(mixed_lab, "full"))
    assert response.status_code == 202
    scan_id = response.get_json()["scan_id"]
    scan = wait_for_scan(client, scan_id)
    assert scan["status"] == "partial"
    assert [result["check_id"] for result in scan["results"]] == list(FULL_CHECK_IDS)
    results_by_id = _by_id(scan["results"])
    for check_id, expected in {
        "WEB-001": "pass",
        "WEB-002": "pass",
        "WEB-003": "fail",
        "WEB-004": "pass",
        "WEB-005": "pass",
        "WEB-006": "fail",
        "WEB-007": "fail",
    }.items():
        assert results_by_id[check_id]["status"] == expected
    failed = results_by_id["WEB-008"]
    assert failed["status"] == "error"
    assert failed["evidence"] == ""
    assert "Request failed" in failed["explanation"]
    assert "timed out" in failed["explanation"].lower()
    assert "other checks were preserved" in failed["explanation"].lower()
    report = client.get(f"/scans/{scan_id}/report.html")
    assert report.status_code == 200
    assert "Partially completed" in report.get_data(as_text=True)


def test_custom_form_fields_paths_and_cookie_filtering():
    with StubTarget() as target:
        overrides = install_custom_lab(target)
        results = _results(target.origin, "full", **overrides)
        assert {result["status"] for result in results} == {"pass"}
        results_by_id = _by_id(results)

        serialized = json.dumps(results)
        for secret in (
            "opaque-analyst-token-7f3a",
            "opaque-admin-token-9c2b",
            "analyst-pw",
            "admin-pw",
            "unrelated-cookie",
        ):
            assert secret not in serialized

        cookie_result = results_by_id["WEB-003"]
        assert cookie_result["resource"] == "/signin"
        assert cookie_result["evidence"].startswith("custom_sid;")
        assert "HttpOnly present" in cookie_result["evidence"]
        assert "SameSite=Strict" in cookie_result["evidence"]
        assert "tracking" not in cookie_result["evidence"]
        assert ("POST", "/signin") in target.hits
        assert ("GET", "/session-info") in target.hits


def test_samesite_none_fails_policy():
    with StubTarget() as target:
        overrides = install_custom_lab(target, samesite="None")
        results = _results(target.origin, "full", **overrides)
        results_by_id = _by_id(results)
        assert results_by_id["WEB-003"]["status"] == "pass"
        same_site = results_by_id["WEB-004"]
        assert same_site["status"] == "fail"
        assert "SameSite=None" in same_site["evidence"]
        assert same_site["severity"] == "medium"
        assert same_site["rationale"]
        assert compute_final_status(results) == "completed"


def test_session_verification_requires_expected_role():
    with StubTarget() as target:
        overrides = install_custom_lab(target, role_override={"analyst": "guest"})
        results = _results(target.origin, "full", **overrides)
        results_by_id = _by_id(results)
        for check_id in ("WEB-003", "WEB-004", "WEB-006", "WEB-007"):
            assert results_by_id[check_id]["status"] == "inconclusive"
        for check_id in ("WEB-001", "WEB-002", "WEB-005", "WEB-008"):
            assert results_by_id[check_id]["status"] == "pass"
        assert "expected role" in results_by_id["WEB-003"]["explanation"]
        assert compute_final_status(results) == "partial"


def test_diagnostics_decision_uses_body_not_status():
    """The tested decision: 500 alone is not disclosure; inspect the body."""
    cases = [
        (500, {"error": "internal_error"}, "pass", "completed"),
        (500, {"debug_trace": "Synthetic trace"}, "fail", "completed"),
        (500, {"outer": {"debug_trace": ""}}, "fail", "completed"),
        (404, {"error": "not_found"}, "error", "partial"),
        (200, {"error": "internal_error"}, "inconclusive", "partial"),
    ]
    for status, payload, expected_result, expected_scan in cases:
        with StubTarget() as target:
            target.route("GET", "/catalog", _catalog_ok)
            target.route("GET", "/private/profile", _private_unauth)
            target.route(
                "GET",
                "/diagnostics",
                lambda _req, s=status, p=payload: json_response(s, p),
            )
            results = _results(target.origin, "public")
            results_by_id = _by_id(results)
            assert results_by_id["WEB-008"]["status"] == expected_result, (status, payload)
            assert compute_final_status(results) == expected_scan, (status, payload)
            for check_id in ("WEB-001", "WEB-002", "WEB-005"):
                assert results_by_id[check_id]["status"] == "pass"
            if expected_result == "pass":
                assert results_by_id["WEB-008"]["evidence"] == (
                    "HTTP 500; debug_trace field absent"
                )


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([("Content-Security-Policy", "frame-ancestors 'none'")], "pass"),
        (
            [
                (
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'self' https://trusted.example",
                )
            ],
            "pass",
        ),
        ([("X-Frame-Options", "DENY")], "pass"),
        ([("X-Frame-Options", "sameorigin")], "pass"),
        (
            [
                ("Content-Security-Policy", "frame-ancestors *"),
                ("X-Frame-Options", "DENY"),
            ],
            "pass",
        ),
        ([("Content-Security-Policy", "frame-ancestors *")], "fail"),
        ([("Content-Security-Policy", "frame-ancestors https:")], "fail"),
        ([("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")], "fail"),
        ([("X-Frame-Options", "ALLOW-FROM https://trusted.example")], "fail"),
    ],
)
def test_framing_header_rules(headers, expected):
    with StubTarget() as target:
        target.route(
            "GET",
            "/catalog",
            lambda _req: StubResponse(
                200,
                [("Content-Type", "text/html; charset=utf-8")] + headers,
                b"<h1>Catalog</h1>",
            ),
        )
        results = _results(target.origin, "public")
        result = _by_id(results)["WEB-001"]
        assert result["status"] == expected, result
        assert "Content-Security-Policy" in result["evidence"]
        assert "Limit:" in result["explanation"]


def test_parse_session_cookie_ignores_unrelated_and_keeps_flags():
    headers = [
        "tracking=abc; Path=/; SameSite=None",
        'sid="opaque"; Path=/; HttpOnly; Secure; SameSite="Lax"',
        "other=xyz; HttpOnly; SameSite=Strict",
    ]
    cookie = parse_session_cookie(headers, "sid")
    assert cookie is not None
    assert cookie.name == "sid"
    assert cookie.httponly is True
    assert cookie.secure is True
    assert cookie.samesite == "Lax"
    assert cookie.path == "/"
    assert parse_session_cookie(headers, "missing") is None
