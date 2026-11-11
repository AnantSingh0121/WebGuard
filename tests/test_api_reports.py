"""API, JSON, HTML, CSV, UI and output-safety tests."""
from __future__ import annotations

import csv
import html as html_module
import io
import json
import re

import pytest

from webguard_engine.config import FORM_FIELD_NAMES
from webguard_engine.reports import CSV_COLUMNS, csv_safe
from tests.helpers import (
    StubResponse,
    StubTarget,
    json_response,
    make_values,
    wait_for_scan,
)

BASE_RESULT_FIELDS = (
    "check_id",
    "title",
    "resource",
    "auth_context",
    "status",
    "evidence",
    "explanation",
    "remediation",
)


def _html_visible_text(document: str) -> str:
    without_code = re.sub(
        r"<(script|style)\b[^>]*>.*?</\1>",
        " ",
        document,
        flags=re.IGNORECASE | re.DOTALL,
    )
    stripped = re.sub(r"<[^>]+>", " ", without_code)
    return re.sub(r"\s+", " ", html_module.unescape(stripped)).strip()


def _public_stub_routes(target: StubTarget, *, catalog_delay: float = 0.0) -> None:
    target.route(
        "GET",
        "/catalog",
        lambda _req: StubResponse(
            200,
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Security-Policy", "frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            b"<h1>Catalog</h1>",
            delay=catalog_delay,
        ),
    )
    target.route(
        "GET",
        "/private/profile",
        lambda _req: json_response(401, {"error": "authentication_required"}),
    )
    target.route(
        "GET",
        "/diagnostics",
        lambda _req: json_response(500, {"error": "internal_error"}),
    )


def test_api_contract_and_reports_use_same_data(client, mixed_lab):
    created = client.post("/api/scans", json=make_values(mixed_lab, "full"))
    assert created.status_code == 202
    assert created.headers["Location"].startswith("/api/scans/")
    scan_id = created.get_json()["scan_id"]
    scan = wait_for_scan(client, scan_id)
    assert scan["scan_id"] == scan_id
    assert scan["status"] == "completed"
    assert scan["mode"] == "full"
    assert scan["target_origin"] == mixed_lab
    assert [result["check_id"] for result in scan["results"]] == [
        f"WEB-00{number}" for number in range(1, 9)
    ]
    for result in scan["results"]:
        for field in BASE_RESULT_FIELDS:
            assert field in result
            assert isinstance(result[field], str)
        assert result["auth_context"] in {"public", "analyst", "admin"}
        assert result["status"] in {"pass", "fail"}
        if result["status"] == "fail":
            assert result["severity"]
            assert result["rationale"]
        else:
            assert "severity" not in result
            assert "rationale" not in result

    serialized = json.dumps(scan)
    assert "analyst-lab" not in serialized
    assert "admin-lab" not in serialized
    assert client.get(f"/api/scans/{scan_id}").get_json() == scan

    html_response = client.get(f"/scans/{scan_id}/report.html")
    csv_response = client.get(f"/scans/{scan_id}/report.csv")
    assert html_response.status_code == 200
    assert csv_response.status_code == 200
    assert html_response.headers["Content-Type"].startswith("text/html")
    assert csv_response.headers["Content-Type"].startswith("text/csv")
    assert (
        html_response.headers["Content-Disposition"]
        == f'attachment; filename="webguard-scan-{scan_id}.html"'
    )
    assert (
        csv_response.headers["Content-Disposition"]
        == f'attachment; filename="webguard-scan-{scan_id}.csv"'
    )

    csv_text = csv_response.get_data(as_text=True)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert list(rows[0].keys()) == list(CSV_COLUMNS)
    assert len(rows) == len(scan["results"])
    for row, result in zip(rows, scan["results"]):
        for column in CSV_COLUMNS:
            assert row[column] == str(result.get(column, ""))

    visible = _html_visible_text(html_response.get_data(as_text=True))
    for result in scan["results"]:
        for field in BASE_RESULT_FIELDS + ("severity", "rationale"):
            value = result.get(field, "")
            if value:
                assert re.sub(r"\s+", " ", value) in visible, (result["check_id"], field)


def test_ui_form_starts_scan_and_serves_reports(client, mixed_lab):
    values = make_values(mixed_lab, "public")
    response = client.post("/scans", data=values)
    assert response.status_code == 303
    location = response.headers["Location"]
    assert location.startswith("/scans/")
    scan_id = location.rsplit("/", 1)[1]
    scan = wait_for_scan(client, scan_id)
    assert scan["status"] == "completed"
    assert [result["check_id"] for result in scan["results"]] == [
        "WEB-001",
        "WEB-002",
        "WEB-005",
        "WEB-008",
    ]

    page = client.get(location)
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "Scan completed" in text
    assert "WEB-008" in text
    assert "debug_trace" in text
    assert "Download HTML report" in text
    assert "Download CSV report" in text
    assert f"/scans/{scan_id}/report.html" in text
    assert f"/scans/{scan_id}/report.csv" in text
    assert "http-equiv=\"refresh\"" not in text
    assert client.get(f"/scans/{scan_id}/report.html").status_code == 200
    assert client.get(f"/scans/{scan_id}/report.csv").status_code == 200


def test_invalid_inputs_unknown_scans_and_password_redisplay(client):
    bad_api = client.post(
        "/api/scans", json={"target_origin": "http://example.com", "mode": "public"}
    )
    assert bad_api.status_code == 400
    payload = bad_api.get_json()
    assert payload["error"] == "invalid_configuration"
    assert "allowlist" in payload["message"]
    assert client.post("/api/scans", data="not json", content_type="text/plain").status_code == 400

    missing = client.get("/api/scans/does-not-exist")
    assert missing.status_code == 404
    assert missing.get_json() == {"error": "scan_not_found"}
    assert client.get("/scans/does-not-exist").status_code == 404
    assert client.get("/scans/does-not-exist/report.html").status_code == 404
    assert client.get("/scans/does-not-exist/report.csv").status_code == 404
    assert client.get("/api/unknown").status_code == 404

    form = make_values("http://127.0.0.1:8081", "full")
    form["target_origin"] = "http://example.com"
    form["analyst_password"] = "super-secret-password"
    form["admin_password"] = "another-secret-password"
    rejected = client.post("/scans", data=form)
    assert rejected.status_code == 400
    text = rejected.get_data(as_text=True)
    assert "The scan did not start." in text
    assert "allowlist" in text
    assert "super-secret-password" not in text
    assert "another-secret-password" not in text


def test_html_escaping_and_csv_formula_guard(client):
    with StubTarget() as target:
        evil_header = '=1+1"><script>alert(1)</script>'
        target.route(
            "GET",
            "/catalog",
            lambda _req: StubResponse(
                200,
                [
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Content-Security-Policy", "frame-ancestors 'none'"),
                    ("X-Content-Type-Options", evil_header),
                ],
                b"<h1>Catalog</h1>",
            ),
        )
        target.route(
            "GET",
            "/private/profile",
            lambda _req: json_response(401, {"error": "authentication_required"}),
        )
        target.route(
            "GET",
            "/diagnostics",
            lambda _req: json_response(500, {"error": "internal_error"}),
        )
        created = client.post("/api/scans", json=make_values(target.origin, "public"))
        assert created.status_code == 202
        scan_id = created.get_json()["scan_id"]
        scan = wait_for_scan(client, scan_id)
        assert scan["status"] == "completed"
        mime = next(result for result in scan["results"] if result["check_id"] == "WEB-002")
        assert mime["status"] == "fail"
        assert mime["evidence"] == evil_header  # JSON keeps the observed value.

        report_html = client.get(f"/scans/{scan_id}/report.html").get_data(as_text=True)
        assert "<script>alert(1)</script>" not in report_html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report_html

        page_html = client.get(f"/scans/{scan_id}").get_data(as_text=True)
        assert "<script>alert(1)</script>" not in page_html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page_html

        csv_text = client.get(f"/scans/{scan_id}/report.csv").get_data(as_text=True)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        csv_mime = next(row for row in rows if row["check_id"] == "WEB-002")
        assert csv_mime["evidence"] == "'" + evil_header
        # CSV is data, not HTML: the payload stays literal but is neutralized
        # as a spreadsheet formula by the leading apostrophe.
        assert "<script>alert(1)</script>" in csv_mime["evidence"]


@pytest.mark.parametrize(
    "value",
    [
        "=1+1",
        "+SUM(A1:A2)",
        "-2+3",
        "@SUM(1,2)",
        "\t=1+1",
        "\r=1+1",
        "   =1+1",
    ],
)
def test_csv_formula_guard_prefixes_dangerous_cells(value):
    guarded = csv_safe(value)
    assert guarded.startswith("'")
    assert guarded[1:] == value


@pytest.mark.parametrize("value", ["nosniff", "WEB-002", "HTTP 500", "", "Path=/", "1+1"])
def test_csv_guard_leaves_normal_cells_unchanged(value):
    assert csv_safe(value) == value


def test_reports_are_not_available_while_scan_is_running(client):
    with StubTarget() as target:
        _public_stub_routes(target, catalog_delay=0.5)
        created = client.post("/api/scans", json=make_values(target.origin, "public"))
        assert created.status_code == 202
        scan_id = created.get_json()["scan_id"]
        not_ready_html = client.get(f"/scans/{scan_id}/report.html")
        not_ready_csv = client.get(f"/scans/{scan_id}/report.csv")
        assert not_ready_html.status_code == 409
        assert not_ready_csv.status_code == 409
        scan = wait_for_scan(client, scan_id)
        assert scan["status"] == "completed"
        assert client.get(f"/scans/{scan_id}/report.html").status_code == 200
        assert client.get(f"/scans/{scan_id}/report.csv").status_code == 200


def test_index_lists_recent_scans(client, mixed_lab):
    created = client.post("/api/scans", json=make_values(mixed_lab, "public"))
    scan_id = created.get_json()["scan_id"]
    wait_for_scan(client, scan_id)
    page = client.get("/")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    for field in FORM_FIELD_NAMES:
        assert f'name="{field}"' in text
    assert scan_id in text
    assert "Content-Security-Policy" in page.headers
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    assert page.headers["Cache-Control"] == "no-store"
