"""Flask interface for configuring scans, viewing findings and reports."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from .checks import FINAL_STATUSES
from .config import (
    FORM_FIELD_NAMES,
    ConfigError,
    allowed_hosts_from_env,
    build_scan_config,
    default_form_values,
    form_values_without_secrets,
    normalize_allowed_hosts,
)
from .reports import render_csv, summarize_results
from .store import ScanStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(
    *,
    allowed_hosts: Iterable[str] | None = None,
    max_workers: int = 4,
) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(PROJECT_ROOT / "templates"),
        static_folder=str(PROJECT_ROOT / "static"),
    )
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    app.json.sort_keys = False

    hosts = normalize_allowed_hosts(
        allowed_hosts if allowed_hosts is not None else allowed_hosts_from_env()
    )
    app.config["ALLOWED_TARGET_HOSTS"] = hosts
    store = ScanStore(max_workers=max_workers)
    app.extensions["scan_store"] = store

    def render_index(error: str | None = None, form: dict[str, str] | None = None, status: int = 200):
        return (
            render_template(
                "index.html",
                error=error,
                form=form if form is not None else default_form_values(),
                scans=store.list_scans(),
                allowed_hosts=hosts,
            ),
            status,
        )

    @app.get("/")
    def index():
        return render_index()

    @app.post("/scans")
    def start_scan_form():
        try:
            config = build_scan_config(request.form, allowed_hosts=hosts)
        except ConfigError as exc:
            return render_index(
                error=str(exc),
                form=form_values_without_secrets(request.form),
                status=400,
            )
        scan = store.create_scan(config)
        return redirect(url_for("scan_detail", scan_id=scan["scan_id"]), code=303)

    @app.get("/scans/<scan_id>")
    def scan_detail(scan_id: str):
        scan = store.get_scan(scan_id)
        if scan is None:
            abort(404)
        completed_ids = {result["check_id"] for result in scan["results"]}
        pending = [
            check_id
            for check_id in scan["requested_checks"]
            if check_id not in completed_ids
        ]
        final = scan["status"] in FINAL_STATUSES
        return render_template(
            "scan.html",
            scan=scan,
            pending=pending,
            final=final,
            summary=summarize_results(scan["results"]),
        )

    def report_scan(scan_id: str):
        scan = store.get_scan(scan_id)
        if scan is None:
            abort(404)
        if scan["status"] not in FINAL_STATUSES:
            return scan, Response(
                "The report is not ready. The scan is still in progress.\n",
                status=409,
                mimetype="text/plain",
            )
        return scan, None

    @app.get("/scans/<scan_id>/report.html")
    def scan_report_html(scan_id: str):
        scan, not_ready = report_scan(scan_id)
        if not_ready is not None:
            return not_ready
        response = make_response(
            render_template(
                "report.html",
                scan=scan,
                summary=summarize_results(scan["results"]),
            )
        )
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        response.headers["Content-Disposition"] = (
            f'attachment; filename="webguard-scan-{scan["scan_id"]}.html"'
        )
        return response

    @app.get("/scans/<scan_id>/report.csv")
    def scan_report_csv(scan_id: str):
        scan, not_ready = report_scan(scan_id)
        if not_ready is not None:
            return not_ready
        response = Response(render_csv(scan), mimetype="text/csv")
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = (
            f'attachment; filename="webguard-scan-{scan["scan_id"]}.csv"'
        )
        return response

    @app.post("/api/scans")
    def api_start_scan():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return (
                jsonify(
                    {
                        "error": "invalid_request",
                        "message": "Send a JSON object with scan settings.",
                    }
                ),
                400,
            )
        try:
            config = build_scan_config(payload, allowed_hosts=hosts)
        except ConfigError as exc:
            return jsonify({"error": "invalid_configuration", "message": str(exc)}), 400
        scan = store.create_scan(config)
        response = jsonify(scan)
        response.status_code = 202
        response.headers["Location"] = url_for("api_scan", scan_id=scan["scan_id"])
        return response

    @app.get("/api/scans/<scan_id>")
    def api_scan(scan_id: str):
        scan = store.get_scan(scan_id)
        if scan is None:
            return jsonify({"error": "scan_not_found"}), 404
        return jsonify(scan)

    @app.errorhandler(404)
    def not_found(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "not_found"}), 404
        return render_template("404.html"), 404

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if request.endpoint == "scan_report_html":
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; "
                "frame-ancestors 'none'; base-uri 'none'"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self'; img-src 'self'; "
                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            )
        return response

    return app


__all__ = ["FORM_FIELD_NAMES", "create_app"]
