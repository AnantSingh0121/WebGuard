# WebGuard-Web Application Security Automation Framework

A reusable web application security assessment engine built with Python 3 and Flask. It accepts an authorized target origin, configurable resource paths, configurable form-login settings, and runs checks **WEB-001 to WEB-008**. The checks are implemented directly in this project with `requests`; no existing scanner is wrapped.

The supplied local lab (`lab.py`) is included unchanged from the challenge materials. Example outputs from real scans are in [`reports/`](reports/). 

## Contents

| Path | Purpose |
| --- | --- |
| `app.py` | Starts the local Flask app on `127.0.0.1:5000`. |
| `webguard_engine/config.py` | Origin, path, field, cookie and timeout validation. |
| `webguard_engine/http_client.py` | Bound HTTP client: origin enforcement, manual redirects, timeouts, cookie isolation. |
| `webguard_engine/checks.py` | Login verification and checks WEB-001 to WEB-008. |
| `webguard_engine/store.py` | Thread-safe in-memory scan store and bounded worker pool. |
| `webguard_engine/reports.py` | Shared CSV output and formula guard. |
| `webguard_engine/web.py` | Flask UI, JSON API, reports and security headers. |
| `templates/`, `static/` | Server-rendered UI and standalone HTML report. |
| `lab.py` | Supplied local lab: mixed (insecure) and secure variants. |
| `tests/` | 67 automated tests, all on loopback targets. |
| `examples/` | Ready-to-post JSON scan requests. |
| `reports/` | Example JSON, HTML and CSV outputs for mixed full, secure full and mixed public scans. |
| `SUBMISSION.md` | Exact install, start, test, scan and retrieval steps. |
| `interviewqna.md` | Project, technical, scenario and behavioral Q&A. |

## Modes and checks

A **public** run requests WEB-001, WEB-002, WEB-005 and WEB-008 using one public session and performs no login. A **full** run requests all eight checks and uses separate public, analyst and admin sessions. The public client discards cookies between requests, so WEB-005 is genuinely unauthenticated.

| ID | Title | Default resource | `auth_context` | Result rule |
| --- | --- | --- | --- | --- |
| WEB-001 | Framing protection | `/catalog` | `public` | Pass with an enforced `Content-Security-Policy` `frame-ancestors` restriction, or `X-Frame-Options: DENY`/`SAMEORIGIN`. A wildcard or scheme-wide `frame-ancestors` source does not pass. Report-Only headers are ignored. |
| WEB-002 | MIME sniffing protection | `/catalog` | `public` | Pass only when `X-Content-Type-Options` is `nosniff` (case-insensitive). Evidence is `nosniff`, the observed value, or `absent`. |
| WEB-003 | Session cookie HttpOnly | login path, default `/login` | `analyst` | After a verified analyst login, pass if the configured cookie has `HttpOnly`. Only that cookie is inspected. |
| WEB-004 | Session cookie SameSite | login path, default `/login` | `analyst` | Pass only when the configured cookie explicitly declares `SameSite=Lax` or `Strict`. `None`, empty, invalid or absent fails. |
| WEB-005 | Authentication enforcement | `/private/profile` | `public` | Pass on HTTP 401/403 or a redirect to the login path. Fail when the protected record marker is returned. Any other response is inconclusive. |
| WEB-006 | Role enforcement | `/admin` | `admin` | First verify that the admin session receives the admin record; if not, report inconclusive. If the analyst session also receives the record, fail. Clear analyst denial (401/403/404 or login redirect) passes. |
| WEB-007 | Sensitive response caching | `/private/profile` | `analyst` | Using the verified analyst session, pass only when the authenticated response declares `Cache-Control: no-store`. |
| WEB-008 | Diagnostic disclosure | `/diagnostics` | `public` | Presence of `debug_trace` anywhere in the JSON body, or as `debug_trace:` in text, fails. A 5xx response without the field passes. HTTP 404 is an error; a non-error response without the field is inconclusive. |

For WEB-006, one `auth_context` value is required, so it is `admin`; evidence records both the admin and analyst observations.

### Check limits

- WEB-001 is header-only on one configured catalog path. It does not execute a browser, cover other pages, evaluate a CSP `<meta>` tag, or inspect Report-Only policies. A specific, non-wildcard `frame-ancestors` allowlist is accepted as a restriction.
- WEB-004 checks a policy value, not browser behavior. SameSite is a browser-side control. It does not replace CSRF tokens, does not stop same-site attacks, and older clients may ignore it.
- WEB-008 only looks for the configured synthetic field. Finding no `debug_trace` does not prove that no other diagnostic data is exposed.
- All checks are a point-in-time view of the configured responses. HTTP is used because the lab is local.

## Configuration

The UI and `POST /api/scans` use the same flat field names. Defaults are the synthetic local lab defaults.

| Field | Default | Notes |
| --- | --- | --- |
| `target_origin` | `http://127.0.0.1:8081` | Scheme, host and port only. Required. |
| `mode` | `full` in the UI; `public` if omitted from API JSON | `public` or `full`. |
| `catalog_path` | `/catalog` | WEB-001, WEB-002. |
| `private_profile_path` | `/private/profile` | WEB-005, WEB-007. |
| `admin_path` | `/admin` | WEB-006. |
| `diagnostics_path` | `/diagnostics` | WEB-008. |
| `login_path` | `/login` | Form login endpoint. |
| `whoami_path` | `/whoami` | Session verification endpoint. |
| `session_cookie` | `lab_session` | Only this cookie is inspected. |
| `username_field`, `password_field` | `username`, `password` | Login form field names. |
| `role_field` | `role` | JSON field returned by the verification endpoint. |
| `analyst_username`, `analyst_password`, `analyst_role` | `analyst`, `analyst-lab`, `analyst` | Required for full runs. Blank is allowed for public runs. |
| `admin_username`, `admin_password`, `admin_role` | `admin`, `admin-lab`, `admin` | Required for full runs. Blank is allowed for public runs. |
| `profile_marker` | `Synthetic profile` | Text marker for WEB-005. A non-empty JSON `profile` field is also recognized. |
| `admin_marker` | `Synthetic restricted record` | Marker for WEB-006. A non-empty JSON `admin_record` field is also recognized. |
| `timeout_seconds` | `5` | 0.1 to 30. Applies to every request, login and redirect hop. |

Paths must start with one `/`. Absolute URLs, protocol-relative paths (`//host`), fragments, whitespace and backslashes are rejected. Form field names, cookie names and roles are validated. Origin credentials, paths, queries and fragments are rejected.

### Authorized hosts and origin enforcement

The engine checks the target against an allowlist before a scan starts. The default allowlist is loopback only: `127.0.0.1,localhost,::1`. To authorize a different host, set `ASSESSMENT_ALLOWED_HOSTS` to a comma-separated exact host list before starting the app. Only do this for systems you are explicitly authorized to test. Do not scan third-party targets with this project.

Every request, including each redirect hop, must have exactly the same canonical scheme, host and port as `target_origin`. Redirects are followed manually with `allow_redirects=False`, up to five hops. A cross-origin redirect, a redirect with embedded credentials, a non-HTTP scheme or an unsafe location raises an error and the request is not sent. `requests` is also configured with `trust_env=False`, so proxy environment variables and `.netrc` cannot redirect or add credentials.

## Result and scan status model

Each result contains these fields in JSON, HTML, CSV and the UI:

`check_id`, `title`, `resource`, `auth_context`, `status`, `evidence`, `explanation`, `remediation`

- `status` is `pass`, `fail`, `inconclusive`, `error` or `not_applicable`.
- Failures add `severity` and `rationale`. Other statuses do not have those keys in JSON; CSV and HTML show empty cells for them.
- Unavailable evidence or remediation is an empty string in JSON and an empty CSV cell. HTML shows a dash for display only.
- Secrets never appear: cookie evidence lists flags only (`Path`, `SameSite`, `HttpOnly present/absent`, `Secure present/absent`). Passwords, form bodies, cookie values and session tokens are not stored in scan results.

`not_applicable` is supported by the result model and every renderer. In the supplied lab all eight rules apply whenever they are requested. If a verified login does not set the configured cookie, the cookie checks are reported as `inconclusive` instead of `not_applicable`, because a wrong cookie name could be a configuration gap.

Final scan status:

- `completed`: every requested check returned `pass`, `fail` or `not_applicable`. Security failures do **not** make a scan partial.
- `partial`: at least one requested check is `inconclusive` or `error`, and at least one check finished with a conclusion. Completed results are preserved.
- `failed`: every requested check is `error` (for example, the target is unavailable).

While a scan is queued or running, the API reports `queued` or `running`; `results` contains the checks completed so far. Each request has a timeout, but there is no separate whole-scan deadline.

## JSON API and reports

All routes are on the local app, default `http://127.0.0.1:5000`.

### Start a scan

`POST /api/scans` with `Content-Type: application/json` and a flat JSON object using the fields above. It returns HTTP 202, a `Location` header and the queued scan view. Invalid settings return HTTP 400 with `{"error": "invalid_configuration", "message": "..."}` and never echo password values. Ready-to-use bodies are in `examples/scan-mixed-full.json`, `examples/scan-secure-full.json` and `examples/scan-mixed-public.json`.

### Get a scan

`GET /api/scans/{scan_id}` returns HTTP 200:

```json
{
  "scan_id": "568266e504f94fb8bc5c27fffea67cc1",
  "status": "completed",
  "mode": "full",
  "target_origin": "http://127.0.0.1:8081",
  "requested_checks": ["WEB-001", "WEB-002", "WEB-003", "WEB-004", "WEB-005", "WEB-006", "WEB-007", "WEB-008"],
  "created_at": "2026-12-26T11:29:15+00:00",
  "started_at": "2026-12-26T11:29:15+00:00",
  "finished_at": "2026-12-26T11:29:15+00:00",
  "results": [
    {
      "check_id": "WEB-002",
      "title": "MIME sniffing protection",
      "resource": "/catalog",
      "auth_context": "public",
      "status": "pass",
      "evidence": "nosniff",
      "explanation": "Required header present.",
      "remediation": ""
    }
  ]
}
```

A failure has two extra fields, for example:

```json
{
  "check_id": "WEB-003",
  "title": "Session cookie HttpOnly",
  "resource": "/login",
  "auth_context": "analyst",
  "status": "fail",
  "evidence": "lab_session; Path=/; SameSite=Lax; HttpOnly absent; Secure absent",
  "explanation": "The configured session cookie does not declare HttpOnly.",
  "remediation": "Add the HttpOnly attribute to the session cookie.",
  "severity": "high",
  "rationale": "Scripts can read the session cookie, so a cross-site scripting flaw could steal the session."
}
```

Unknown IDs return HTTP 404 `{"error": "scan_not_found"}`. Unknown `/api/...` routes also return JSON 404.

### Reports and UI

- `GET /` — configure and start a scan, see recent scans.
- `GET /scans/{scan_id}` — scan status, pending checks and findings. It refreshes every two seconds while queued or running.
- `GET /scans/{scan_id}/report.html` — standalone, self-contained HTML report as an attachment.
- `GET /scans/{scan_id}/report.csv` — one row per result as an attachment. Columns: `check_id,title,resource,auth_context,status,evidence,explanation,remediation,severity,rationale`.

Reports return HTTP 409 until the scan reaches a final status. Unknown scan IDs return HTTP 404. HTML, CSV and JSON are generated from the same in-memory result snapshot.

### Output safety

Jinja autoescaping is used for the UI, error pages and HTML report; no target-derived value is marked safe. CSV cells that begin with `=`, `+`, `-`, `@`, tab, carriage return or newline, or that begin with whitespace followed by one of those characters, are prefixed with a single apostrophe. CSV quoting is handled by Python's `csv.writer`. JSON keeps the original evidence text. The app sends `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

## Engineering note

**A decision I tested: HTTP 500 on `/diagnostics` is not enough to fail WEB-008.**

- **Expected:** The secure lab intentionally returns HTTP 500 to simulate an error. If a checker classified every non-2xx response as a technical error, the clean secure lab would be marked `partial` with WEB-008 `error`.
- **Observed:** Both lab variants return HTTP 500. The mixed response is `{"debug_trace": "Synthetic diagnostic trace"}`; the secure response is `{"error": "internal_error"}`. The status code is identical; only the body separates disclosure from a generic error.
- **Decision:** WEB-008 parses the JSON body recursively (and text outside JSON) for `debug_trace`. Presence fails even when the value is empty; a 5xx without the field passes; 404 is an error because the resource is missing; a 2xx without the field is inconclusive because no error response was exercised. The secure full scan therefore finishes `completed` with all eight checks passing. The rerunnable test is `tests/test_checks.py::test_diagnostics_decision_uses_body_not_status`:

  ```
  python -m pytest -q tests/test_checks.py::test_diagnostics_decision_uses_body_not_status
  ```

  The real-lab confirmation is in `tests/test_checks.py::test_secure_lab_all_checks_pass` and `test_insecure_lab_reports_expected_failures`.
- **Sources used:** OWASP Error Handling Cheat Sheet (generic error responses; avoid exposing stack traces) and RFC 9110 §15.6.1 (500 Internal Server Error semantics).

**One limitation.** Checks inspect configured HTTP responses and headers; they do not render pages in a browser or run JavaScript. For example, WEB-001 does not see a CSP `<meta>` tag and WEB-004 cannot measure browser enforcement. I would add a headless browser only as an optional evidence source, keeping the deterministic header checks.

**Concurrent scans.** Each scan has its own `AssessmentEngine`, HTTP clients and cookie jars, so analyst and admin sessions never mix across scans. A bounded `ThreadPoolExecutor` (four workers by default) limits parallel work. A per-store `RLock` guards scan records, and each completed result is appended as it finishes, so a request failure or crash preserves earlier results. The limitation is that scans live in one process's memory. For production I would store scan records in SQLite or PostgreSQL, move queued work to a durable worker queue with idempotent scan IDs, and keep the same per-scan session isolation.

**Adding a check.** Add its title and result metadata in `webguard_engine/checks.py`, implement a function that returns the common result shape, register it in `CHECK_FUNCTIONS`, and add its ID to `PUBLIC_CHECK_IDS` (if it needs no login) or `FULL_CHECK_IDS`. The API, UI, HTML and CSV reports pick it up automatically. Add pass, fail, ambiguous and request-failure tests. The check can reuse `ScanContext` clients, `_error_result` and the existing login outcomes.

## Tests

```
python -m pytest -q
```

The suite starts its own lab processes on free loopback ports, so tests do not need labs already running and never contact non-loopback hosts. It covers failed login, bad session verification, secure and insecure lab responses, missing resources, request timeouts, partial and failed scans, same-origin and cross-origin redirects, cookie filtering, SameSite=None, configurable paths/fields, HTML escaping, CSV formula injection, report consistency and the UI form flow.

## References

- OWASP Error Handling Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html>
- RFC 9110 HTTP Semantics: <https://www.rfc-editor.org/rfc/rfc9110.html>
- MDN CSP `frame-ancestors`: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors>
- MDN `Set-Cookie` SameSite: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#samesitesamesite-value>
- RFC 9111 `no-store`: <https://www.rfc-editor.org/rfc/rfc9111.html#name-no-store>
- OWASP CSV Injection: <https://owasp.org/www-community/attacks/CSV_Injection>
