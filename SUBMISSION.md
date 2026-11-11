# Submission: WebGuard-Web Application Security Automation Framework

This submission contains the Flask assessment engine, the supplied `lab.py`, automated tests, example request files and example JSON, HTML and CSV reports. No virtual environments, caches, real credentials or secrets are included. All lab accounts are synthetic.

## Requirements

- Python 3.10 or newer. Tested with Python 3.12.3.
- `pip` and network access for the one-time package install (Flask 3.1.3, requests 2.34.2, pytest 8.4.2).
- Free loopback ports: `8081` (mixed lab), `8082` (secure lab), `5000` (app). Change ports if needed. Do not expose the lab or scan third-party hosts.

## Files to submit

Everything at the top level of this folder except `.venv/`, `.tmp-*`, `__pycache__/`, `.pytest_cache/` and other caches. Keep `reports/` for the example outputs. Keep the brief, lab and reports confidential.

## 1. Install from a fresh copy

Copy the submission files into an empty directory (do not copy `.venv` or caches), then run:

```bash
cd <submission-directory>
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

## 2. Run the tests

```bash
python -m pytest -q
```

The tests start their own mixed and secure `lab.py` processes on free loopback ports. They do not need running labs and do not use the network outside `127.0.0.1`. Expected result: all tests pass (67 tests with the pinned versions).

## 3. Start the labs and the app

Use three terminals, all from the submission directory. Activate `.venv` in each if needed.

Terminal 1 — insecure (mixed) lab:

```bash
python3 lab.py
```

Terminal 2 — secure comparison lab:

```bash
python3 lab.py --variant secure --port 8082
```

Terminal 3 — assessment app:

```bash
python3 app.py
```

Open <http://127.0.0.1:5000>. The app binds to loopback only. Stop each process with `Ctrl+C`. If a port is busy, use different ports for the lab and app (`--port` for the lab, `APP_PORT=5001 python3 app.py` for the app) and change `target_origin` in the scan settings.

## 4. Assess the lab in the web interface

1. Open <http://127.0.0.1:5000>.
2. Keep the prefilled lab defaults: target origin `http://127.0.0.1:8081`, mode **Full**, and the synthetic analyst/admin accounts.
3. Click **Start scan**. The scan page refreshes until it finishes. The mixed lab finishes **Completed** with WEB-003, WEB-006, WEB-007 and WEB-008 failed; WEB-001, WEB-002, WEB-004 and WEB-005 pass.
4. Click **Download HTML report** and **Download CSV report**.
5. Return to **New scan**, change the target origin to `http://127.0.0.1:8082`, keep **Full**, and start the scan. The secure lab finishes **Completed** with all eight checks passing.
6. For a public-only run, choose mode **Public**. It requests only WEB-001, WEB-002, WEB-005 and WEB-008 and does not log in. Optional login fields may be blank in this mode.

## 5. Assess the lab through the JSON API and retrieve outputs

Start the app as in step 3. In another terminal, from the submission directory:

```bash
mkdir -p downloads

# Mixed full scan (insecure lab on 8081)
SCAN_ID=$(curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H 'Content-Type: application/json' \
  --data-binary @examples/scan-mixed-full.json \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["scan_id"])')
echo "$SCAN_ID"

# Poll until "status" is completed, partial or failed (the mixed scan is fast)
curl -sS "http://127.0.0.1:5000/api/scans/$SCAN_ID" | python3 -m json.tool

# Save JSON, HTML and CSV
curl -sS "http://127.0.0.1:5000/api/scans/$SCAN_ID" -o downloads/mixed-full.json
curl -sS "http://127.0.0.1:5000/scans/$SCAN_ID/report.html" -o downloads/mixed-full.html
curl -sS "http://127.0.0.1:5000/scans/$SCAN_ID/report.csv" -o downloads/mixed-full.csv
```

For the secure comparison run, repeat with `examples/scan-secure-full.json` and new output names:

```bash
SCAN_ID=$(curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H 'Content-Type: application/json' \
  --data-binary @examples/scan-secure-full.json \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["scan_id"])')
curl -sS "http://127.0.0.1:5000/api/scans/$SCAN_ID" | python3 -m json.tool
curl -sS "http://127.0.0.1:5000/api/scans/$SCAN_ID" -o downloads/secure-full.json
curl -sS "http://127.0.0.1:5000/scans/$SCAN_ID/report.html" -o downloads/secure-full.html
curl -sS "http://127.0.0.1:5000/scans/$SCAN_ID/report.csv" -o downloads/secure-full.csv
```

For a public-only run, use `examples/scan-mixed-public.json`. The API also accepts the same flat JSON fields inline (`-d '{"target_origin":"http://127.0.0.1:8081","mode":"public"}'`); omitted fields use the synthetic lab defaults.

Expected results:

| Example request | Scan status | Result statuses (WEB-001 to WEB-008) |
| --- | --- | --- |
| `examples/scan-mixed-full.json` | `completed` | pass, pass, fail, pass, pass, fail, fail, fail |
| `examples/scan-secure-full.json` | `completed` | pass, pass, pass, pass, pass, pass, pass, pass |
| `examples/scan-mixed-public.json` | `completed` | WEB-001 pass, WEB-002 pass, WEB-005 pass, WEB-008 fail |

Reports return HTTP 409 while the scan is still running. Unknown scan IDs return HTTP 404.

## 6. Example reports included

The files in `reports/` were generated by the actual app against the supplied lab on loopback. Scan IDs and timestamps change on every run.

- `reports/mixed-full.html`, `reports/mixed-full.csv`, `reports/mixed-full.json`
- `reports/secure-full.html`, `reports/secure-full.csv`, `reports/secure-full.json`
- `reports/mixed-public.html`, `reports/mixed-public.csv`, `reports/mixed-public.json`

## Known limitations

- Scans are stored in memory. Restarting the app loses scan records. The store is thread-safe and uses a bounded four-worker pool, but it is not durable or multi-process.
- The local UI/API has no user login or CSRF protection. Bind it to loopback only; do not expose it publicly.
- The target allowlist defaults to loopback. Setting `ASSESSMENT_ALLOWED_HOSTS` expands it, but only for hosts you are explicitly authorized to test.
- Checks are HTTP response/header checks. They do not execute a browser, run JavaScript, evaluate CSP meta tags or cover pages other than the configured paths.
- WEB-008 looks only for the configured `debug_trace` field. HTTP 500 alone is not treated as disclosure.
- Per-request timeout is enforced (default 5 seconds, maximum 30), plus a five-redirect limit. There is no separate whole-scan deadline.
- MFA, SSO, login brute force, HTTPS-only cookie checks and non-HTTP targets are outside scope. Each role gets one login attempt per scan.
- `not_applicable` is supported in the result model and reports, but with the supplied lab every requested rule applies. A verified login that sets no configured cookie produces `inconclusive` because it may be a configuration gap.
- Full scans require non-empty analyst and admin credentials. Public scans do not log in and accept blank optional credentials.