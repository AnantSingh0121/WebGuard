"""Security checks WEB-001 to WEB-008 and the scan orchestrator."""
from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import re
from typing import Any, Callable
from urllib.parse import urlsplit

from .config import ScanConfig
from .http_client import (
    AuthorizedHttpClient,
    HttpResponse,
    RedirectHop,
    RequestFailure,
)

logger = logging.getLogger(__name__)

PUBLIC_CHECK_IDS = ("WEB-001", "WEB-002", "WEB-005", "WEB-008")
FULL_CHECK_IDS = (
    "WEB-001",
    "WEB-002",
    "WEB-003",
    "WEB-004",
    "WEB-005",
    "WEB-006",
    "WEB-007",
    "WEB-008",
)
FINAL_STATUSES = ("completed", "partial", "failed")
RESULT_STATUSES = ("pass", "fail", "inconclusive", "error", "not_applicable")

CHECK_TITLES = {
    "WEB-001": "Framing protection",
    "WEB-002": "MIME sniffing protection",
    "WEB-003": "Session cookie HttpOnly",
    "WEB-004": "Session cookie SameSite",
    "WEB-005": "Authentication enforcement",
    "WEB-006": "Role enforcement",
    "WEB-007": "Sensitive response caching",
    "WEB-008": "Diagnostic disclosure",
}

_RESOURCE_KEYS = {
    "WEB-001": "catalog",
    "WEB-002": "catalog",
    "WEB-003": "login",
    "WEB-004": "login",
    "WEB-005": "private_profile",
    "WEB-006": "admin",
    "WEB-007": "private_profile",
    "WEB-008": "diagnostics",
}

_AUTH_CONTEXTS = {
    "WEB-001": "public",
    "WEB-002": "public",
    "WEB-003": "analyst",
    "WEB-004": "analyst",
    "WEB-005": "public",
    "WEB-006": "admin",
    "WEB-007": "analyst",
    "WEB-008": "public",
}

_MISSING = object()
_BROAD_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:$")


def requested_check_ids(mode: str) -> tuple[str, ...]:
    return FULL_CHECK_IDS if mode == "full" else PUBLIC_CHECK_IDS


def auth_context_for(check_id: str) -> str:
    return _AUTH_CONTEXTS[check_id]


def resource_for(check_id: str, config: ScanConfig) -> str:
    key = _RESOURCE_KEYS[check_id]
    if key == "login":
        return config.login.login_path
    return getattr(config.paths, key)


def _clip(value: object, limit: int) -> str:
    text = re.sub(r"\s+", " ", "" if value is None else str(value)).strip()
    if len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _result(
    check_id: str,
    config: ScanConfig,
    status: str,
    *,
    evidence: object = "",
    explanation: object = "",
    remediation: object = "",
    severity: str | None = None,
    rationale: object = "",
) -> dict[str, Any]:
    if status not in RESULT_STATUSES:
        raise ValueError(f"Unknown result status: {status}")
    result: dict[str, Any] = {
        "check_id": check_id,
        "title": CHECK_TITLES[check_id],
        "resource": resource_for(check_id, config),
        "auth_context": auth_context_for(check_id),
        "status": status,
        "evidence": _clip(evidence, 500),
        "explanation": _clip(explanation, 800),
        "remediation": _clip(remediation, 500),
    }
    if status == "fail":
        result["severity"] = severity or "medium"
        result["rationale"] = _clip(rationale, 400)
    return result


def _pass(check_id: str, config: ScanConfig, *, evidence: object, explanation: object) -> dict[str, Any]:
    return _result(check_id, config, "pass", evidence=evidence, explanation=explanation)


def _fail(
    check_id: str,
    config: ScanConfig,
    *,
    evidence: object,
    explanation: object,
    remediation: object,
    severity: str,
    rationale: object,
) -> dict[str, Any]:
    return _result(
        check_id,
        config,
        "fail",
        evidence=evidence,
        explanation=explanation,
        remediation=remediation,
        severity=severity,
        rationale=rationale,
    )


def _inconclusive(
    check_id: str,
    config: ScanConfig,
    *,
    explanation: object,
    evidence: object = "",
    remediation: object = "",
) -> dict[str, Any]:
    return _result(
        check_id,
        config,
        "inconclusive",
        evidence=evidence,
        explanation=explanation,
        remediation=remediation,
    )


def _error_result(
    check_id: str,
    config: ScanConfig,
    *,
    explanation: object,
    evidence: object = "",
    remediation: object = (
        "Confirm that the target origin is available and the configured path is "
        "correct, then rerun the scan."
    ),
) -> dict[str, Any]:
    return _result(
        check_id,
        config,
        "error",
        evidence=evidence,
        explanation=explanation,
        remediation=remediation,
    )


def make_missing_result(check_id: str, config: ScanConfig, reason: str) -> dict[str, Any]:
    """Create an error result when a requested check never produced a result."""
    return _error_result(check_id, config, explanation=reason)


@dataclass(frozen=True)
class CookieAttributes:
    name: str
    path: str | None
    httponly: bool
    secure: bool
    samesite: str | None


@dataclass(frozen=True)
class LoginOutcome:
    verified: bool
    technical: bool
    reason: str
    cookie: CookieAttributes | None = None


def parse_session_cookie(
    set_cookie_headers: list[str], wanted_name: str
) -> CookieAttributes | None:
    """Return attributes of the last matching Set-Cookie header, without its value."""
    found: CookieAttributes | None = None
    for header in set_cookie_headers:
        segments = header.split(";")
        name, separator, _value = segments[0].partition("=")
        if not separator or name.strip() != wanted_name:
            continue
        httponly = False
        secure = False
        samesite: str | None = None
        path: str | None = None
        for segment in segments[1:]:
            stripped = segment.strip()
            if not stripped:
                continue
            key, _sep, val = stripped.partition("=")
            key = key.strip().lower()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] == '"':
                val = val[1:-1]
            if key == "httponly":
                httponly = True
            elif key == "secure":
                secure = True
            elif key == "samesite":
                samesite = val
            elif key == "path":
                path = val
        found = CookieAttributes(
            name=wanted_name,
            path=path,
            httponly=httponly,
            secure=secure,
            samesite=samesite,
        )
    return found


def _json_payload(response: HttpResponse) -> Any:
    try:
        return response.json()
    except (ValueError, TypeError):
        return _MISSING


def perform_login(
    config: ScanConfig, client: AuthorizedHttpClient, role_name: str
) -> LoginOutcome:
    """Try one form login and verify it through the whoami endpoint."""
    credentials = (
        config.login.analyst if role_name == "analyst" else config.login.admin
    )
    try:
        response = client.post_form(
            config.login.login_path,
            {
                config.login.username_field: credentials.username,
                config.login.password_field: credentials.password,
            },
        )
    except RequestFailure as exc:
        return LoginOutcome(
            verified=False, technical=True, reason=f"Login request failed: {exc}"
        )

    collected_cookies = list(response.set_cookies)
    if response.status >= 400:
        return LoginOutcome(
            verified=False,
            technical=True,
            reason=f"Login endpoint returned HTTP {response.status}.",
        )

    payload = _json_payload(response)
    if payload is _MISSING or not isinstance(payload, dict):
        return LoginOutcome(
            verified=False,
            technical=False,
            reason="The login response was not a JSON object.",
        )

    authenticated = payload.get("authenticated")
    if authenticated is not True:
        reason = (
            "The login request was rejected for this account."
            if authenticated is False
            else "The login response did not confirm authentication."
        )
        return LoginOutcome(verified=False, technical=False, reason=reason)

    try:
        whoami = client.get(config.login.whoami_path)
    except RequestFailure as exc:
        return LoginOutcome(
            verified=False,
            technical=True,
            reason=f"Session verification request failed: {exc}",
        )
    collected_cookies.extend(whoami.set_cookies)
    cookie = parse_session_cookie(collected_cookies, config.login.session_cookie)

    if whoami.status != 200:
        return LoginOutcome(
            verified=False,
            technical=False,
            reason=f"Session verification returned HTTP {whoami.status}.",
            cookie=cookie,
        )
    who_payload = _json_payload(whoami)
    actual_role = (
        who_payload.get(config.login.role_field)
        if isinstance(who_payload, dict)
        else None
    )
    if actual_role != credentials.role:
        return LoginOutcome(
            verified=False,
            technical=False,
            reason="Session verification did not return the expected role.",
            cookie=cookie,
        )
    return LoginOutcome(
        verified=True, technical=False, reason="Login verified.", cookie=cookie
    )


@dataclass
class ScanContext:
    config: ScanConfig
    public: AuthorizedHttpClient
    analyst: AuthorizedHttpClient | None = None
    admin: AuthorizedHttpClient | None = None
    analyst_login: LoginOutcome | None = None
    admin_login: LoginOutcome | None = None


def _header_line(name: str, values: list[str]) -> str:
    if not values:
        return f"{name}: absent"
    shown = " | ".join(_clip(value, 160) for value in values)
    return f"{name}: {shown}"


def _cookie_evidence(cookie: CookieAttributes) -> str:
    parts = [cookie.name]
    if cookie.path is not None:
        parts.append(f"Path={_clip(cookie.path, 80)}")
    if cookie.samesite is not None:
        parts.append(f"SameSite={_clip(cookie.samesite, 30) or '(empty)'}")
    parts.append(f"HttpOnly {'present' if cookie.httponly else 'absent'}")
    parts.append(f"Secure {'present' if cookie.secure else 'absent'}")
    return "; ".join(parts)


def _frame_ancestors_restrictive(sources: list[str]) -> bool:
    if not sources:
        return False
    restrictive = False
    for raw in sources:
        source = raw.strip().lower()
        if not source:
            continue
        if source == "*" or _BROAD_SCHEME_RE.fullmatch(source):
            return False
        if source in ("'none'", "'self'"):
            restrictive = True
            continue
        if source.startswith("'"):
            continue
        host_part = source.split("://", 1)[1] if "://" in source else source
        host_part = host_part.split("/", 1)[0]
        if host_part.startswith("["):
            end = host_part.find("]")
            if end > 1:
                restrictive = True
            continue
        host = host_part.split(":", 1)[0]
        if host.startswith("*."):
            host = host[2:]
        if not host or host == "*":
            return False
        restrictive = True
    return restrictive


def _csp_framing_restrictive(header_value: str) -> bool:
    for policy in header_value.split(","):
        for segment in policy.split(";"):
            tokens = segment.strip().split()
            if not tokens:
                continue
            if tokens[0].lower() == "frame-ancestors":
                if _frame_ancestors_restrictive(tokens[1:]):
                    return True
                break
    return False


def _xfo_protective(values: list[str]) -> bool:
    normalized = [value.strip().lower() for value in values if value.strip()]
    return bool(normalized) and all(
        value in ("deny", "sameorigin") for value in normalized
    )


def _has_record(response: HttpResponse, marker: str, key: str) -> bool:
    if marker and marker in response.text:
        return True
    payload = _json_payload(response)
    if isinstance(payload, dict):
        value = payload.get(key)
        if value not in (None, "", [], {}):
            return True
    return False


def _walk_has_key(value: Any, key: str) -> bool:
    if isinstance(value, dict):
        if key in value:
            return True
        return any(_walk_has_key(item, key) for item in value.values())
    if isinstance(value, list):
        return any(_walk_has_key(item, key) for item in value)
    return False


def _contains_debug_trace(response: HttpResponse) -> bool:
    payload = _json_payload(response)
    if payload is not _MISSING:
        return _walk_has_key(payload, "debug_trace")
    return re.search(r'["\']?debug_trace["\']?\s*[:=]', response.text) is not None


def _normalized_path(value: str) -> str:
    return urlsplit(value).path.rstrip("/") or "/"


def _login_redirect(
    response: HttpResponse, login_path: str
) -> RedirectHop | None:
    wanted = _normalized_path(login_path)
    for hop in response.history:
        try:
            if _normalized_path(hop.to_url) == wanted:
                return hop
        except ValueError:
            continue
    return None


def _login_gap(
    ctx: ScanContext,
    check_id: str,
    outcome: LoginOutcome | None,
    role_label: str,
    purpose: str,
) -> dict[str, Any] | None:
    config = ctx.config
    if outcome is None:
        return _error_result(
            check_id,
            config,
            explanation=f"The {role_label} login was not attempted. {purpose}",
        )
    if outcome.technical:
        return _error_result(
            check_id,
            config,
            explanation=(
                f"The {role_label} login could not be completed: {outcome.reason} "
                f"{purpose}"
            ),
            remediation=(
                "Confirm that the login and session verification endpoints are "
                "available and that the timeout is suitable, then rerun the scan."
            ),
        )
    if not outcome.verified:
        return _inconclusive(
            check_id,
            config,
            evidence="",
            explanation=f"The {role_label} login was not verified: {outcome.reason} {purpose}",
            remediation=(
                "Check the login path, form field names, credentials, session "
                "verification path and expected role, then rerun the scan."
            ),
        )
    return None


# ---------------------------------------------------------------------------
# Checks


def check_framing(ctx: ScanContext) -> dict[str, Any]:
    """WEB-001: enforced CSP frame-ancestors or a valid X-Frame-Options."""
    check_id = "WEB-001"
    config = ctx.config
    resource = config.paths.catalog
    response = ctx.public.get(resource)
    csp_values = response.header_values("Content-Security-Policy")
    xfo_values = response.header_values("X-Frame-Options")
    observed = (
        f"{_header_line('Content-Security-Policy', csp_values)}; "
        f"{_header_line('X-Frame-Options', xfo_values)}"
    )
    limit_note = (
        "Limit: this header-only check does not execute a browser, cover other "
        "pages, or evaluate policies delivered in a meta tag."
    )
    if response.status != 200:
        return _error_result(
            check_id,
            config,
            evidence=f"HTTP {response.status}; {observed}",
            explanation=(
                f"Expected HTTP 200 from the catalog, received HTTP {response.status}. "
                "Framing protection could not be evaluated."
            ),
        )
    if any(_csp_framing_restrictive(value) for value in csp_values):
        return _pass(
            check_id,
            config,
            evidence=observed,
            explanation=(
                "An enforced Content-Security-Policy frame-ancestors directive "
                f"restricts framing. {limit_note}"
            ),
        )
    if _xfo_protective(xfo_values):
        return _pass(
            check_id,
            config,
            evidence=observed,
            explanation=(
                "X-Frame-Options uses DENY or SAMEORIGIN. "
                "An enforced CSP frame-ancestors directive was not observed, so this "
                f"check relies on the legacy header. {limit_note}"
            ),
        )
    return _fail(
        check_id,
        config,
        evidence=observed,
        explanation=(
            "Neither an enforced CSP frame-ancestors restriction nor a valid "
            f"X-Frame-Options value was observed. {limit_note}"
        ),
        remediation=(
            "Send Content-Security-Policy: frame-ancestors 'none' (or "
            "X-Frame-Options: DENY or SAMEORIGIN) on catalog responses."
        ),
        severity="medium",
        rationale="Other sites may frame the catalog and trick users into unintended actions.",
    )


def check_mime_sniffing(ctx: ScanContext) -> dict[str, Any]:
    """WEB-002: X-Content-Type-Options must be nosniff."""
    check_id = "WEB-002"
    config = ctx.config
    resource = config.paths.catalog
    response = ctx.public.get(resource)
    values = response.header_values("X-Content-Type-Options")
    if response.status != 200:
        return _error_result(
            check_id,
            config,
            evidence=f"HTTP {response.status}; {_header_line('X-Content-Type-Options', values)}",
            explanation=(
                f"Expected HTTP 200 from the catalog, received HTTP {response.status}. "
                "MIME sniffing protection could not be evaluated."
            ),
        )
    normalized = [value.strip().lower() for value in values if value.strip()]
    if normalized and all(value == "nosniff" for value in normalized):
        return _pass(
            check_id,
            config,
            evidence="nosniff",
            explanation="Required header present.",
        )
    if not values:
        evidence = "absent"
        explanation = "The X-Content-Type-Options header is absent."
    else:
        evidence = " | ".join(_clip(value, 200) for value in values)
        explanation = "The X-Content-Type-Options header is not set to nosniff."
    return _fail(
        check_id,
        config,
        evidence=evidence,
        explanation=explanation,
        remediation="Set X-Content-Type-Options: nosniff on catalog responses.",
        severity="medium",
        rationale="Browsers may guess a different content type and handle content unsafely.",
    )


def _check_httponly(ctx: ScanContext) -> dict[str, Any]:
    """WEB-003: the configured session cookie must declare HttpOnly."""
    check_id = "WEB-003"
    config = ctx.config
    gap = _login_gap(
        ctx,
        check_id,
        ctx.analyst_login,
        "analyst",
        "The session cookie's HttpOnly attribute was not assessed.",
    )
    if gap is not None:
        return gap
    cookie = ctx.analyst_login.cookie if ctx.analyst_login else None
    if cookie is None:
        return _inconclusive(
            check_id,
            config,
            evidence="Configured session cookie not observed",
            explanation=(
                "Login was verified, but no Set-Cookie header was observed for the "
                "configured session cookie, so its attributes were not assessed."
            ),
            remediation="Confirm the configured session cookie name, then rerun the scan.",
        )
    evidence = _cookie_evidence(cookie)
    if cookie.httponly:
        return _pass(
            check_id,
            config,
            evidence=evidence,
            explanation="The configured session cookie declares HttpOnly.",
        )
    return _fail(
        check_id,
        config,
        evidence=evidence,
        explanation="The configured session cookie does not declare HttpOnly.",
        remediation="Add the HttpOnly attribute to the session cookie.",
        severity="high",
        rationale="Scripts can read the session cookie, so a cross-site scripting flaw could steal the session.",
    )


def _check_samesite(ctx: ScanContext) -> dict[str, Any]:
    """WEB-004: the configured session cookie must explicitly use Lax or Strict."""
    check_id = "WEB-004"
    config = ctx.config
    gap = _login_gap(
        ctx,
        check_id,
        ctx.analyst_login,
        "analyst",
        "The session cookie's SameSite attribute was not assessed.",
    )
    if gap is not None:
        return gap
    cookie = ctx.analyst_login.cookie if ctx.analyst_login else None
    if cookie is None:
        return _inconclusive(
            check_id,
            config,
            evidence="Configured session cookie not observed",
            explanation=(
                "Login was verified, but no Set-Cookie header was observed for the "
                "configured session cookie, so its SameSite attribute was not assessed."
            ),
            remediation="Confirm the configured session cookie name, then rerun the scan.",
        )
    evidence = _cookie_evidence(cookie)
    limit_note = (
        "Limit: SameSite is a browser-side control and does not replace CSRF tokens; "
        "it does not stop same-site attacks, and older clients may ignore it."
    )
    value = cookie.samesite
    if value is not None and value.lower() in ("lax", "strict"):
        return _pass(
            check_id,
            config,
            evidence=evidence,
            explanation=f"SameSite={value} is declared. {limit_note}",
        )
    if value is None:
        detail = "The configured session cookie does not declare a SameSite attribute."
    elif not value:
        detail = "The configured session cookie declares SameSite without a value."
    else:
        detail = (
            f"The configured session cookie declares SameSite={_clip(value, 30)}, "
            "which does not meet the policy requiring Lax or Strict."
        )
    return _fail(
        check_id,
        config,
        evidence=evidence,
        explanation=f"{detail} {limit_note}",
        remediation="Set SameSite=Lax or SameSite=Strict on the session cookie.",
        severity="medium",
        rationale="Cross-site requests may send the session cookie, increasing cross-site request forgery risk.",
    )


def _check_auth_enforcement(ctx: ScanContext) -> dict[str, Any]:
    """WEB-005: an unauthenticated request must not receive the private profile."""
    check_id = "WEB-005"
    config = ctx.config
    resource = config.paths.private_profile
    response = ctx.public.get(resource)

    if response.status in (401, 403):
        return _pass(
            check_id,
            config,
            evidence=f"HTTP {response.status}",
            explanation="The unauthenticated request was denied.",
        )

    if 200 <= response.status < 300 and _has_record(
        response, config.profile_marker, "profile"
    ):
        return _fail(
            check_id,
            config,
            evidence=f"HTTP {response.status}; protected profile record returned",
            explanation=(
                "An unauthenticated request received the protected synthetic profile."
            ),
            remediation=(
                "Require an authenticated session before returning the private profile."
            ),
            severity="critical",
            rationale="An unauthenticated client can read a protected profile.",
        )

    login_hop = _login_redirect(response, config.login.login_path)
    if login_hop is not None:
        return _pass(
            check_id,
            config,
            evidence=f"HTTP {login_hop.status} redirect to {config.login.login_path}",
            explanation=(
                "The unauthenticated request was redirected to the login resource."
            ),
        )

    if 200 <= response.status < 300:
        evidence = f"HTTP {response.status}; protected profile record not found"
        explanation = (
            "The unauthenticated response did not establish either access denial or "
            "protected profile exposure."
        )
    else:
        evidence = f"HTTP {response.status}"
        explanation = (
            f"HTTP {response.status} does not establish access denial or protected "
            "profile exposure."
        )
    return _inconclusive(
        check_id,
        config,
        evidence=evidence,
        explanation=explanation,
        remediation=(
            "Confirm the private profile path and expected profile marker, then rerun "
            "the scan."
        ),
    )


def _check_role_enforcement(ctx: ScanContext) -> dict[str, Any]:
    """WEB-006: verify admin access first, then confirm the analyst is denied."""
    check_id = "WEB-006"
    config = ctx.config
    analyst_login = ctx.analyst_login
    admin_login = ctx.admin_login

    if (analyst_login and analyst_login.technical) or (
        admin_login and admin_login.technical
    ):
        problems = []
        if analyst_login and analyst_login.technical:
            problems.append(f"analyst login failed: {analyst_login.reason}")
        if admin_login and admin_login.technical:
            problems.append(f"administrator login failed: {admin_login.reason}")
        return _error_result(
            check_id,
            config,
            explanation=(
                f"The {'; '.join(problems)} Role enforcement could not be assessed."
            ),
            remediation=(
                "Confirm that the login and session verification endpoints are "
                "available and that the timeout is suitable, then rerun the scan."
            ),
        )

    if not analyst_login or not admin_login or not analyst_login.verified or not admin_login.verified:
        if not analyst_login or not admin_login:
            explanation = (
                "The required sessions were not created, so role enforcement was not assessed."
            )
        elif not admin_login.verified and not analyst_login.verified:
            explanation = (
                "Neither the administrator session nor the analyst session was verified. "
                f"Administrator: {admin_login.reason} Analyst: {analyst_login.reason} "
                "Role enforcement was not assessed."
            )
        elif not admin_login.verified:
            explanation = (
                "The administrator session was not verified, so administrator access "
                f"to the record could not be confirmed. {admin_login.reason}"
            )
        else:
            explanation = (
                "The analyst session was not verified, so analyst access to the admin "
                f"resource could not be assessed. {analyst_login.reason}"
            )
        return _inconclusive(
            check_id,
            config,
            explanation=explanation,
            remediation=(
                "Check the login path, form field names, credentials, session "
                "verification path and expected roles, then rerun the scan."
            ),
        )

    admin_client = ctx.admin
    analyst_client = ctx.analyst
    if admin_client is None or analyst_client is None:
        return _error_result(
            check_id,
            config,
            explanation="The role sessions were not available. Role enforcement was not assessed.",
        )

    try:
        admin_response = admin_client.get(config.paths.admin)
    except RequestFailure as exc:
        return _error_result(
            check_id,
            config,
            explanation=(
                f"The administrator request to the admin resource failed: {exc} "
                "Role enforcement could not be assessed."
            ),
        )

    if admin_response.status != 200:
        return _inconclusive(
            check_id,
            config,
            evidence=f"Admin session: HTTP {admin_response.status}",
            explanation=(
                "Administrator access to the synthetic admin record could not be "
                "verified, so role enforcement was not assessed."
            ),
            remediation=(
                "Confirm that the administrator can access the configured admin path, "
                "then rerun the scan."
            ),
        )
    if not _has_record(admin_response, config.admin_marker, "admin_record"):
        return _inconclusive(
            check_id,
            config,
            evidence="Admin session: HTTP 200; admin record marker not found",
            explanation=(
                "The administrator response did not contain the expected synthetic "
                "admin record, so role enforcement was not assessed."
            ),
            remediation=(
                "Confirm the configured admin path and expected admin record marker, "
                "then rerun the scan."
            ),
        )

    try:
        analyst_response = analyst_client.get(config.paths.admin)
    except RequestFailure as exc:
        return _error_result(
            check_id,
            config,
            evidence="Admin session: HTTP 200 with admin record",
            explanation=(
                f"The analyst request to the admin resource failed: {exc} "
                "Role enforcement could not be concluded."
            ),
        )

    admin_evidence = "Admin session: HTTP 200 with admin record"
    if 200 <= analyst_response.status < 300 and _has_record(
        analyst_response, config.admin_marker, "admin_record"
    ):
        return _fail(
            check_id,
            config,
            evidence=(
                f"{admin_evidence}; analyst session: HTTP {analyst_response.status} "
                "with admin record"
            ),
            explanation=(
                "Administrator access was verified, and the analyst session also "
                "received the administrator-only record."
            ),
            remediation=(
                "Enforce an administrator role check on the server for the admin resource."
            ),
            severity="critical",
            rationale="An analyst session can read an administrator-only record.",
        )

    if analyst_response.status in (401, 403, 404):
        return _pass(
            check_id,
            config,
            evidence=(
                f"{admin_evidence}; analyst session: HTTP {analyst_response.status}, "
                "record not returned"
            ),
            explanation=(
                "Administrator access was verified, and the analyst session did not "
                "receive the admin record."
            ),
        )

    login_hop = _login_redirect(analyst_response, config.login.login_path)
    if login_hop is not None:
        return _pass(
            check_id,
            config,
            evidence=(
                f"{admin_evidence}; analyst session: HTTP {login_hop.status} redirect "
                f"to {config.login.login_path}"
            ),
            explanation=(
                "Administrator access was verified, and the analyst session was "
                "redirected to login without receiving the admin record."
            ),
        )

    if 200 <= analyst_response.status < 300:
        evidence = (
            f"{admin_evidence}; analyst session: HTTP {analyst_response.status} "
            "without the admin record marker"
        )
        explanation = (
            "The analyst response did not contain the expected admin record, but it "
            "also did not clearly deny access."
        )
    else:
        evidence = f"{admin_evidence}; analyst session: HTTP {analyst_response.status}"
        explanation = (
            f"The analyst response (HTTP {analyst_response.status}) did not establish "
            "whether the admin record is exposed."
        )
    return _inconclusive(
        check_id,
        config,
        evidence=evidence,
        explanation=explanation,
        remediation=(
            "Confirm the analyst denial response and the configured admin record "
            "marker, then rerun the scan."
        ),
    )


def _check_cache_control(ctx: ScanContext) -> dict[str, Any]:
    """WEB-007: the authenticated private profile needs Cache-Control: no-store."""
    check_id = "WEB-007"
    config = ctx.config
    resource = config.paths.private_profile
    gap = _login_gap(
        ctx,
        check_id,
        ctx.analyst_login,
        "analyst",
        "The authenticated profile response was not assessed.",
    )
    if gap is not None:
        return gap
    if ctx.analyst is None:
        return _error_result(
            check_id, config, explanation="The analyst session was not available."
        )

    response = ctx.analyst.get(resource)
    if response.status in (401, 403):
        return _inconclusive(
            check_id,
            config,
            evidence=f"HTTP {response.status}",
            explanation=(
                "The verified analyst session could not access the private profile, "
                "so its cache policy was not assessed."
            ),
            remediation=(
                "Confirm that the analyst can access the configured private profile, "
                "then rerun the scan."
            ),
        )
    login_hop = _login_redirect(response, config.login.login_path)
    if login_hop is not None:
        return _inconclusive(
            check_id,
            config,
            evidence=(
                f"HTTP {login_hop.status} redirect to {config.login.login_path}"
            ),
            explanation=(
                "The analyst session was redirected to login, so the authenticated "
                "private profile response was not assessed."
            ),
            remediation=(
                "Confirm session verification for the analyst account, then rerun the scan."
            ),
        )
    if not (200 <= response.status < 300):
        return _error_result(
            check_id,
            config,
            evidence=f"HTTP {response.status}",
            explanation=(
                f"Expected HTTP 200 from the private profile, received HTTP "
                f"{response.status}. The cache policy could not be evaluated."
            ),
        )

    values = response.header_values("Cache-Control")
    evidence = _header_line("Cache-Control", values)
    no_store = any(
        part.strip().lower() == "no-store"
        for value in values
        for part in value.split(",")
    )
    if no_store:
        return _pass(
            check_id,
            config,
            evidence=evidence,
            explanation="The authenticated private profile response declares Cache-Control: no-store.",
        )
    return _fail(
        check_id,
        config,
        evidence=evidence,
        explanation=(
            "The authenticated private profile response does not declare "
            "Cache-Control: no-store."
        ),
        remediation="Set Cache-Control: no-store on authenticated private profile responses.",
        severity="medium",
        rationale="Browsers or shared caches may retain sensitive authenticated content.",
    )


def _check_diagnostics(ctx: ScanContext) -> dict[str, Any]:
    """WEB-008: presence of debug_trace fails; a generic server error passes."""
    check_id = "WEB-008"
    config = ctx.config
    resource = config.paths.diagnostics
    response = ctx.public.get(resource)
    disclosed = _contains_debug_trace(response)

    if disclosed:
        return _fail(
            check_id,
            config,
            evidence=f"HTTP {response.status}; debug_trace field present",
            explanation="The diagnostics response contains the debug_trace field.",
            remediation=(
                "Remove debug_trace from error responses and return a generic error body."
            ),
            severity="high",
            rationale="Diagnostic details can help an attacker map internals, and HTTP 500 alone does not show disclosure.",
        )

    if response.status == 404:
        return _error_result(
            check_id,
            config,
            evidence="HTTP 404; debug_trace field absent",
            explanation=(
                "The diagnostics resource is missing, so diagnostic disclosure could "
                "not be assessed."
            ),
        )
    if 500 <= response.status <= 599:
        return _pass(
            check_id,
            config,
            evidence=f"HTTP {response.status}; debug_trace field absent",
            explanation=(
                "The response is a server error without the debug_trace field, which "
                "matches a generic error."
            ),
        )
    return _inconclusive(
        check_id,
        config,
        evidence=f"HTTP {response.status}; debug_trace field absent",
        explanation=(
            "The diagnostics endpoint did not return a server error, so diagnostic "
            "disclosure could not be assessed."
        ),
        remediation=(
            "Confirm that the configured diagnostics path returns a simulated server "
            "error, then rerun the scan."
        ),
    )


CHECK_FUNCTIONS: dict[str, Callable[[ScanContext], dict[str, Any]]] = {
    "WEB-001": check_framing,
    "WEB-002": check_mime_sniffing,
    "WEB-003": _check_httponly,
    "WEB-004": _check_samesite,
    "WEB-005": _check_auth_enforcement,
    "WEB-006": _check_role_enforcement,
    "WEB-007": _check_cache_control,
    "WEB-008": _check_diagnostics,
}


class AssessmentEngine:
    """Run the requested checks sequentially in separate auth contexts."""

    def __init__(
        self,
        config: ScanConfig,
        *,
        on_result: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.config = config
        self.on_result = on_result
        self.results: list[dict[str, Any]] = []

    def _emit(self, check_id: str, ctx: ScanContext) -> None:
        try:
            result = CHECK_FUNCTIONS[check_id](ctx)
        except RequestFailure as exc:
            result = _error_result(
                check_id,
                self.config,
                evidence="",
                explanation=(
                    f"Request failed: {exc} The check could not be evaluated; other "
                    "checks were preserved."
                ),
            )
        except Exception as exc:  # Defensive: keep the rest of the scan alive.
            logger.error(
                "Check %s stopped by an unexpected internal error (%s).",
                check_id,
                type(exc).__name__,
            )
            result = _error_result(
                check_id,
                self.config,
                evidence="",
                explanation=(
                    "An internal error stopped this check before it could be evaluated."
                ),
                remediation="Inspect the engine logs and rerun the scan.",
            )
        self.results.append(result)
        if self.on_result is not None:
            self.on_result(result)

    def run(self) -> list[dict[str, Any]]:
        public = AuthorizedHttpClient(
            self.config.target_origin,
            timeout=self.config.timeout,
            max_redirects=self.config.max_redirects,
            persist_cookies=False,
        )
        analyst: AuthorizedHttpClient | None = None
        admin: AuthorizedHttpClient | None = None
        try:
            if self.config.mode == "public":
                ctx = ScanContext(config=self.config, public=public)
                for check_id in PUBLIC_CHECK_IDS:
                    self._emit(check_id, ctx)
            else:
                analyst = AuthorizedHttpClient(
                    self.config.target_origin,
                    timeout=self.config.timeout,
                    max_redirects=self.config.max_redirects,
                )
                admin = AuthorizedHttpClient(
                    self.config.target_origin,
                    timeout=self.config.timeout,
                    max_redirects=self.config.max_redirects,
                )
                analyst_login = perform_login(self.config, analyst, "analyst")
                admin_login = perform_login(self.config, admin, "admin")
                ctx = ScanContext(
                    config=self.config,
                    public=public,
                    analyst=analyst,
                    admin=admin,
                    analyst_login=analyst_login,
                    admin_login=admin_login,
                )
                for check_id in FULL_CHECK_IDS:
                    self._emit(check_id, ctx)
            return list(self.results)
        finally:
            for client in (public, analyst, admin):
                if client is not None:
                    client.close()
