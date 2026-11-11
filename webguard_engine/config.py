"""Scan configuration: validation, safe origins, paths and form defaults."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from typing import Iterable, Mapping
from urllib.parse import urlsplit

DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")
MODES = ("public", "full")
PASSWORD_FIELDS = ("analyst_password", "admin_password")

FORM_FIELD_NAMES = (
    "target_origin",
    "mode",
    "catalog_path",
    "private_profile_path",
    "admin_path",
    "diagnostics_path",
    "login_path",
    "whoami_path",
    "session_cookie",
    "username_field",
    "password_field",
    "role_field",
    "analyst_username",
    "analyst_password",
    "analyst_role",
    "admin_username",
    "admin_password",
    "admin_role",
    "profile_marker",
    "admin_marker",
    "timeout_seconds",
)

LAB_DEFAULTS = {
    "target_origin": "http://127.0.0.1:8081",
    "mode": "full",
    "catalog_path": "/catalog",
    "private_profile_path": "/private/profile",
    "admin_path": "/admin",
    "diagnostics_path": "/diagnostics",
    "login_path": "/login",
    "whoami_path": "/whoami",
    "session_cookie": "lab_session",
    "username_field": "username",
    "password_field": "password",
    "role_field": "role",
    "analyst_username": "analyst",
    "analyst_password": "analyst-lab",
    "analyst_role": "analyst",
    "admin_username": "admin",
    "admin_password": "admin-lab",
    "admin_role": "admin",
    "profile_marker": "Synthetic profile",
    "admin_marker": "Synthetic restricted record",
    "timeout_seconds": "5",
}

_HOST_RE = re.compile(r"^[a-z0-9.\-:]+$")
_PATH_RE = re.compile(r"^/(?![/\\])[^\s#\\]*$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
_COOKIE_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}$")
_ROLE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


class ConfigError(ValueError):
    """A scan setting is missing or unsafe. Messages never contain secrets."""


@dataclass(frozen=True)
class RoleCredentials:
    username: str
    password: str = field(repr=False)
    role: str


@dataclass(frozen=True)
class EnginePaths:
    catalog: str = "/catalog"
    private_profile: str = "/private/profile"
    admin: str = "/admin"
    diagnostics: str = "/diagnostics"


@dataclass(frozen=True)
class LoginSettings:
    login_path: str = "/login"
    username_field: str = "username"
    password_field: str = "password"
    whoami_path: str = "/whoami"
    role_field: str = "role"
    session_cookie: str = "lab_session"
    analyst: RoleCredentials = field(
        default_factory=lambda: RoleCredentials("analyst", "analyst-lab", "analyst")
    )
    admin: RoleCredentials = field(
        default_factory=lambda: RoleCredentials("admin", "admin-lab", "admin")
    )


@dataclass(frozen=True)
class ScanConfig:
    target_origin: str
    mode: str
    paths: EnginePaths
    login: LoginSettings
    profile_marker: str
    admin_marker: str
    timeout: float = 5.0
    max_redirects: int = 5


def normalize_allowed_hosts(hosts: Iterable[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for raw in hosts:
        host = str(raw).strip().lower()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not host or not _HOST_RE.fullmatch(host):
            raise ConfigError("The allowed target host list contains an invalid host.")
        normalized.append(host)
    if not normalized:
        raise ConfigError("At least one allowed target host is required.")
    return tuple(dict.fromkeys(normalized))


def allowed_hosts_from_env() -> tuple[str, ...]:
    raw = os.environ.get("ASSESSMENT_ALLOWED_HOSTS")
    if raw is None:
        return DEFAULT_ALLOWED_HOSTS
    return normalize_allowed_hosts(raw.split(","))


def _origin_from_parts(raw: str, *, target_origin: bool) -> str:
    if not isinstance(raw, str):
        raise ConfigError("The origin must be text.")
    value = raw.strip()
    if not value or len(value) > 2048:
        raise ConfigError("The origin is empty or too long.")
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() or c == "\\" for c in value):
        raise ConfigError("The origin contains unsafe characters.")
    if target_origin and ("?" in value or "#" in value):
        raise ConfigError("The target origin must not include a query or fragment.")
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ConfigError("The origin must use http or https.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ConfigError("The origin must not include credentials.")
    host = parts.hostname
    if not host:
        raise ConfigError("The origin must include a host.")
    host = host.lower()
    if not _HOST_RE.fullmatch(host):
        raise ConfigError("The origin host is not valid.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ConfigError("The origin port is not valid.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError("The origin port is not valid.")
    if target_origin and parts.path not in ("", "/"):
        raise ConfigError("The target origin must not include a path.")
    default_port = 443 if scheme == "https" else 80
    effective_port = port if port is not None else default_port
    host_display = f"[{host}]" if ":" in host else host
    if effective_port == default_port:
        return f"{scheme}://{host_display}"
    return f"{scheme}://{host_display}:{effective_port}"


def canonical_origin_of_url(url: str) -> str:
    """Return the canonical origin of an absolute HTTP(S) URL."""
    return _origin_from_parts(url, target_origin=False)


def normalize_origin(value: str, allowed_hosts: Iterable[str] | None = None) -> str:
    """Validate an authorized target origin and return its canonical form."""
    canonical = _origin_from_parts(value, target_origin=True)
    hosts = (
        normalize_allowed_hosts(allowed_hosts)
        if allowed_hosts is not None
        else allowed_hosts_from_env()
    )
    host = urlsplit(canonical).hostname or ""
    if host.lower() not in hosts:
        raise ConfigError(
            "The target host is not in the authorized host allowlist. "
            "Only approved hosts, by default loopback hosts, may be scanned."
        )
    return canonical


def validate_path(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label} must be a relative path.")
    path = value.strip()
    if not path or len(path) > 512 or not _PATH_RE.fullmatch(path):
        raise ConfigError(
            f"{label} must start with one '/' and must not contain whitespace, "
            "a fragment, a backslash or a second leading '/'."
        )
    return path


def _field_name(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label} must be a form field name.")
    text = value.strip()
    if not _FIELD_RE.fullmatch(text):
        raise ConfigError(f"{label} must be a simple form field name.")
    return text


def _cookie_name(value: object) -> str:
    if not isinstance(value, str):
        raise ConfigError("session_cookie must be a cookie name.")
    text = value.strip()
    if not _COOKIE_RE.fullmatch(text):
        raise ConfigError("session_cookie must be a valid cookie name.")
    return text


def _role(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label} must be a role name.")
    text = value.strip()
    if not _ROLE_RE.fullmatch(text):
        raise ConfigError(f"{label} must be a short role name.")
    return text


def _credential(value: object, label: str, *, secret: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label} is required for a full scan.")
    text = value if secret else value.strip()
    if not text or len(text) > 512 or "\x00" in text or "\r" in text or "\n" in text:
        raise ConfigError(f"{label} is required for a full scan.")
    return text


def _marker(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label} must be text.")
    text = value.strip()
    if len(text) > 256 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise ConfigError(f"{label} is too long or contains control characters.")
    return text


def _timeout(value: object) -> float:
    if value is None or (isinstance(value, str) and not value.strip()):
        return 5.0
    try:
        timeout = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ConfigError("timeout_seconds must be a number.") from exc
    if not (0.1 <= timeout <= 30.0):
        raise ConfigError("timeout_seconds must be between 0.1 and 30.")
    return timeout


def _provided(values: Mapping[str, object], name: str, default: str | None = None) -> object:
    if name in values and values[name] is not None:
        return values[name]
    return LAB_DEFAULTS.get(name, default)


def build_scan_config(
    values: Mapping[str, object],
    allowed_hosts: Iterable[str] | None = None,
) -> ScanConfig:
    """Validate flat form or JSON settings and build a scan configuration."""
    if not isinstance(values, Mapping):
        raise ConfigError("Scan settings must be a mapping.")
    if "target_origin" not in values:
        raise ConfigError("target_origin is required.")

    mode = str(_provided(values, "mode", "public")).strip().lower()
    if mode not in MODES:
        raise ConfigError("mode must be 'public' or 'full'.")

    origin = normalize_origin(str(values.get("target_origin", "")), allowed_hosts)

    paths = EnginePaths(
        catalog=validate_path(_provided(values, "catalog_path"), "catalog_path"),
        private_profile=validate_path(
            _provided(values, "private_profile_path"), "private_profile_path"
        ),
        admin=validate_path(_provided(values, "admin_path"), "admin_path"),
        diagnostics=validate_path(
            _provided(values, "diagnostics_path"), "diagnostics_path"
        ),
    )

    def credential(prefix: str, *, secret: bool = False) -> str:
        name = f"{prefix}_{'password' if secret else 'username'}"
        raw = _provided(values, name, "")
        if mode == "full":
            return _credential(raw, name, secret=secret)
        # A public run never logs in, so blank optional credentials are allowed.
        if not isinstance(raw, str):
            raise ConfigError(f"{name} must be text.")
        return raw if secret else raw.strip()

    analyst = RoleCredentials(
        username=credential("analyst"),
        password=credential("analyst", secret=True),
        role=_role(_provided(values, "analyst_role"), "analyst_role"),
    )
    admin = RoleCredentials(
        username=credential("admin"),
        password=credential("admin", secret=True),
        role=_role(_provided(values, "admin_role"), "admin_role"),
    )

    login = LoginSettings(
        login_path=validate_path(_provided(values, "login_path"), "login_path"),
        username_field=_field_name(
            _provided(values, "username_field"), "username_field"
        ),
        password_field=_field_name(
            _provided(values, "password_field"), "password_field"
        ),
        whoami_path=validate_path(_provided(values, "whoami_path"), "whoami_path"),
        role_field=_field_name(_provided(values, "role_field"), "role_field"),
        session_cookie=_cookie_name(_provided(values, "session_cookie")),
        analyst=analyst,
        admin=admin,
    )

    return ScanConfig(
        target_origin=origin,
        mode=mode,
        paths=paths,
        login=login,
        profile_marker=_marker(_provided(values, "profile_marker"), "profile_marker"),
        admin_marker=_marker(_provided(values, "admin_marker"), "admin_marker"),
        timeout=_timeout(_provided(values, "timeout_seconds")),
    )


def default_form_values(*, include_passwords: bool = True) -> dict[str, str]:
    values = {name: LAB_DEFAULTS[name] for name in FORM_FIELD_NAMES}
    if not include_passwords:
        for name in PASSWORD_FIELDS:
            values[name] = ""
    return values


def form_values_without_secrets(source: Mapping[str, object]) -> dict[str, str]:
    """Keep submitted form values for redisplay, but never echo passwords."""
    values = default_form_values(include_passwords=False)
    for name in FORM_FIELD_NAMES:
        if name in PASSWORD_FIELDS:
            continue
        raw = source.get(name)
        if raw is not None:
            values[name] = str(raw)
    return values
