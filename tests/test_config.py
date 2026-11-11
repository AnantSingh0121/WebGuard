"""Unit tests for origin, path and form-setting validation."""
from __future__ import annotations

import pytest

from webguard_engine.config import (
    ConfigError,
    build_scan_config,
    canonical_origin_of_url,
    default_form_values,
    normalize_origin,
    validate_path,
)
from tests.helpers import TEST_ALLOWED_HOSTS

ALL_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def test_origin_canonicalization():
    assert normalize_origin("HTTP://127.0.0.1:8081/", ALL_LOOPBACK_HOSTS) == "http://127.0.0.1:8081"
    assert normalize_origin("http://127.0.0.1:80", ALL_LOOPBACK_HOSTS) == "http://127.0.0.1"
    assert normalize_origin("https://localhost:443", ALL_LOOPBACK_HOSTS) == "https://localhost"
    assert normalize_origin("http://[::1]:8081", ALL_LOOPBACK_HOSTS) == "http://[::1]:8081"
    assert canonical_origin_of_url("http://127.0.0.1:8081/catalog?view=1#top") == "http://127.0.0.1:8081"


@pytest.mark.parametrize(
    "origin",
    [
        "http://example.com",
        "http://127.0.0.1:8081/admin",
        "http://127.0.0.1:8081/?next=1",
        "http://127.0.0.1:8081/#fragment",
        "http://user:pass@127.0.0.1:8081",
        "file:///etc/passwd",
        "ftp://127.0.0.1:8081",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:8081\\@evil.example",
        "//127.0.0.1:8081",
        "http://127.0.0.1:8081/catalog x",
    ],
)
def test_unsafe_or_unauthorized_origins_are_rejected(origin):
    with pytest.raises(ConfigError):
        normalize_origin(origin, TEST_ALLOWED_HOSTS)


@pytest.mark.parametrize(
    "path",
    ["//evil.example/x", "https://evil.example/x", "catalog", "/a b", "/x#frag", "/x\\y", ""],
)
def test_unsafe_paths_are_rejected(path):
    with pytest.raises(ConfigError):
        validate_path(path, "catalog_path")


def test_valid_path_with_query_is_accepted():
    assert validate_path("/custom/path?view=1", "catalog_path") == "/custom/path?view=1"


def test_config_is_reusable_with_changed_paths_and_form_fields():
    values = default_form_values()
    values.update(
        {
            "target_origin": "http://127.0.0.1:9999/",
            "mode": "full",
            "catalog_path": "/public/catalog",
            "private_profile_path": "/members/profile",
            "admin_path": "/members/admin",
            "diagnostics_path": "/errors/diagnostics",
            "login_path": "/signin",
            "whoami_path": "/session-info",
            "session_cookie": "custom_sid",
            "username_field": "user",
            "password_field": "pass",
            "role_field": "subject_role",
            "analyst_username": "eve",
            "analyst_password": "pw-one",
            "analyst_role": "reader",
            "admin_username": "root",
            "admin_password": "pw-two",
            "admin_role": "owner",
            "profile_marker": "Private record",
            "admin_marker": "Admin record",
            "timeout_seconds": "1.5",
        }
    )
    config = build_scan_config(values, allowed_hosts=TEST_ALLOWED_HOSTS)
    assert config.target_origin == "http://127.0.0.1:9999"
    assert config.paths.catalog == "/public/catalog"
    assert config.login.username_field == "user"
    assert config.login.password_field == "pass"
    assert config.login.session_cookie == "custom_sid"
    assert config.login.analyst.role == "reader"
    assert config.login.admin.role == "owner"
    assert config.timeout == 1.5
    # Credentials must not appear in the dataclass repr.
    assert "pw-one" not in repr(config)
    assert "pw-two" not in repr(config)


def test_public_mode_allows_blank_optional_login_credentials():
    values = default_form_values(include_passwords=False)
    values.update(
        {
            "target_origin": "http://127.0.0.1:8081",
            "mode": "public",
            "analyst_username": "",
            "admin_username": "",
        }
    )
    config = build_scan_config(values, allowed_hosts=TEST_ALLOWED_HOSTS)
    assert config.mode == "public"
    assert config.login.analyst.password == ""
    assert config.login.admin.password == ""

    values["mode"] = "full"
    with pytest.raises(ConfigError):
        build_scan_config(values, allowed_hosts=TEST_ALLOWED_HOSTS)


def test_invalid_mode_and_timeout_are_rejected():
    values = default_form_values()
    values["mode"] = "quick"
    with pytest.raises(ConfigError):
        build_scan_config(values, allowed_hosts=TEST_ALLOWED_HOSTS)
    values = default_form_values()
    values["timeout_seconds"] = "500"
    with pytest.raises(ConfigError):
        build_scan_config(values, allowed_hosts=TEST_ALLOWED_HOSTS)
