"""Tests for origin enforcement, redirects, timeouts and cookie isolation."""
from __future__ import annotations

import time

import pytest

from webguard_engine.http_client import (
    AuthorizedHttpClient,
    OriginViolation,
    RequestFailure,
)
from tests.helpers import StubResponse, StubTarget, json_response


def test_same_origin_redirect_is_followed():
    with StubTarget() as target:
        target.route(
            "GET",
            "/start",
            lambda _req: StubResponse(302, [("Location", "/final")], b""),
        )
        target.route(
            "GET",
            "/final",
            lambda _req: json_response(200, {"ok": True}),
        )
        client = AuthorizedHttpClient(target.origin, timeout=1.0, persist_cookies=False)
        try:
            response = client.get("/start")
        finally:
            client.close()
        assert response.status == 200
        assert response.json() == {"ok": True}
        assert len(response.history) == 1
        assert response.history[0].status == 302
        assert response.history[0].to_url == f"{target.origin}/final"
        assert target.hits == [("GET", "/start"), ("GET", "/final")]


def test_cross_origin_redirect_is_blocked_before_request():
    with StubTarget() as allowed, StubTarget() as other:
        allowed.route(
            "GET",
            "/start",
            lambda _req: StubResponse(
                302, [("Location", f"{other.origin}/secret")], b""
            ),
        )
        other.route("GET", "/secret", lambda _req: json_response(200, {"secret": True}))

        client = AuthorizedHttpClient(allowed.origin, timeout=1.0, persist_cookies=False)
        try:
            with pytest.raises(OriginViolation) as raised:
                client.get("/start")
        finally:
            client.close()
        assert "left the authorized origin" in str(raised.value)
        assert other.hits == []
        assert allowed.hits == [("GET", "/start")]


def test_redirect_with_embedded_credentials_is_blocked():
    with StubTarget() as target:
        port = target.port
        target.route(
            "GET",
            "/start",
            lambda _req: StubResponse(
                302,
                [("Location", f"http://user:secret@127.0.0.1:{port}/final")],
                b"",
            ),
        )
        target.route("GET", "/final", lambda _req: json_response(200, {"ok": True}))
        client = AuthorizedHttpClient(target.origin, timeout=1.0, persist_cookies=False)
        try:
            with pytest.raises(OriginViolation):
                client.get("/start")
        finally:
            client.close()
        assert target.hits == [("GET", "/start")]


def test_request_timeout_is_a_safe_request_failure():
    with StubTarget() as target:
        target.route(
            "GET",
            "/slow",
            lambda _req: StubResponse(200, [], b"late", delay=0.5),
        )
        client = AuthorizedHttpClient(target.origin, timeout=0.1, persist_cookies=False)
        started = time.monotonic()
        try:
            with pytest.raises(RequestFailure) as raised:
                client.get("/slow")
        finally:
            client.close()
        elapsed = time.monotonic() - started
        assert "timed out" in str(raised.value).lower()
        assert elapsed < 0.45


def test_public_client_does_not_keep_cookies_between_requests():
    with StubTarget() as target:
        target.route(
            "GET",
            "/set",
            lambda _req: json_response(
                200, {"ok": True}, [("Set-Cookie", "tracking=abc; Path=/")]
            ),
        )
        target.route(
            "GET",
            "/echo",
            lambda req: json_response(200, {"cookie": req.headers.get("Cookie", "")}),
        )
        public = AuthorizedHttpClient(
            target.origin, timeout=1.0, persist_cookies=False
        )
        persistent = AuthorizedHttpClient(target.origin, timeout=1.0, persist_cookies=True)
        try:
            public.get("/set")
            assert public.get("/echo").json()["cookie"] == ""
            persistent.get("/set")
            assert "tracking=abc" in persistent.get("/echo").json()["cookie"]
        finally:
            public.close()
            persistent.close()
