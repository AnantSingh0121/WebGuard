"""Loopback-only test helpers: a tiny stub target, lab runner and polling."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from webguard_engine.config import build_scan_config, default_form_values

ROOT = Path(__file__).resolve().parents[1]
TEST_ALLOWED_HOSTS = ("127.0.0.1",)


@dataclass
class StubRequest:
    method: str
    path: str
    headers: object
    body: bytes

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    def form(self):
        return parse_qs(self.body.decode("utf-8", errors="replace"))


@dataclass
class StubResponse:
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    delay: float = 0.0


def json_response(
    status: int,
    payload: object,
    headers: list[tuple[str, str]] | None = None,
    delay: float = 0.0,
) -> StubResponse:
    return StubResponse(
        status=status,
        headers=[("Content-Type", "application/json")] + list(headers or []),
        body=json.dumps(payload).encode("utf-8"),
        delay=delay,
    )


class _StubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        path = urlsplit(self.path).path
        owner = self.server.owner  # type: ignore[attr-defined]
        owner.hits.append((self.command, path))
        handler: Callable[[StubRequest], StubResponse] | None = owner.routes.get(
            (self.command, path)
        )
        if handler is None:
            response = json_response(404, {"error": "not_found"})
        else:
            response = handler(StubRequest(self.command, path, self.headers, body))
        if response.delay:
            time.sleep(response.delay)
        try:
            self.send_response(response.status)
            has_type = any(key.lower() == "content-type" for key, _ in response.headers)
            for key, value in response.headers:
                self.send_header(key, value)
            if not has_type:
                self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            if response.body:
                self.wfile.write(response.body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = _handle
    do_POST = _handle


class _StubServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class StubTarget:
    """A stub HTTP target on an ephemeral 127.0.0.1 port."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Callable[[StubRequest], StubResponse]] = {}
        self.hits: list[tuple[str, str]] = []
        self._server = _StubServer(("127.0.0.1", 0), _StubHandler)
        self._server.owner = self  # type: ignore[attr-defined]
        self.port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )

    def route(self, method: str, path: str, handler: Callable[[StubRequest], StubResponse]):
        self.routes[(method.upper(), path)] = handler

    def __enter__(self) -> "StubTarget":
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


def install_custom_lab(
    target: StubTarget,
    *,
    samesite: str = "Strict",
    role_override: dict[str, str] | None = None,
) -> dict[str, str]:
    """Install a full lab variant that uses custom paths, form fields and cookie."""
    tokens = {
        "analyst": "opaque-analyst-token-7f3a",
        "admin": "opaque-admin-token-9c2b",
    }
    credentials = {
        ("eve", "analyst-pw"): "analyst",
        ("root", "admin-pw"): "admin",
    }
    role_override = role_override or {}

    def roles_from_cookie(request: StubRequest) -> list[str]:
        header = str(request.headers.get("Cookie", ""))
        return [
            role for role, token in tokens.items() if f"custom_sid={token}" in header
        ]

    def login(request: StubRequest) -> StubResponse:
        form = request.form()
        pair = (
            form.get("user", [""])[0],
            form.get("pass", [""])[0],
        )
        role = credentials.get(pair)
        if role is None:
            return json_response(200, {"authenticated": False})
        return json_response(
            200,
            {"authenticated": True},
            [
                ("Set-Cookie", "tracking=unrelated-cookie; Path=/; SameSite=None"),
                (
                    "Set-Cookie",
                    f"custom_sid={tokens[role]}; Path=/; HttpOnly; SameSite={samesite}",
                ),
            ],
        )

    def whoami(request: StubRequest) -> StubResponse:
        roles = roles_from_cookie(request)
        if not roles:
            return json_response(401, {"subject_role": None})
        role = roles[0]
        return json_response(200, {"subject_role": role_override.get(role, role)})

    def catalog(_request: StubRequest) -> StubResponse:
        return StubResponse(
            200,
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            b"<h1>Custom catalog</h1>",
        )

    def profile(request: StubRequest) -> StubResponse:
        if not roles_from_cookie(request):
            return json_response(401, {"error": "authentication_required"})
        return json_response(
            200,
            {"profile": "Synthetic profile"},
            [("Cache-Control", "no-store")],
        )

    def admin(request: StubRequest) -> StubResponse:
        roles = roles_from_cookie(request)
        if "admin" in roles:
            return json_response(200, {"admin_record": "Synthetic restricted record"})
        if "analyst" in roles:
            return json_response(403, {"error": "access_denied"})
        return json_response(401, {"error": "access_denied"})

    def diagnostics(_request: StubRequest) -> StubResponse:
        return json_response(500, {"error": "internal_error"})

    target.route("POST", "/signin", login)
    target.route("GET", "/session-info", whoami)
    target.route("GET", "/public/catalog", catalog)
    target.route("GET", "/members/profile", profile)
    target.route("GET", "/members/admin", admin)
    target.route("GET", "/errors/diagnostics", diagnostics)

    return {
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
        "analyst_password": "analyst-pw",
        "analyst_role": "analyst",
        "admin_username": "root",
        "admin_password": "admin-pw",
        "admin_role": "admin",
    }


def make_config(origin: str, mode: str = "full", **overrides):
    values: dict[str, object] = default_form_values(include_passwords=True)
    values.update({"target_origin": origin, "mode": mode})
    values.update(overrides)
    return build_scan_config(values, allowed_hosts=TEST_ALLOWED_HOSTS)


def make_values(origin: str, mode: str = "full", **overrides) -> dict[str, object]:
    values: dict[str, object] = default_form_values(include_passwords=True)
    values.update({"target_origin": origin, "mode": mode})
    values.update(overrides)
    return values


def wait_for_scan(client, scan_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200
        last = response.get_json()
        if last["status"] in ("completed", "partial", "failed"):
            return last
        time.sleep(0.03)
    raise AssertionError(f"Scan {scan_id} did not finish. Last state: {last!r}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def running_lab(variant: str):
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, str(ROOT / "lab.py"), "--variant", variant, "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.monotonic() + 8.0
        ready = False
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.stdout.read() if process.stdout else ""
                raise RuntimeError(f"Lab exited before listening: {output}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            raise RuntimeError("Lab did not start listening in time.")
        yield f"http://127.0.0.1:{port}"
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
