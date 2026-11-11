"""A small HTTP client that enforces one authorized origin on every hop."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any
from urllib.parse import urljoin

import requests

from .config import canonical_origin_of_url

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class RequestFailure(Exception):
    """A safe, reportable request failure. The text never contains secrets."""


class OriginViolation(RequestFailure):
    """A request or redirect tried to leave the authorized origin."""


@dataclass(frozen=True)
class RedirectHop:
    status: int
    from_url: str
    to_url: str


@dataclass
class HttpResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    url: str
    history: list[RedirectHop] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list, repr=False)

    def header_values(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key == lowered]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class AuthorizedHttpClient:
    """HTTP session bound to one origin.

    Redirects are followed manually. The origin is checked before every
    request, including every redirect hop. Requests never use environment
    proxies or .netrc credentials.
    """

    def __init__(
        self,
        authorized_origin: str,
        *,
        timeout: float = 5.0,
        max_redirects: int = 5,
        persist_cookies: bool = True,
        user_agent: str = "webguard-Assessment-Engine/1.0",
    ) -> None:
        self.origin = authorized_origin
        self.timeout = float(timeout)
        self.max_redirects = int(max_redirects)
        self._persist_cookies = persist_cookies
        self._session = requests.Session()
        self._session.trust_env = False
        self._session.headers.update(
            {"User-Agent": user_agent, "Accept": "*/*"}
        )

    def close(self) -> None:
        self._session.close()

    def _enforce_origin(self, url: str) -> None:
        try:
            actual_origin = canonical_origin_of_url(url)
        except ValueError:
            raise OriginViolation(
                "Blocked a request whose target was not a valid authorized URL."
            ) from None
        if actual_origin != self.origin:
            raise OriginViolation(
                "Blocked a request or redirect that left the authorized origin."
            )

    @staticmethod
    def _raw_headers(response: requests.Response) -> Any:
        raw = getattr(response, "raw", None)
        return getattr(raw, "headers", None)

    @classmethod
    def _extract_headers(cls, response: requests.Response) -> list[tuple[str, str]]:
        raw_headers = cls._raw_headers(response)
        if raw_headers is not None and hasattr(raw_headers, "getlist"):
            result: list[tuple[str, str]] = []
            seen: set[str] = set()
            try:
                keys = list(raw_headers.keys())
            except Exception:
                keys = []
            for key in keys:
                lowered = str(key).lower()
                if lowered in seen:
                    continue
                seen.add(lowered)
                for value in raw_headers.getlist(key):
                    result.append((lowered, str(value)))
            if result:
                return result
        return [(str(k).lower(), str(v)) for k, v in response.headers.items()]

    @classmethod
    def _extract_set_cookies(cls, response: requests.Response) -> list[str]:
        raw_headers = cls._raw_headers(response)
        if raw_headers is not None and hasattr(raw_headers, "getlist"):
            try:
                values = raw_headers.getlist("Set-Cookie")
                if values:
                    return [str(v) for v in values]
            except Exception:
                pass
        value = response.headers.get("Set-Cookie")
        return [str(value)] if value else []

    def request(self, method: str, path: str, *, data: Any = None) -> HttpResponse:
        if not isinstance(path, str) or not path.startswith("/"):
            raise RequestFailure("The configured resource path is not valid.")
        method = method.upper()
        url = f"{self.origin}{path}"
        history: list[RedirectHop] = []
        set_cookies: list[str] = []
        if not self._persist_cookies:
            self._session.cookies.clear()

        try:
            for hop in range(self.max_redirects + 1):
                self._enforce_origin(url)
                try:
                    response = self._session.request(
                        method,
                        url,
                        data=data,
                        timeout=self.timeout,
                        allow_redirects=False,
                    )
                except requests.Timeout:
                    raise RequestFailure("The request timed out.") from None
                except requests.ConnectionError:
                    raise RequestFailure("The connection failed.") from None
                except requests.RequestException:
                    raise RequestFailure("The HTTP exchange failed.") from None

                set_cookies.extend(self._extract_set_cookies(response))
                location = response.headers.get("Location")
                if (
                    response.status_code in REDIRECT_STATUSES
                    and location is not None
                    and location.strip() != ""
                ):
                    if hop >= self.max_redirects:
                        raise RequestFailure("The redirect limit was exceeded.")
                    if any(
                        c in location for c in ("\r", "\n", "\\", "\x00")
                    ) or any(
                        ord(c) < 0x20 and c not in ("\t",) for c in location
                    ):
                        raise RequestFailure(
                            "A redirect contained an unsafe location."
                        )
                    next_url = urljoin(url, location)
                    self._enforce_origin(next_url)
                    history.append(
                        RedirectHop(
                            status=response.status_code,
                            from_url=url,
                            to_url=next_url,
                        )
                    )
                    if response.status_code == 303 or (
                        response.status_code in (301, 302)
                        and method not in ("GET", "HEAD")
                    ):
                        method = "GET"
                        data = None
                    url = next_url
                    continue

                return HttpResponse(
                    status=response.status_code,
                    headers=self._extract_headers(response),
                    body=response.content,
                    url=url,
                    history=history,
                    set_cookies=set_cookies,
                )
            raise RequestFailure("The redirect limit was exceeded.")
        finally:
            if not self._persist_cookies:
                self._session.cookies.clear()

    def get(self, path: str) -> HttpResponse:
        return self.request("GET", path)

    def post_form(self, path: str, fields: dict[str, str]) -> HttpResponse:
        return self.request("POST", path, data=fields)
