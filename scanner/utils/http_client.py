"""SafeHttpClient — a `requests` wrapper with scope checks and rate limiting.

Why this exists: pen-testing health systems means accidentally hitting an
out-of-scope host (a third-party SSO IdP, an analytics endpoint, a partner
clinic) can leak PHI into logs we don't own and expose the operator to legal
risk. Every outbound request goes through scope validation first.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


DEFAULT_USER_AGENT = "HealthSecure-Scanner/0.1"


class OutOfScopeError(Exception):
    """Raised when a request targets a host outside the declared scope."""


class SafeHttpClient:
    """HTTP client with scope enforcement, rate limiting, and auth injection.

    ``base_url`` is the primary target. Its host is always added to ``scope``
    so a single-target scan does not need to pass scope explicitly. Out-of-
    scope requests raise :class:`OutOfScopeError` rather than going on the
    wire.
    """

    def __init__(
        self,
        base_url: str,
        *,
        scope: list[str] | None = None,
        auth_token: str | None = None,
        auth_header: str = "Authorization",
        rate_limit_rps: float = 5.0,
        timeout: int = 15,
        verify_tls: bool = True,
        user_agent: str | None = None,
    ) -> None:
        self.base_url = base_url
        self.base_host = self._normalize_host(urlparse(base_url).netloc)
        if not self.base_host:
            raise ValueError(f"base_url has no host: {base_url!r}")

        normalized = [self._normalize_host(h) for h in (scope or [])]
        merged: list[str] = []
        for host in normalized + [self.base_host]:
            if host and host not in merged:
                merged.append(host)
        self.scope: list[str] = merged

        self.auth_token = auth_token
        self.auth_header = auth_header
        self.rate_limit_rps = rate_limit_rps
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.user_agent = user_agent or DEFAULT_USER_AGENT

        self._call_times: deque[float] = deque()
        self._lock = threading.Lock()

        self.session = requests.Session()
        retry = Retry(
            total=2,
            backoff_factor=0.5,
            status_forcelist=(500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "HEAD", "OPTIONS"]),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    @staticmethod
    def _normalize_host(host: str) -> str:
        """Lowercase, strip scheme/port, return bare hostname."""
        host = host.strip().lower()
        if "://" in host:
            host = urlparse(host).netloc
        if ":" in host:
            host = host.split(":", 1)[0]
        return host

    def _in_scope(self, url: str) -> bool:
        """Return True if ``url``'s host is allowed by ``self.scope``."""
        target = self._normalize_host(urlparse(url).netloc)
        if not target:
            return False
        for allowed in self.scope:
            if target == allowed or target.endswith("." + allowed):
                return True
        return False

    def _throttle(self) -> None:
        """Block until issuing another request would respect ``rate_limit_rps``."""
        if self.rate_limit_rps <= 0:
            return
        with self._lock:
            now = time.monotonic()
            window_start = now - 1.0
            while self._call_times and self._call_times[0] < window_start:
                self._call_times.popleft()
            if len(self._call_times) >= self.rate_limit_rps:
                sleep_for = self._call_times[0] + 1.0 - now
                if sleep_for > 0:
                    time.sleep(sleep_for)
            self._call_times.append(time.monotonic())

    def _build_headers(
        self,
        extra: dict[str, str] | None,
        *,
        authenticated: bool = True,
    ) -> dict[str, str]:
        """Merge default UA + (optional) auth header with caller-supplied headers."""
        headers: dict[str, str] = {"User-Agent": self.user_agent}
        if authenticated and self.auth_token:
            value = self.auth_token
            if self.auth_header.lower() == "authorization" and not value.lower().startswith(
                ("bearer ", "basic ", "token ")
            ):
                value = f"Bearer {value}"
            headers[self.auth_header] = value
        if extra:
            headers.update(extra)
        return headers

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        allow_redirects: bool = True,
        authenticated: bool = True,
        **kwargs: Any,
    ) -> requests.Response:
        """Issue an HTTP request after scope + rate-limit checks.

        ``authenticated=False`` suppresses the configured auth header for
        this call — needed by checks that probe for unauthenticated access.
        """
        if not self._in_scope(url):
            raise OutOfScopeError(f"Refusing out-of-scope request: {url}")
        self._throttle()
        return self.session.request(
            method.upper(),
            url,
            headers=self._build_headers(headers, authenticated=authenticated),
            timeout=timeout or self.timeout,
            allow_redirects=allow_redirects,
            verify=self.verify_tls,
            **kwargs,
        )

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        """GET ``url``."""
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        """POST to ``url``."""
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> requests.Response:
        """HEAD ``url``."""
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> requests.Response:
        """OPTIONS ``url``."""
        return self.request("OPTIONS", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> requests.Response:
        """PUT to ``url``."""
        return self.request("PUT", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> requests.Response:
        """DELETE ``url``."""
        return self.request("DELETE", url, **kwargs)

    def close(self) -> None:
        """Close the underlying requests session."""
        self.session.close()

    def __enter__(self) -> "SafeHttpClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
