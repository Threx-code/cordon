"""JSON over HTTPS to the cloud: no redirects, bounded responses, tokens never in errors."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Final, Protocol

from cordon_scanner.cloud import CloudError
from cordon_scanner.foundation.network.downloads import Download
from cordon_scanner.foundation.network.failures import NetworkFailure
from cordon_scanner.foundation.network.redirects import NoRedirectsOpenErrors
from cordon_scanner.version import USER_AGENT

TIMEOUT_SECONDS: Final = 15.0

MAX_RESPONSE_BYTES: Final = 8 << 20


@dataclass(frozen=True)
class Response:
    status: int
    body: dict[str, Any]


class Transport(Protocol):
    def __call__(
        self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]: ...


class CloudTransport:
    """JSON over HTTPS to the cloud: no redirects, bounded responses, tokens never in errors."""

    @staticmethod
    def _urllib(
        method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        request = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310 - base_url() checked the scheme
        opener = urllib.request.build_opener(NoRedirectsOpenErrors)
        try:
            with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                return int(response.status), Download.read(response, MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            # The body is read first: the cloud's own error code ("authorization_pending") is in it.
            try:
                return int(exc.code), Download.read(exc, MAX_RESPONSE_BYTES + 1)
            finally:
                NetworkFailure.release(exc)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            host = urllib.parse.urlsplit(url).hostname
            raise CloudError(f"could not reach {host} ({NetworkFailure.reason(exc)})") from exc

    @staticmethod
    def request(
        method: str,
        url: str,
        *,
        json_body: Any = None,
        form: dict[str, str] | None = None,
        token: str | None = None,
        transport: Transport | None = None,
    ) -> Response:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        body: bytes | None = None
        if json_body is not None:
            body = json.dumps(json_body, sort_keys=True, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        status, raw = (transport or CloudTransport._urllib)(method, url, body=body, headers=headers)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise CloudError(
                f"the response from {urllib.parse.urlsplit(url).hostname} was too large"
            )
        if 300 <= status < 400:
            raise CloudError(
                f"the cloud answered with a redirect ({status}), which is not followed"
            )
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError as exc:
            raise CloudError(f"the cloud answered {status} with a body that is not JSON") from exc
        return Response(status, parsed if isinstance(parsed, dict) else {"value": parsed})

    @staticmethod
    def error_text(response: Response) -> str:
        """The cloud's error code and description, never anything that could hold a secret."""
        code = str(response.body.get("error", "") or response.status)
        description = str(
            response.body.get("error_description", "") or response.body.get("detail", "")
        )[:300]
        return f"{code}: {description}" if description else code


__all__ = ["CloudTransport", "Response", "Transport"]
