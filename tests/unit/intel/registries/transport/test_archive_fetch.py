"""The download every registry client shares: only https, only a host the caller admits (at every hop of a redirect), a bounded
size, and each failure worded for the operator. The opener is replaced with a queue of answers, so each request and the
address it went to is seen."""

from __future__ import annotations

import io
import urllib.error
import urllib.request
from typing import Any

import pytest

from cordon_scanner.intel.registries import registry_request as module
from cordon_scanner.intel.registries.registry_request import (
    RegistryError,
    RegistryRequest,
)

URL = "https://files.example.org/pkg-1.0.tgz"


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def allow_files(host: str) -> bool:
        return host == "files.example.org"


    @staticmethod
    def redirect(code: int, location: str | None) -> urllib.error.HTTPError:
        headers = {"Location": location} if location is not None else {}
        return urllib.error.HTTPError(URL, code, "status", headers, io.BytesIO(b""))  # type: ignore[arg-type]


class Answer:
    def __init__(
        self, body: bytes = b"", headers: dict[str, str] | None = None
    ) -> None:
        self.body, self.headers = body, headers or {}

    def read(self, limit: int = -1) -> bytes:
        return self.body[:limit] if limit >= 0 else self.body

    def __enter__(self) -> Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Opener:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Answer:
        self.requests.append(request)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class Fixtures:
    """The fixtures the tests below use."""

    @pytest.fixture
    def opener(self, monkeypatch: pytest.MonkeyPatch):
        def install(*outcomes: Any) -> Opener:
            fake = Opener(list(outcomes))
            monkeypatch.setattr(urllib.request, "build_opener", lambda *a: fake)
            return fake

        return install


class TestFetchBytes(Fixtures):
    def test_the_bytes_are_returned_from_an_admitted_https_host(self, opener) -> None:
        fake = opener(Answer(b"archive"))
        assert RegistryRequest.fetch_bytes(URL, Kit.allow_files) == b"archive"
        assert fake.requests[0].get_method() == "GET"

    @pytest.mark.parametrize(
        "url",
        [
            "http://files.example.org/x",
            "https://other.example.org/x",
            "ftp://files.example.org/x",
            "https:///x",
        ],
    )
    def test_a_url_that_is_not_https_or_not_admitted_is_refused_before_any_request(
        self, opener, url: str
    ) -> None:
        fake = opener()
        with pytest.raises(
            RegistryError, match=r"refusing an archive URL off the allowlist"
        ):
            RegistryRequest.fetch_bytes(url, Kit.allow_files)
        assert fake.requests == []

    def test_a_redirect_is_not_followed_unless_asked_for(self, opener) -> None:
        fake = opener(Kit.redirect(302, "https://files.example.org/other"))
        with pytest.raises(RegistryError, match=r"HTTP 302 from files\.example\.org"):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files)
        assert len(fake.requests) == 1

    def test_a_redirect_is_followed_to_an_admitted_host_and_resolved_against_the_current_url(
        self, opener
    ) -> None:
        fake = opener(
            Kit.redirect(301, "/moved/pkg.tgz"),
            Kit.redirect(307, "https://files.example.org/final.tgz"),
            Answer(b"final"),
        )
        assert RegistryRequest.fetch_bytes(URL, Kit.allow_files, redirects=2) == b"final"
        assert [r.full_url for r in fake.requests] == [
            URL,
            "https://files.example.org/moved/pkg.tgz",
            "https://files.example.org/final.tgz",
        ]

    def test_a_redirect_to_a_host_that_is_not_admitted_is_refused_and_not_requested(
        self, opener
    ) -> None:
        fake = opener(Kit.redirect(302, "https://evil.example/x"))
        with pytest.raises(RegistryError, match=r"off the allowlist: 'evil\.example'"):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files, redirects=3)
        assert len(fake.requests) == 1

    def test_a_redirect_to_plain_http_is_refused_and_not_requested(
        self, opener
    ) -> None:
        fake = opener(Kit.redirect(302, "http://files.example.org/x"))
        with pytest.raises(RegistryError, match=r"off the allowlist"):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files, redirects=3)
        assert len(fake.requests) == 1

    def test_a_redirect_with_no_location_is_the_status_it_is(self, opener) -> None:
        opener(Kit.redirect(302, None))
        with pytest.raises(RegistryError, match=r"HTTP 302"):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files, redirects=3)

    def test_redirects_past_the_allowed_number_end_in_the_status_of_the_last(
        self, opener
    ) -> None:
        fake = opener(Kit.redirect(302, "/a"), Kit.redirect(302, "/b"))
        with pytest.raises(RegistryError, match=r"HTTP 302 from files\.example\.org"):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files, redirects=1)
        assert len(fake.requests) == 2

    def test_a_failing_status_names_the_status_and_host(self, opener) -> None:
        opener(Kit.redirect(503, None))
        with pytest.raises(RegistryError, match=r"HTTP 503 from files\.example\.org"):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files)

    def test_a_connection_failure_says_what_failed(self, opener) -> None:
        opener(urllib.error.URLError(ConnectionResetError("reset by peer")))
        with pytest.raises(
            RegistryError, match=r"reset by peer fetching from files\.example\.org"
        ):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files)

    def test_an_archive_over_the_ceiling_is_refused_and_one_at_it_is_read(
        self, opener, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_ARCHIVE_BYTES", 5)
        opener(Answer(b"123456"), Answer(b"12345"))
        with pytest.raises(
            RegistryError, match=r"archive from files\.example\.org exceeded 5 bytes"
        ):
            RegistryRequest.fetch_bytes(URL, Kit.allow_files)
        assert RegistryRequest.fetch_bytes(URL, Kit.allow_files) == b"12345"


class TestHeaders(Fixtures):
    def test_the_response_headers_are_returned_with_lower_case_names(
        self, opener
    ) -> None:
        fake = opener(Answer(headers={"Content-Length": "12", "ETag": '"abc"'}))
        assert RegistryRequest.headers(URL, Kit.allow_files) == {
            "content-length": "12",
            "etag": '"abc"',
        }
        assert fake.requests[0].get_method() == "HEAD"

    @pytest.mark.parametrize(
        "url", ["http://files.example.org/x", "https://other.example.org/x"]
    )
    def test_a_url_that_is_not_https_or_not_admitted_is_refused_before_any_request(
        self, opener, url: str
    ) -> None:
        fake = opener()
        with pytest.raises(RegistryError, match=r"off the allowlist"):
            RegistryRequest.headers(url, Kit.allow_files)
        assert fake.requests == []

    def test_a_status_names_itself_and_is_not_followed(self, opener) -> None:
        fake = opener(Kit.redirect(302, "https://files.example.org/other"))
        with pytest.raises(RegistryError, match=r"HTTP 302 from files\.example\.org"):
            RegistryRequest.headers(URL, Kit.allow_files)
        assert len(fake.requests) == 1

    def test_a_connection_failure_says_what_failed(self, opener) -> None:
        opener(OSError("Network is unreachable"))
        with pytest.raises(
            RegistryError,
            match=r"Network is unreachable fetching from files\.example\.org",
        ):
            RegistryRequest.headers(URL, Kit.allow_files)
