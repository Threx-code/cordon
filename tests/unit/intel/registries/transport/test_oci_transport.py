"""An OCI registry's requests: the anonymous bearer handshake, where a blob may be redirected to, and what each failure says.

The opener is replaced with a queue of answers, so each request the code makes (the first ask, the token ask, the
authorised ask) is one entry, and the headers it sent are checked."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from typing import Any

import pytest

from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import (
    PackageNotFound,
    RegistryError,
)

URL = "https://registry.example/v2/library/app/manifests/1.0"
REALM = "https://auth.example/token"
CHALLENGE = f'Bearer realm="{REALM}",service="registry.example",scope="repository:library/app:pull"'


class Answer:
    """A response a fake opener returns."""

    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.body, self.headers = body, headers or {}

    def read(self, limit: int) -> bytes:
        return self.body[:limit]

    def __enter__(self) -> Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Opener:
    """The requests it was asked, and the outcomes it gives in order (an exception is raised)."""

    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Answer:
        self.requests.append(request)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def http_error(
        code: int, headers: dict[str, str] | None = None
    ) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(URL, code, "status", headers or {}, io.BytesIO(b""))  # type: ignore[arg-type]


class Fixtures:
    """The fixtures the tests below use."""

    @pytest.fixture
    def opener(self, monkeypatch: pytest.MonkeyPatch):
        def install(*outcomes: Any) -> Opener:
            fake = Opener(list(outcomes))
            monkeypatch.setattr(urllib.request, "build_opener", lambda *a: fake)
            return fake

        return install


class TestOciBody(Fixtures):
    def test_a_json_body_is_parsed(self, opener) -> None:
        opener(Answer(b'{"schemaVersion": 2}'))
        assert RegistryHttp.oci(URL, "application/json") == {"schemaVersion": 2}

    def test_a_body_that_is_not_json_is_refused_in_words(self, opener) -> None:
        opener(Answer(b"<html>not a manifest</html>"))
        with pytest.raises(RegistryError, match="something other than JSON"):
            RegistryHttp.oci(URL, "application/json")

    def test_the_body_is_returned_as_served_with_the_accept_header_asked_for(
        self, opener
    ) -> None:
        fake = opener(Answer(b"\x00raw\xff"))
        assert (
            RegistryHttp.oci_bytes(URL, "application/vnd.oci.image.index.v1+json")
            == b"\x00raw\xff"
        )
        assert (
            fake.requests[0].get_header("Accept")
            == "application/vnd.oci.image.index.v1+json"
        )

    def test_a_missing_artefact_is_not_found(self, opener) -> None:
        opener(Kit.http_error(404))
        with pytest.raises(PackageNotFound, match="no such artefact"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_server_error_names_its_status(self, opener) -> None:
        opener(Kit.http_error(503))
        with pytest.raises(RegistryError, match="HTTP 503 from an OCI registry"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_401_without_a_bearer_challenge_is_a_refusal_not_a_handshake(
        self, opener
    ) -> None:
        fake = opener(Kit.http_error(401, {"WWW-Authenticate": 'Basic realm="x"'}))
        with pytest.raises(RegistryError, match="HTTP 401 from an OCI registry"):
            RegistryHttp.oci_bytes(URL, "*/*")
        assert len(fake.requests) == 1

    def test_a_connection_failure_says_what_failed(self, opener) -> None:
        opener(urllib.error.URLError(ConnectionRefusedError("Connection refused")))
        with pytest.raises(
            RegistryError, match="Connection refused asking an OCI registry"
        ):
            RegistryHttp.oci_bytes(URL, "*/*")


class TestBearerHandshake(Fixtures):
    def test_the_token_is_asked_for_at_the_realm_with_service_and_scope_only_and_sent_on_the_retry(
        self, opener
    ) -> None:
        fake = opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}),
            Answer(json.dumps({"token": "abc123"}).encode()),
            Answer(b"manifest-bytes"),
        )
        assert RegistryHttp.oci_bytes(URL, "*/*") == b"manifest-bytes"
        asked = fake.requests[1].full_url
        assert asked.startswith(REALM + "?")
        assert "service=registry.example" in asked
        assert "scope=repository%3Alibrary%2Fapp%3Apull" in asked
        assert "realm" not in asked.split("?", 1)[1]
        assert fake.requests[0].get_header("Authorization") is None
        assert fake.requests[2].get_header("Authorization") == "Bearer abc123"
        assert fake.requests[2].full_url == URL

    def test_a_realm_that_is_not_https_gets_no_request(self, opener) -> None:
        fake = opener(
            Kit.http_error(
                401, {"WWW-Authenticate": 'Bearer realm="http://auth.example/token"'}
            )
        )
        with pytest.raises(RegistryError, match="somewhere other than HTTPS"):
            RegistryHttp.oci_bytes(URL, "*/*")
        assert len(fake.requests) == 1

    def test_a_challenge_with_no_realm_is_refused(self, opener) -> None:
        opener(Kit.http_error(401, {"WWW-Authenticate": 'Bearer service="x"'}))
        with pytest.raises(RegistryError, match="somewhere other than HTTPS"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_an_answer_with_no_token_is_refused(self, opener) -> None:
        opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}), Answer(b'{"access": "x"}')
        )
        with pytest.raises(RegistryError, match="gave no token"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_token_that_is_not_a_string_is_refused(self, opener) -> None:
        opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}), Answer(b'{"token": 7}')
        )
        with pytest.raises(RegistryError, match="gave no token"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_missing_artefact_after_the_handshake_is_not_found(self, opener) -> None:
        opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}),
            Answer(b'{"token": "t"}'),
            Kit.http_error(404),
        )
        with pytest.raises(PackageNotFound):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_refusal_after_the_handshake_names_its_status(self, opener) -> None:
        opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}),
            Answer(b'{"token": "t"}'),
            Kit.http_error(403),
        )
        with pytest.raises(RegistryError, match="HTTP 403 from an OCI registry"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_connection_failure_after_the_handshake_says_what_failed(
        self, opener
    ) -> None:
        opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}),
            Answer(b'{"token": "t"}'),
            urllib.error.URLError(TimeoutError("timed out")),
        )
        with pytest.raises(RegistryError, match="timed out asking an OCI registry"):
            RegistryHttp.oci_bytes(URL, "*/*")


class TestBlobRedirect(Fixtures):
    STORAGE = "https://storage.example/blob?sig=1"

    def test_a_blob_redirected_to_https_is_fetched_there_without_the_registry_token(
        self, opener
    ) -> None:
        fake = opener(
            Kit.http_error(307, {"Location": self.STORAGE}), Answer(b"blob-bytes")
        )
        assert RegistryHttp.oci_bytes(URL, "*/*", follow=True) == b"blob-bytes"
        assert fake.requests[1].full_url == self.STORAGE
        assert fake.requests[1].get_header("Authorization") is None

    def test_a_redirect_is_not_followed_unless_asked(self, opener) -> None:
        opener(Kit.http_error(307, {"Location": self.STORAGE}))
        with pytest.raises(RegistryError, match="HTTP 307 from an OCI registry"):
            RegistryHttp.oci_bytes(URL, "*/*")

    def test_a_redirect_to_a_plain_http_address_is_refused(self, opener) -> None:
        fake = opener(Kit.http_error(302, {"Location": "http://storage.example/blob"}))
        with pytest.raises(
            RegistryError, match="redirected a blob somewhere other than HTTPS"
        ):
            RegistryHttp.oci_bytes(URL, "*/*", follow=True)
        assert len(fake.requests) == 1

    def test_a_redirect_after_the_handshake_is_followed_the_same_way(
        self, opener
    ) -> None:
        fake = opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}),
            Answer(b'{"token": "t"}'),
            Kit.http_error(302, {"Location": self.STORAGE}),
            Answer(b"blob-bytes"),
        )
        assert RegistryHttp.oci_bytes(URL, "*/*", follow=True) == b"blob-bytes"
        assert fake.requests[3].get_header("Authorization") is None

    def test_a_redirect_after_the_handshake_to_plain_http_is_refused(
        self, opener
    ) -> None:
        opener(
            Kit.http_error(401, {"WWW-Authenticate": CHALLENGE}),
            Answer(b'{"token": "t"}'),
            Kit.http_error(302, {"Location": "http://storage.example/blob"}),
        )
        with pytest.raises(RegistryError, match="somewhere other than HTTPS"):
            RegistryHttp.oci_bytes(URL, "*/*", follow=True)


class TestLatest(Fixtures):
    def test_the_highest_release_wins_number_by_number(self) -> None:
        assert RegistryHttp.latest(["1.9.0", "1.10.0", "1.2.0"]) == "1.10.0"

    def test_a_release_outranks_its_own_prerelease(self) -> None:
        assert RegistryHttp.latest(["2.0.0-rc1", "2.0.0"]) == "2.0.0"

    def test_a_leading_v_is_ignored_and_no_versions_give_none(self) -> None:
        assert RegistryHttp.latest(["v1.2.0", "1.1.0"]) == "v1.2.0"
        assert RegistryHttp.latest([]) is None
