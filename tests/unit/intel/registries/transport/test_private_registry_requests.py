"""What a private registry's request path refuses or says when it fails: the credential goes to the registry it was named for
and nowhere else (a token service on another host is not sent it), a failing status is worded for the operator, and a
name or version that could not be an image or package is refused before any request."""

from __future__ import annotations

import io
import json
import urllib.error
from email.message import Message
from typing import Any

import pytest

from cordon_scanner.intel.registries import private_registries as module
from cordon_scanner.intel.registries.private_registries import (
    PrivateRegistries,
    PrivateRegistry,
)
from cordon_scanner.intel.registries.registry_client import (
    PackageNotFound,
    RegistryError,
)

TOKEN = "s3cr3t-registry-token-value"
OCI = PrivateRegistry("https://registry.acme.example", "ACME_OCI_TOKEN")
NPM = PrivateRegistry("https://npm.acme.example", "ACME_NPM_TOKEN")
PYPI = PrivateRegistry("https://pypi.acme.example/simple", "ACME_PYPI_TOKEN")
V2 = "https://registry.acme.example/v2/"
APP = "https://registry.acme.example/v2/team/app"
DIGEST = "sha256:" + "ab" * 32


class Network:
    """URL -> (status, body, headers); every request is kept with its headers; an exception as an answer is raised."""

    class Response(io.BytesIO):
        def __enter__(self) -> Any:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.requests: list[tuple[str, dict[str, str]]] = []

    def opener(self, *handlers: Any) -> Network:
        return self

    def open(self, request: Any, timeout: float = 0) -> Any:
        url = request.full_url
        self.requests.append((url, dict(request.header_items())))
        answer = self.answers.get(url, (404, b"", {}))
        if isinstance(answer, Exception):
            raise answer
        status, body, headers = answer
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        if status >= 300:
            message = Message()
            for key, value in headers.items():
                message[key] = value
            raise urllib.error.HTTPError(
                url, status, "status", message, io.BytesIO(data)
            )
        return Network.Response(data)


class Fixtures:
    """The fixtures the tests below use."""

    @pytest.fixture
    def network(self, monkeypatch: pytest.MonkeyPatch):
        def install(answers: dict[str, Any]) -> Network:
            fake = Network(answers)
            monkeypatch.setattr("urllib.request.build_opener", fake.opener)
            for registry in (OCI, NPM, PYPI):
                monkeypatch.setenv(registry.variable, TOKEN)
            return fake

        return install


class TestTheRequestGoesOnlyWhereTheCredentialWasNamed(Fixtures):
    @pytest.mark.parametrize(
        "url",
        [
            "http://registry.acme.example/x",
            "https://elsewhere.example/x",
            "https://registry.acme.example.evil.example/x",
        ],
    )
    def test_a_url_off_the_registrys_https_host_is_refused_and_asked_nothing(
        self, network, url: str
    ) -> None:
        fake = network({})
        with pytest.raises(
            RegistryError,
            match=r"refusing to send ACME_OCI_TOKEN anywhere but registry\.acme\.example",
        ):
            PrivateRegistries.get(OCI, url, TOKEN)
        assert fake.requests == []

    def test_the_host_is_compared_without_regard_to_case(self, network) -> None:
        fake = network({"https://REGISTRY.acme.example/v2/x": (200, b"{}", {})})
        assert (
            PrivateRegistries.get(OCI, "https://REGISTRY.acme.example/v2/x", TOKEN)
            == b"{}"
        )
        assert fake.requests[0][1]["Authorization"] == f"Bearer {TOKEN}"

    def test_an_explicit_authorization_replaces_the_credentials_own(
        self, network
    ) -> None:
        fake = network({APP: (200, b"{}", {})})
        PrivateRegistries.get(OCI, APP, TOKEN, authorization="Bearer other")
        assert fake.requests[0][1]["Authorization"] == "Bearer other"

    def test_a_missing_package_is_not_found(self, network) -> None:
        network({})
        with pytest.raises(
            PackageNotFound, match=r"registry\.acme\.example has no such package"
        ):
            PrivateRegistries.get(OCI, APP, TOKEN)

    @pytest.mark.parametrize("status", [401, 403])
    def test_a_refused_credential_names_the_variable_and_never_its_value(
        self, network, status: int
    ) -> None:
        network({APP: (status, b"", {})})
        with pytest.raises(
            RegistryError,
            match=rf"refused the credential in ACME_OCI_TOKEN \(HTTP {status}\)",
        ) as caught:
            PrivateRegistries.get(OCI, APP, TOKEN)
        assert TOKEN not in str(caught.value)

    def test_any_other_status_names_the_status_and_the_host(self, network) -> None:
        network({APP: (500, b"", {})})
        with pytest.raises(
            RegistryError, match=r"HTTP 500 from registry\.acme\.example"
        ):
            PrivateRegistries.get(OCI, APP, TOKEN)

    def test_a_connection_failure_says_what_failed(self, network) -> None:
        network(
            {APP: urllib.error.URLError(ConnectionRefusedError("Connection refused"))}
        )
        with pytest.raises(
            RegistryError, match=r"Connection refused asking registry\.acme\.example"
        ):
            PrivateRegistries.get(OCI, APP, TOKEN)

    def test_a_response_over_the_ceiling_is_refused(
        self, network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_BYTES", 5)
        network({APP: (200, b"123456", {})})
        with pytest.raises(
            RegistryError,
            match=r"a response from registry\.acme\.example exceeded 5 bytes",
        ):
            PrivateRegistries.get(OCI, APP, TOKEN)

    def test_a_response_exactly_at_the_ceiling_is_read(
        self, network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_BYTES", 5)
        network({APP: (200, b"12345", {})})
        assert PrivateRegistries.get(OCI, APP, TOKEN) == b"12345"


class TestNamesThatCouldNotBeAPackage(Fixtures):
    @pytest.mark.parametrize(
        "name", ["", "-lead", "has space", "@scope/", "a/b/c", "UP?"]
    )
    def test_an_npm_name_that_is_not_one_is_refused_before_any_request(
        self, network, name: str
    ) -> None:
        fake = network({})
        with pytest.raises(RegistryError, match=r"is not an npm package name"):
            PrivateRegistries._npm(NPM, TOKEN, name, None)
        assert fake.requests == []

    def test_an_npm_answer_that_is_not_json_is_refused_in_words(self, network) -> None:
        network({"https://npm.acme.example/left-pad": (200, b"<html>", {})})
        with pytest.raises(
            RegistryError,
            match=r"npm\.acme\.example answered with something other than JSON",
        ):
            PrivateRegistries._npm(NPM, TOKEN, "left-pad", None)

    @pytest.mark.parametrize("name", ["", "-x", "has space", "a" * 201, "x/y"])
    def test_a_python_name_that_is_not_one_is_refused_before_any_request(
        self, network, name: str
    ) -> None:
        fake = network({})
        with pytest.raises(RegistryError, match=r"is not a Python project name"):
            PrivateRegistries._pypi(PYPI, TOKEN, name, None)
        assert fake.requests == []

    def test_a_python_index_that_does_not_serve_json_says_so(self, network) -> None:
        network(
            {"https://pypi.acme.example/simple/demo/": (200, b"<a href='x'>x</a>", {})}
        )
        with pytest.raises(
            RegistryError, match=r"does not serve the JSON simple API \(PEP 691\)"
        ):
            PrivateRegistries._pypi(PYPI, TOKEN, "Demo_Pkg".replace("_Pkg", ""), None)

    def test_a_python_name_is_normalised_into_the_index_path(self, network) -> None:
        fake = network(
            {"https://pypi.acme.example/simple/my-pkg/": (200, {"files": []}, {})}
        )
        PrivateRegistries._pypi(PYPI, TOKEN, "My_..Pkg", None)
        assert fake.requests[0][0] == "https://pypi.acme.example/simple/my-pkg/"

    @pytest.mark.parametrize(
        "name",
        [
            "registry.acme.example",
            "registry.acme.example/",
            "registry.acme.example/UPPER",
            "registry.acme.example/a//b",
            "registry.acme.example/-a",
        ],
    )
    def test_an_image_name_that_is_not_a_repository_is_refused_before_any_request(
        self, network, name: str
    ) -> None:
        fake = network({})
        with pytest.raises(
            RegistryError, match=r"is not an image on registry\.acme\.example"
        ):
            PrivateRegistries._image(OCI, TOKEN, name, None)
        assert fake.requests == []

    @pytest.mark.parametrize(
        "version",
        ["", "-lead", "a b", "sha256:short", "x" * 129, "sha256:" + "AB" * 32],
    )
    def test_an_image_version_that_is_neither_a_tag_nor_a_digest_is_refused(
        self, network, version: str
    ) -> None:
        fake = network({})
        with pytest.raises(RegistryError, match=r"is not a tag or a digest"):
            PrivateRegistries._image(
                OCI, TOKEN, "registry.acme.example/team/app", version
            )
        assert fake.requests == []


class TestAnImageOnAPrivateRegistry(Fixtures):
    NAME = "registry.acme.example/team/app"

    def answers(self, **extra: Any) -> dict[str, Any]:
        return {
            V2: (200, b"{}", {}),
            f"{APP}/tags/list": (200, {"tags": ["1.0", 7, "2.0"]}, {}),
            **extra,
        }

    def test_a_tag_the_registry_holds_is_named_with_the_digest_of_its_manifest_and_each_platforms(
        self, network
    ) -> None:
        import hashlib

        manifest = json.dumps(
            {
                "manifests": [
                    {"digest": "sha256:" + "CD" * 32},
                    {"digest": "not a digest"},
                    {"digest": 5},
                    "junk",
                ]
            }
        ).encode()
        network(self.answers(**{f"{APP}/manifests/1.0": (200, manifest, {})}))
        facts = PrivateRegistries._image(OCI, TOKEN, self.NAME, "1.0")
        assert not facts.yanked and facts.yanked_reason is None and facts.releases == 2
        assert facts.digests == (
            f"sha256:{hashlib.sha256(manifest).hexdigest()}",
            "sha256:" + "cd" * 32,
        )

    def test_a_tag_the_registry_does_not_hold_is_withdrawn_with_the_reason_said(
        self, network
    ) -> None:
        network(self.answers())
        facts = PrivateRegistries._image(OCI, TOKEN, self.NAME, "9.9")
        assert (
            facts.yanked
            and facts.yanked_reason == "not a tag or digest the registry holds"
        )
        assert facts.digests == () and facts.releases == 2

    def test_no_version_asked_names_no_digest_and_is_not_withdrawn(
        self, network
    ) -> None:
        network(self.answers())
        facts = PrivateRegistries._image(OCI, TOKEN, self.NAME, None)
        assert not facts.yanked and facts.digests == ()

    def test_a_manifest_list_that_is_not_a_table_names_the_one_digest(
        self, network
    ) -> None:
        network(self.answers(**{f"{APP}/manifests/1.0": (200, b"[1, 2]", {})}))
        assert len(PrivateRegistries._image(OCI, TOKEN, self.NAME, "1.0").digests) == 1


class TestTheAuthorizationAnImageRegistryAccepts(Fixtures):
    def test_a_registry_that_takes_the_credential_directly_is_sent_it_directly(
        self, network
    ) -> None:
        fake = network({V2: (200, b"{}", {})})
        assert (
            PrivateRegistries._oci_authorization(OCI, TOKEN, APP) == f"Bearer {TOKEN}"
        )
        assert fake.requests[0][1]["Authorization"] == f"Bearer {TOKEN}"

    def test_a_registry_that_answers_something_else_than_401_is_still_sent_it_directly(
        self, network
    ) -> None:
        network({V2: (404, b"", {})})
        assert (
            PrivateRegistries._oci_authorization(OCI, TOKEN, APP) == f"Bearer {TOKEN}"
        )

    @pytest.mark.parametrize("status", [401, 403])
    def test_a_registry_that_refuses_the_credential_without_a_token_service_says_so(
        self, network, status: int
    ) -> None:
        network({V2: (status, b"", {"WWW-Authenticate": 'Basic realm="x"'})})
        with pytest.raises(
            RegistryError,
            match=rf"refused the credential in ACME_OCI_TOKEN \(HTTP {status}\)",
        ):
            PrivateRegistries._oci_authorization(OCI, TOKEN, APP)

    def test_a_registry_that_cannot_be_reached_says_what_failed(self, network) -> None:
        network({V2: urllib.error.URLError(TimeoutError("timed out"))})
        with pytest.raises(
            RegistryError, match=r"timed out asking registry\.acme\.example"
        ):
            PrivateRegistries._oci_authorization(OCI, TOKEN, APP)

    def test_a_token_service_on_the_registrys_own_host_is_asked_for_a_pull_token_for_the_repository(
        self, network
    ) -> None:
        challenge = 'Bearer realm="https://registry.acme.example/token",service="registry.acme.example"'
        fake = network(
            {
                V2: (401, b"", {"WWW-Authenticate": challenge}),
                "https://registry.acme.example/token?service=registry.acme.example&scope=repository%3Ateam%2Fapp%3Apull": (
                    200,
                    {"token": "issued"},
                    {},
                ),
            }
        )
        assert PrivateRegistries._oci_authorization(OCI, TOKEN, APP) == "Bearer issued"
        assert fake.requests[1][1]["Authorization"] == f"Bearer {TOKEN}"

    @pytest.mark.parametrize(
        "realm",
        [
            "https://auth.evil.example/token",
            "http://registry.acme.example/token",
            "/token",
        ],
    )
    def test_a_token_service_anywhere_else_is_never_sent_the_credential(
        self, network, realm: str
    ) -> None:
        fake = network(
            {
                V2: (
                    401,
                    b"",
                    {"WWW-Authenticate": f'Bearer realm="{realm}",service="x"'},
                )
            }
        )
        with pytest.raises(
            RegistryError,
            match=r"asked for ACME_OCI_TOKEN to be sent to another host; it was not",
        ):
            PrivateRegistries._oci_authorization(OCI, TOKEN, APP)
        assert [url for url, _ in fake.requests] == [V2]

    def test_a_token_service_that_gives_no_token_is_an_error_not_an_empty_bearer(
        self, network
    ) -> None:
        challenge = 'Bearer realm="https://registry.acme.example/token"'
        network(
            {
                V2: (401, b"", {"WWW-Authenticate": challenge}),
                "https://registry.acme.example/token?service=&scope=repository%3Ateam%2Fapp%3Apull": (
                    200,
                    {"token": 5},
                    {},
                ),
            }
        )
        with pytest.raises(RegistryError, match=r"token service gave no token"):
            PrivateRegistries._oci_authorization(OCI, TOKEN, APP)
