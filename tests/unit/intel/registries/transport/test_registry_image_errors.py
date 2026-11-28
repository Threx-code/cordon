"""A registry image pull's failures, in the words a person is told: a missing image, a registry that wants credentials, an
anonymous token that is not given, a manifest that is not the digest asked for, a layer over the budget, and an index whose
platforms are partly too large to pull. The opener is replaced with a queue of answers.
"""

from __future__ import annotations

import hashlib
import io
import json
import urllib.error
import urllib.request
from typing import Any

import pytest

from cordon_scanner.intel.registries import registry_image as module
from cordon_scanner.intel.registries.registry_image import (
    Pull,
    RegistryImage,
    RegistryImageError,
    _AuthOnlyToRegistry,
)

BEARER = 'Bearer realm="https://auth.example/token",service="registry.example"'


class Response:
    def __init__(self, body: bytes, content_type: str = "") -> None:
        self.body = io.BytesIO(body)
        self.headers = {"Content-Type": content_type}

    def read(self, n: int = -1) -> bytes:
        return self.body.read(n)

    def __enter__(self) -> Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Opener:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Any:
        self.requests.append(request)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def http_error(code: int, challenge: str = "") -> urllib.error.HTTPError:
        headers = {"WWW-Authenticate": challenge} if challenge else {}
        return urllib.error.HTTPError("https://registry.example/v2/x", code, "status", headers, io.BytesIO(b""))  # type: ignore[arg-type]


    @staticmethod
    def image(*outcomes: Any) -> tuple[RegistryImage, Opener]:
        registry = RegistryImage("registry.example", "library/app")
        fake = Opener(list(outcomes))
        registry.opener = fake  # type: ignore[assignment]
        return registry, fake


    @staticmethod
    def token_endpoint(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[str]:
        asked: list[str] = []

        def urlopen(request: urllib.request.Request, timeout: float) -> Any:
            asked.append(request.full_url)
            if isinstance(answer, Exception):
                raise answer
            return Response(json.dumps(answer).encode())

        monkeypatch.setattr(urllib.request, "urlopen", urlopen)
        return asked


class TestOpen:
    def test_a_missing_image_names_the_registry_and_the_path_it_lacks(self) -> None:
        registry, _ = Kit.image(Kit.http_error(404))
        with pytest.raises(
            RegistryImageError, match=r"registry.example has no .*manifests.*latest"
        ):
            registry._open(registry._url("manifests", "latest"))

    def test_a_server_error_names_its_status(self) -> None:
        registry, _ = Kit.image(Kit.http_error(502))
        with pytest.raises(
            RegistryImageError, match=r"registry\.example answered HTTP 502"
        ):
            registry._open(registry._url("manifests", "latest"))

    def test_a_registry_that_cannot_be_reached_says_why(self) -> None:
        registry, _ = Kit.image(
            urllib.error.URLError(ConnectionRefusedError("Connection refused"))
        )
        with pytest.raises(
            RegistryImageError,
            match=r"registry.example could not be reached \(.*Connection refused",
        ):
            registry._open(registry._url("manifests", "latest"))

    @pytest.mark.parametrize(
        "challenge",
        [
            "",
            'Basic realm="x"',
            'Bearer realm="http://auth.example/token"',
            "Bearer service=x",
        ],
    )
    def test_a_registry_that_wants_credentials_it_cannot_get_anonymously_says_how_to_scan_instead(
        self, challenge: str
    ) -> None:
        registry, fake = Kit.image(Kit.http_error(401, challenge))
        with pytest.raises(
            RegistryImageError, match=r"requires signing in to pull library/app"
        ):
            registry._open(registry._url("manifests", "latest"))
        assert len(fake.requests) == 1

    def test_a_forbidden_pull_says_the_same(self) -> None:
        registry, _ = Kit.image(Kit.http_error(403))
        with pytest.raises(RegistryImageError, match=r"requires signing in"):
            registry._open(registry._url("manifests", "latest"))

    def test_the_anonymous_token_is_asked_for_with_a_pull_scope_and_sent_on_the_retry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.token_endpoint(monkeypatch, {"token": "tok"})
        registry, fake = Kit.image(Kit.http_error(401, BEARER), Response(b"{}"))
        assert (
            registry._open(registry._url("manifests", "latest"), "application/json")
            is not None
        )
        assert asked == [
            "https://auth.example/token?service=registry.example&scope=repository%3Alibrary%2Fapp%3Apull"
        ]
        assert fake.requests[0].get_header("Authorization") is None
        assert fake.requests[1].get_header("Authorization") == "Bearer tok"
        assert fake.requests[1].get_header("Accept") == "application/json"

    def test_a_scope_the_registry_names_is_kept(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.token_endpoint(monkeypatch, {"access_token": "tok"})
        registry, _ = Kit.image(
            Kit.http_error(401, BEARER + ',scope="repository:library/app:pull,push"'),
            Response(b""),
        )
        registry._open(registry._url("blobs", "sha256:x"))
        assert "scope=repository%3Alibrary%2Fapp%3Apull%2Cpush" in asked[0]
        assert registry.token == "tok"

    @pytest.mark.parametrize(
        "answer",
        [{}, {"token": ""}, OSError("unreachable"), urllib.error.URLError("down")],
    )
    def test_a_token_endpoint_that_gives_no_token_leaves_the_pull_refused(
        self, monkeypatch: pytest.MonkeyPatch, answer: Any
    ) -> None:
        Kit.token_endpoint(monkeypatch, answer)
        registry, fake = Kit.image(Kit.http_error(401, BEARER))
        with pytest.raises(RegistryImageError, match=r"requires signing in"):
            registry._open(registry._url("manifests", "latest"))
        assert registry.token is None and len(fake.requests) == 1

    def test_a_token_that_does_not_open_the_door_is_not_asked_for_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.token_endpoint(monkeypatch, {"token": "tok"})
        registry, fake = Kit.image(Kit.http_error(401, BEARER), Kit.http_error(401, BEARER))
        with pytest.raises(RegistryImageError, match=r"requires signing in"):
            registry._open(registry._url("manifests", "latest"))
        assert len(asked) == 1 and len(fake.requests) == 2


class TestRedirectHandler:
    def redirect(self, target: str) -> urllib.request.Request | None:
        request = urllib.request.Request(
            "https://registry.example/v2/a/blobs/sha256:x",
            headers={"Authorization": "Bearer tok"},
        )
        return _AuthOnlyToRegistry().redirect_request(request, io.BytesIO(b""), 307, "Temporary", {}, target)  # type: ignore[arg-type]

    def test_a_blobs_redirect_to_https_goes_without_the_registrys_token(self) -> None:
        followed = self.redirect("https://cdn.example/blob")
        assert followed is not None and followed.full_url == "https://cdn.example/blob"
        assert followed.get_header("Authorization") is None

    @pytest.mark.parametrize(
        "target", ["http://cdn.example/blob", "http://169.254.169.254/latest"]
    )
    def test_a_redirect_to_plain_http_off_this_machine_is_not_followed(
        self, target: str
    ) -> None:
        assert self.redirect(target) is None

    @pytest.mark.parametrize(
        "target",
        [
            "http://localhost:5000/blob",
            "http://127.0.0.1:5000/blob",
            "http://[::1]:5000/blob",
        ],
    )
    def test_a_redirect_to_a_registry_under_test_on_this_machine_is_followed(
        self, target: str
    ) -> None:
        followed = self.redirect(target)
        assert followed is not None and followed.get_header("Authorization") is None


class TestManifestAndBlob:
    def test_the_manifest_is_returned_with_its_media_type_from_the_document_or_the_header(
        self,
    ) -> None:
        registry, _ = Kit.image(
            Response(b'{"mediaType": "application/a"}', "application/b; charset=utf-8"),
            Response(
                b'{"schemaVersion": 2}',
                "application/vnd.oci.image.manifest.v1+json; q=1",
            ),
        )
        assert registry.manifest("latest")[1] == "application/a"
        assert (
            registry.manifest("latest")[1]
            == "application/vnd.oci.image.manifest.v1+json"
        )

    def test_a_manifest_larger_than_any_real_one_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_MANIFEST", 8)
        registry, _ = Kit.image(Response(b'{"mediaType": "x"}'))
        with pytest.raises(
            RegistryImageError, match=r"a manifest larger than any real one"
        ):
            registry.manifest("latest")

    def test_a_manifest_that_is_not_the_digest_asked_for_is_refused(self) -> None:
        registry, _ = Kit.image(Response(b'{"schemaVersion": 2}'))
        with pytest.raises(RegistryImageError, match=r"is not that manifest"):
            registry.manifest("sha256:" + "ab" * 32)

    def test_a_manifest_that_is_the_digest_asked_for_is_accepted(self) -> None:
        body = b'{"schemaVersion": 2}'
        registry, _ = Kit.image(Response(body))
        assert (
            registry.manifest("sha256:" + hashlib.sha256(body).hexdigest())[0] == body
        )

    def test_a_manifest_that_is_not_json_is_refused_in_words(self) -> None:
        registry, _ = Kit.image(Response(b"<html>"))
        with pytest.raises(RegistryImageError, match=r"manifest that is not JSON"):
            registry.manifest("latest")

    def test_a_blob_already_pulled_is_not_asked_for_again(self) -> None:
        registry, fake = Kit.image()
        pull = Pull(blobs={"sha256:" + "aa" * 32: b"held"})
        assert registry.blob("sha256:" + "aa" * 32, pull) == b"held"
        assert fake.requests == []

    @pytest.mark.parametrize(
        "digest",
        ["sha512:" + "aa" * 64, "sha256:short", "sha256:" + "AA" * 32, "nodigest"],
    )
    def test_a_digest_that_is_not_a_lowercase_sha256_is_refused_before_asking(
        self, digest: str
    ) -> None:
        registry, fake = Kit.image()
        with pytest.raises(RegistryImageError, match=r"unsupported digest"):
            registry.blob(digest, Pull())
        assert fake.requests == []

    def test_a_blob_is_kept_when_it_is_its_digest_and_counted(self) -> None:
        data = b"layer bytes"
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        registry, _ = Kit.image(Response(data))
        pull = Pull()
        assert registry.blob(digest, pull) == data
        assert pull.downloaded == len(data) and pull.blobs[digest] == data

    def test_a_blob_that_is_not_its_digest_is_refused_and_not_kept(self) -> None:
        digest = "sha256:" + "cd" * 32
        registry, _ = Kit.image(Response(b"other bytes"))
        pull = Pull()
        with pytest.raises(RegistryImageError, match=r"do not match its digest"):
            registry.blob(digest, pull)
        assert pull.blobs == {}

    def test_a_pull_over_the_budget_is_refused_in_gibibytes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_BYTES", 4 << 30)
        data = b"x" * 10
        registry, _ = Kit.image(Response(data))
        pull = Pull(downloaded=(4 << 30) - 5)
        with pytest.raises(
            RegistryImageError, match=r"larger than the 4 GiB a pull may download"
        ):
            registry.blob("sha256:" + hashlib.sha256(data).hexdigest(), pull)


class TestPullOfAnIndex:
    def pull(
        self,
        monkeypatch: pytest.MonkeyPatch,
        index: dict[str, Any],
        children: dict[str, Any],
    ) -> tuple[bytes, Pull, list[str]]:
        registry = RegistryImage("registry.example", "library/app")
        body = json.dumps(index).encode()
        imaged: list[str] = []

        def manifest(reference: str) -> tuple[bytes, str]:
            if reference == "latest":
                return body, "application/vnd.oci.image.index.v1+json"
            outcome = children[reference]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome, "application/vnd.oci.image.manifest.v1+json"

        monkeypatch.setattr(registry, "manifest", manifest)
        monkeypatch.setattr(
            registry, "image", lambda child, pull: imaged.append(child.decode())
        )
        layout, pulled = registry.pull("latest")
        return layout, pulled, imaged

    def descriptor(
        self, digest: str, os: str = "linux", arch: str = "amd64"
    ) -> dict[str, Any]:
        return {"digest": digest, "platform": {"os": os, "architecture": arch}}

    def test_attestation_manifests_are_not_platforms_and_are_not_fetched(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        index = {
            "manifests": [
                self.descriptor("sha256:a"),
                self.descriptor("sha256:att", "unknown", "unknown"),
            ]
        }
        _, pulled, imaged = self.pull(
            monkeypatch, index, {"sha256:a": b'{"layers": []}'}
        )
        assert pulled.platforms == ["linux/amd64"] and imaged == ['{"layers": []}']

    def test_a_platform_too_large_to_pull_is_left_out_of_the_layout_the_index_lists(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        index = {
            "manifests": [
                self.descriptor("sha256:a"),
                self.descriptor("sha256:b", arch="arm64"),
            ]
        }
        too_big = RegistryImageError(
            "the image is larger than the 4 GiB a pull may download"
        )
        layout, pulled, _ = self.pull(
            monkeypatch, index, {"sha256:a": b"{}", "sha256:b": too_big}
        )
        assert pulled.platforms == ["linux/amd64"] and pulled.skipped_platforms == [
            "linux/arm64"
        ]
        kept = [
            json.loads(blob) for blob in pulled.blobs.values() if b"manifests" in blob
        ]
        assert [m["digest"] for m in kept[-1]["manifests"]] == ["sha256:a"]
        assert layout

    def test_the_first_platform_too_large_to_pull_is_an_error_not_a_skip(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        index = {"manifests": [self.descriptor("sha256:a")]}
        too_big = RegistryImageError(
            "the image is larger than the 4 GiB a pull may download"
        )
        with pytest.raises(RegistryImageError, match=r"larger than"):
            self.pull(monkeypatch, index, {"sha256:a": too_big})

    def test_any_other_failure_of_a_platform_is_an_error_even_after_one_was_pulled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        index = {
            "manifests": [
                self.descriptor("sha256:a"),
                self.descriptor("sha256:b", arch="arm64"),
            ]
        }
        broken = RegistryImageError("registry.example answered HTTP 500")
        with pytest.raises(RegistryImageError, match=r"HTTP 500"):
            self.pull(monkeypatch, index, {"sha256:a": b"{}", "sha256:b": broken})

    def test_a_single_image_is_pulled_as_it_is(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = RegistryImage("registry.example", "library/app")
        body = b'{"schemaVersion": 2, "layers": []}'
        imaged: list[bytes] = []
        monkeypatch.setattr(
            registry,
            "manifest",
            lambda reference: (body, "application/vnd.oci.image.manifest.v1+json"),
        )
        monkeypatch.setattr(registry, "image", lambda b, pull: imaged.append(b))
        _, pulled = registry.pull("latest")
        assert imaged == [body] and pulled.platforms == []

    def test_an_image_named_by_its_config_and_layers_pulls_each_blob(self) -> None:
        config, layer = b"config", b"layer"
        manifest = json.dumps(
            {
                "config": {"digest": "sha256:" + hashlib.sha256(config).hexdigest()},
                "layers": [
                    {"digest": "sha256:" + hashlib.sha256(layer).hexdigest()},
                    {},
                ],
            }
        ).encode()
        registry, fake = Kit.image(Response(config), Response(layer))
        pull = Pull()
        registry.image(manifest, pull)
        assert (
            sorted(pull.blobs.values()) == sorted([config, layer])
            and len(fake.requests) == 2
        )
