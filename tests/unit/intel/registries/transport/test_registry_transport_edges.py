"""The registry transports at their edges: a redirect that is reported rather than followed, the redirects an archive fetch may follow,
a registry with no reader, an attestation looked up on its own, a PyPI file whose provenance is not a link, an unreadable tag list,
a vcpkg blob that is not base64, an image whose referrers cannot be listed, and the real-package table asked as a mapping."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from typing import Any

import pytest

from cordon_scanner.intel.base import PackageFacts
from cordon_scanner.intel.registries import registry_client as client_module
from cordon_scanner.intel.registries.archive_sources.oci import HomebrewArchive, ImageArchive
from cordon_scanner.intel.registries.archive_sources.vcpkg import VcpkgArchive
from cordon_scanner.intel.registries.image_registries import ImageRegistries
from cordon_scanner.intel.registries.infra_registries import InfraRegistries
from cordon_scanner.intel.registries.private_registries import RegistryClientHelpers
from cordon_scanner.intel.registries.real import REAL_PACKAGES
from cordon_scanner.intel.registries.registry_client import RegistryClient
from cordon_scanner.intel.registries.registry_hosts import Redirected
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_image import RegistryImage, RegistryImageError
from cordon_scanner.intel.registries.registry_request import (
    PackageNotFound,
    RegistryError,
    RegistryRequest,
)

URL = "https://registry.example/v2/app/manifests/1.0"
NAME = "ghcr.io/org/app"
BASE = "https://ghcr.io/v2/org/app"


class Answer:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.body, self.headers = body, headers or {}

    def read(self, limit: int) -> bytes:
        return self.body[:limit]

    def __enter__(self) -> Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Opener:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.asked: list[str] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Answer:
        self.asked.append(request.full_url)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class Kit:
    @staticmethod
    def status(code: int, headers: dict[str, str] | None = None) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(URL, code, "status", headers or {}, io.BytesIO(b""))  # type: ignore[arg-type]

    @staticmethod
    def opener(monkeypatch: pytest.MonkeyPatch, *outcomes: Any) -> Opener:
        fake = Opener(list(outcomes))
        monkeypatch.setattr(urllib.request, "build_opener", lambda *a: fake)
        return fake


class TestARedirectTheJsonReaderReports:
    def test_an_https_location_is_raised_for_the_caller_to_judge(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.opener(monkeypatch, Kit.status(302, {"Location": "https://elsewhere.example/spec"}))
        with pytest.raises(Redirected, match="HTTP 302") as caught:
            RegistryHttp.json("https://registry.npmjs.org/x")
        assert caught.value.location == "https://elsewhere.example/spec"


class TestFetchBytesRedirects:
    @staticmethod
    def allowed(host: str) -> bool:
        return host.endswith(".example")

    def test_a_redirect_is_followed_when_allowed_and_the_next_answer_is_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = Kit.opener(
            monkeypatch, Kit.status(302, {"Location": "https://b.example/f"}), Answer(b"bytes")
        )
        found = RegistryRequest.fetch_bytes("https://a.example/f", self.allowed, redirects=1)
        assert found == b"bytes"
        assert fake.asked == ["https://a.example/f", "https://b.example/f"]

    def test_more_redirects_than_allowed_end_in_the_last_status(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.opener(
            monkeypatch,
            Kit.status(302, {"Location": "https://b.example/f"}),
            Kit.status(302, {"Location": "https://c.example/f"}),
        )
        with pytest.raises(RegistryError, match=r"HTTP 302 from b.example"):
            RegistryRequest.fetch_bytes("https://a.example/f", self.allowed, redirects=1)

    def test_a_redirect_off_the_allowlist_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.opener(monkeypatch, Kit.status(302, {"Location": "https://evil.test/f"}))
        with pytest.raises(RegistryError, match=r"off the allowlist"):
            RegistryRequest.fetch_bytes("https://a.example/f", self.allowed, redirects=2)


class TestTheClientRetries:
    def test_a_failing_transport_is_retried_until_the_attempts_are_spent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(client_module.time, "sleep", lambda s: None)
        failures = [OSError("reset")] * client_module.RETRY_ATTEMPTS
        fake = Kit.opener(monkeypatch, *failures)
        with pytest.raises(RegistryError, match=r"asking registry.npmjs.org"):
            RegistryClient._fetch("https://registry.npmjs.org/x")
        assert len(fake.asked) == client_module.RETRY_ATTEMPTS


class TestAFactsAsk:
    def test_an_ecosystem_with_no_reader_is_refused_by_name(self) -> None:
        with pytest.raises(RegistryError, match="no registry configured for nowhere"):
            RegistryClient._cached_facts("nowhere", "x", "1")

    @pytest.mark.parametrize(
        ("gem", "payload", "attested"), [("gem-a", {"bundles": []}, True), ("gem-b", None, False)]
    )
    def test_a_rubygems_version_is_attested_when_its_endpoint_answers(
        self, monkeypatch: pytest.MonkeyPatch, gem: str, payload: Any, attested: bool
    ) -> None:
        from cordon_scanner.intel.registries.more_registries import MoreRegistries

        monkeypatch.setattr(
            MoreRegistries,
            "facts",
            staticmethod(lambda *a, **k: PackageFacts(name=gem, version="1.0")),
        )
        monkeypatch.setattr(
            RegistryClient, "attestation_payload", staticmethod(lambda *a, **k: payload)
        )
        assert RegistryClient._cached_facts("rubygems", gem, "1.0").attested is attested

    def test_an_attestation_endpoint_that_fails_is_not_an_attestation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.intel.registries.more_registries import MoreRegistries

        def refuse(*a: Any, **k: Any) -> Any:
            raise RegistryError("down")

        monkeypatch.setattr(
            MoreRegistries,
            "facts",
            staticmethod(lambda *a, **k: PackageFacts(name="gem-c", version="1.0")),
        )
        monkeypatch.setattr(RegistryClient, "attestation_payload", staticmethod(refuse))
        assert RegistryClient._cached_facts("rubygems", "gem-c", "1.0").attested is False


class TestAPackageDocument:
    def test_a_pypi_version_the_index_does_not_list_is_not_yanked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        document = {"info": {"name": "x"}, "releases": {"1.0": []}}
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(lambda *a, **k: document))
        monkeypatch.setattr(
            RegistryClient, "_pypi_attestations", staticmethod(lambda *a: (False, 0))
        )
        facts = RegistryClient._pypi("x", "9.9")
        assert facts.yanked is False

    def test_an_npm_repository_written_as_a_plain_string_is_kept(self) -> None:
        document = {"versions": {"1.0": {}}, "repository": "github:org/app"}
        assert RegistryClient._npm_document(document, "app", "1.0", downloads=False).repository == (
            "github:org/app"
        )


class TestAttestationPayloads:
    def test_an_image_asks_the_image_registry_for_its_bundles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[tuple[str, str]] = []

        def bundles(name: str, version: str) -> dict[str, Any]:
            asked.append((name, version))
            return {"bundles": []}

        monkeypatch.setattr(ImageRegistries, "image_attestations", staticmethod(bundles))
        assert RegistryClient.attestation_payload("image", NAME, "1.0") == {"bundles": []}
        assert asked == [(NAME, "1.0")]

    def test_a_pypi_file_whose_provenance_is_not_a_link_is_passed_over(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        simple = {
            "files": [
                {"filename": "x-1.0.tar.gz", "hashes": {}, "provenance": None},
                {"filename": "x-1.0-py3-none-any.whl", "hashes": {}, "provenance": 7},
            ]
        }
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(lambda *a, **k: simple))
        assert RegistryClient.attestation_payload("pypi", "x", "1.0") is None


class TestThePrivateRegistryHelpers:
    @pytest.mark.parametrize("raw", [b"not json", b'{"tags": "x"}', b"[1]", b"{}"])
    def test_a_tag_list_that_cannot_be_read_has_no_tags(self, raw: bytes) -> None:
        assert RegistryClientHelpers.tags(raw) == []

    def test_only_string_tags_are_kept(self) -> None:
        assert RegistryClientHelpers.tags(b'{"tags": ["1.0", 2, null, "2.0"]}') == ["1.0", "2.0"]


class TestAVcpkgBlobThatIsNotBase64:
    def test_it_is_dropped_and_a_good_one_beside_it_is_kept(self) -> None:
        import base64
        import hashlib

        raw = b"port text"
        good = hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False).hexdigest()
        documents = {
            f"https://api.github.com/x/git/blobs/{good}": {
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
            },
            "https://api.github.com/x/git/blobs/bad": {"encoding": "base64", "content": "A"},
        }
        assert VcpkgArchive.blobs(documents) == {good: "port text"}


class TestAnImageWhoseReferrersCannotBeListed:
    def test_it_is_reported_unattested_not_failed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        manifest = json.dumps({"schemaVersion": 2}).encode()

        def serve(url: str, accept: str, *, follow: bool = False) -> bytes:
            if url.endswith("/tags/list?n=1000"):
                return json.dumps({"tags": ["1.0"]}).encode()
            if url.endswith("/manifests/1.0"):
                return manifest
            raise PackageNotFound("no such artefact")

        def refuse(*a: Any, **k: Any) -> Any:
            raise RegistryError("referrers down")

        monkeypatch.setattr(RegistryHttp, "oci_bytes", staticmethod(serve))
        monkeypatch.setattr(
            RegistryHttp, "oci", staticmethod(lambda url, accept: json.loads(serve(url, accept)))
        )
        monkeypatch.setattr(ImageRegistries, "_image_referrers", staticmethod(refuse))
        facts = ImageRegistries.image(NAME, "1.0")
        assert facts.attested is False
        assert facts.digests


class TestTheRealPackageTable:
    def test_an_ecosystem_is_in_it_only_when_it_has_packages(self) -> None:
        assert ("no-such-ecosystem" in REAL_PACKAGES) is False
        assert ("npm" in REAL_PACKAGES) is bool(REAL_PACKAGES["npm"])


class Table:
    """The registry in place of the network: `json`, `get` and `oci` answer from one table keyed by the end of the URL."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.asked: list[str] = []
        for method in ("json", "get", "oci"):
            monkeypatch.setattr(RegistryHttp, method, staticmethod(self.reader(method)))

    def reader(self, method: str):
        def read(url: str, *args: Any, **kwargs: Any) -> Any:
            self.asked.append(url)
            for ending, answer in self.answers.items():
                if url.split("?")[0].endswith(ending):
                    return answer
            raise PackageNotFound(f"no {url}")

        return read


class TestAFactsAskWithNoVersion:
    def test_a_bottle_file_with_no_digest_adds_none_and_the_next_one_is_kept(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        formula = {
            "versions": {"stable": "1.0"},
            "urls": {"stable": {}},
            "bottle": {"stable": {"files": {"a": {"sha256": None}, "b": {"sha256": "f" * 64}}}},
        }
        Table(monkeypatch, {"/api/formula/tool.json": formula})
        assert InfraRegistries.homebrew("tool", "1.0").digests == ("sha256:" + "f" * 64,)

    def test_a_galaxy_collection_without_a_version_is_read_from_its_index_alone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        table = Table(monkeypatch, {"/index/acme/tools/": {"highest_version": {"version": "2.0"}}})
        facts = InfraRegistries.ansible("acme.tools", None)
        assert (facts.version, facts.digests, facts.yanked) == (None, (), False)
        assert len(table.asked) == 1

    def test_an_action_without_a_version_is_not_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Table(monkeypatch, {"/acme/tool.git/info/refs": b"0000"})
        facts = InfraRegistries.actions("acme/tool", None)
        assert (facts.version, facts.yanked) == (None, False)

    def test_a_conan_recipe_without_a_version_is_not_asked_for_revisions(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        table = Table(monkeypatch, {"/v2/conans/search": {"results": ["zlib/1.3@_/_"]}})
        facts = InfraRegistries.conan("zlib", None)
        assert (facts.version, facts.digests) == (None, ())
        assert len(table.asked) == 1

    def test_an_image_without_a_version_lists_its_tags_and_asks_for_no_manifest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        table = Table(monkeypatch, {"/tags/list": {"tags": ["1.0", "2.0"]}})
        facts = ImageRegistries.image(NAME, None)
        assert (facts.version, facts.digests, facts.attested) == (None, (), False)
        assert len(table.asked) == 1


class TestAnImageArchive:
    def test_it_has_no_documents_and_locates_nothing(self) -> None:
        archive = ImageArchive()
        assert archive.documents("nginx", "1.27") == ()
        assert archive.locate("nginx", "1.27", {}) is None
        assert archive.allows("registry.example") is False

    def test_a_pull_the_registry_refuses_is_a_registry_error_with_its_words(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(self: RegistryImage, reference: str) -> Any:
            raise RegistryImageError("registry.example requires signing in")

        monkeypatch.setattr(RegistryImage, "pull", refuse)
        with pytest.raises(RegistryError, match="requires signing in"):
            ImageArchive().fetch("nginx", "1.27")


class TestAHomebrewBottle:
    def test_a_refusal_while_reading_the_manifest_is_a_registry_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(self: RegistryImage, reference: str) -> Any:
            raise RegistryImageError("ghcr.io answered HTTP 500")

        monkeypatch.setattr(RegistryImage, "manifest", refuse)
        with pytest.raises(RegistryError, match="answered HTTP 500"):
            HomebrewArchive().fetch("tool", "1.0")

    def test_a_manifest_that_is_not_json_is_a_bottle_manifest_that_cannot_be_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryImage, "manifest", lambda self, reference: (b"nope", "x"))
        with pytest.raises(RegistryError, match="bottle manifest that cannot be read"):
            HomebrewArchive().fetch("tool", "1.0")
