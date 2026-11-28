"""The Sigstore bundles signed for an image, and what an image says of itself: found through the OCI referrers API or the tag a
registry without one holds them under, kept only when their bytes are the digest that names them, and never a reason to fail
the image's own facts when they cannot be read."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.intel.registries.image_registries import ImageRegistries
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import (
    PackageNotFound,
    RegistryError,
)

NAME = "ghcr.io/org/app"
BASE = "https://ghcr.io/v2/org/app"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def digest_of(data: bytes) -> str:
        return "sha256:" + hashlib.sha256(data).hexdigest()


    @staticmethod
    def referrer(digest: str, artifact_type: str = BUNDLE_TYPE) -> dict[str, Any]:
        return {"digest": digest, "artifactType": artifact_type}


    @staticmethod
    def signed(
        monkeypatch: pytest.MonkeyPatch, bundle: Any = None, **more: Any
    ) -> tuple[Registry, str]:
        """A registry holding one image digest with one bundle referrer whose manifest carries one bundle layer."""
        bundle = (
            {"mediaType": BUNDLE_TYPE, "verificationMaterial": {}}
            if bundle is None
            else bundle
        )
        blob = json.dumps(bundle).encode()
        manifest = json.dumps(
            {"layers": [{"mediaType": BUNDLE_TYPE, "digest": Kit.digest_of(blob)}]}
        ).encode()
        image = "sha256:" + "11" * 32
        answers = {
            f"{BASE}/referrers/{image}": {"manifests": [Kit.referrer(Kit.digest_of(manifest))]},
            f"{BASE}/manifests/{Kit.digest_of(manifest)}": manifest,
            f"{BASE}/blobs/{Kit.digest_of(blob)}": blob,
            **more,
        }
        return Registry(monkeypatch, answers), image


class Registry:
    """A registry as a map from URL to bytes (or an exception to raise); `oci` parses what `oci_bytes` serves."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]
    ) -> None:
        self.answers = answers
        self.asked: list[str] = []
        monkeypatch.setattr(RegistryHttp, "oci_bytes", staticmethod(self.bytes))
        monkeypatch.setattr(RegistryHttp, "oci", staticmethod(self.json))

    def bytes(self, url: str, accept: str, *, follow: bool = False) -> bytes:
        self.asked.append(url)
        answer = self.answers.get(url, PackageNotFound("no such artefact"))
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    def json(self, url: str, accept: str) -> Any:
        return json.loads(self.bytes(url, accept))


class TestBundlesForAnImage:
    def test_no_version_names_nothing_and_asks_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = Registry(monkeypatch, {})
        assert ImageRegistries.image_attestations(NAME, None) is None
        assert registry.asked == []

    def test_a_digest_pin_is_looked_up_as_it_is_and_the_bundle_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, image = Kit.signed(monkeypatch)
        found = ImageRegistries.image_attestations(NAME, image)
        assert found == {
            "bundles": [{"mediaType": BUNDLE_TYPE, "verificationMaterial": {}}]
        }

    def test_a_tag_is_looked_up_by_the_digest_of_the_manifest_the_registry_serves_for_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        raw = b'{"schemaVersion": 2}'
        registry = Registry(monkeypatch, {f"{BASE}/manifests/1.0": raw})
        assert ImageRegistries.image_attestations(NAME, "1.0") is None
        assert f"{BASE}/referrers/{Kit.digest_of(raw)}" in registry.asked

    @pytest.mark.parametrize(
        "version", ["-lead", "a b", "x" * 129, "sha256:" + "AB" * 32]
    )
    def test_a_version_that_is_neither_a_tag_nor_a_lowercase_digest_names_nothing(
        self, monkeypatch: pytest.MonkeyPatch, version: str
    ) -> None:
        registry = Registry(monkeypatch, {})
        assert ImageRegistries.image_attestations(NAME, version) is None
        assert registry.asked == []

    def test_a_registry_without_the_referrers_api_holds_them_under_a_tag_named_for_the_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry, image = Kit.signed(monkeypatch)
        index = registry.answers.pop(f"{BASE}/referrers/{image}")
        registry.answers[f"{BASE}/manifests/{image.replace(':', '-')}"] = index
        assert ImageRegistries.image_attestations(NAME, image) is not None

    def test_an_image_nothing_is_signed_for_has_no_bundles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        image = "sha256:" + "22" * 32
        Registry(monkeypatch, {})
        assert ImageRegistries.image_attestations(NAME, image) is None

    def test_referrers_that_are_not_bundles_or_have_no_digest_are_not_followed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        image = "sha256:" + "33" * 32
        index = {
            "manifests": [
                Kit.referrer("sha256:" + "44" * 32, "application/vnd.in-toto+json"),
                Kit.referrer("not a digest"),
                {"artifactType": BUNDLE_TYPE},
                "junk",
            ]
        }
        registry = Registry(monkeypatch, {f"{BASE}/referrers/{image}": index})
        assert ImageRegistries._image_referrers(BASE, image) == []
        assert not any(
            "/manifests/sha256:" in url and "44" * 4 in url for url in registry.asked
        )

    def test_no_more_than_eight_referrers_are_followed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        image = "sha256:" + "55" * 32
        index = {
            "manifests": [Kit.referrer("sha256:" + f"{n:02x}" * 32) for n in range(12)]
        }
        Registry(monkeypatch, {f"{BASE}/referrers/{image}": index})
        assert (
            len(ImageRegistries._image_referrers(BASE, image))
            == ImageRegistries.MAX_REFERRERS
        )

    def test_a_bundle_blob_that_is_not_its_digest_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry, image = Kit.signed(monkeypatch)
        blob_url = next(u for u in registry.answers if "/blobs/" in u)
        registry.answers[blob_url] = b'{"tampered": true}'
        with pytest.raises(RegistryError, match=r"bytes do not match its digest"):
            ImageRegistries.image_attestations(NAME, image)

    def test_a_blob_that_is_json_but_not_a_table_is_not_a_bundle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, image = Kit.signed(monkeypatch, bundle=[1, 2])
        assert ImageRegistries.image_attestations(NAME, image) is None

    def test_only_the_first_two_layers_of_a_manifest_are_read_and_only_bundle_layers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        blob = b'{"b": 1}'
        layers = [
            {"mediaType": "application/octet-stream", "digest": Kit.digest_of(blob)},
            {"mediaType": BUNDLE_TYPE, "digest": "not a digest"},
            {"mediaType": BUNDLE_TYPE, "digest": Kit.digest_of(blob)},
        ]
        manifest = json.dumps({"layers": layers}).encode()
        image = "sha256:" + "66" * 32
        registry = Registry(
            monkeypatch,
            {
                f"{BASE}/referrers/{image}": {
                    "manifests": [Kit.referrer(Kit.digest_of(manifest))]
                },
                f"{BASE}/manifests/{Kit.digest_of(manifest)}": manifest,
                f"{BASE}/blobs/{Kit.digest_of(blob)}": blob,
            },
        )
        assert ImageRegistries.image_attestations(NAME, image) is None
        assert not any("/blobs/" in url for url in registry.asked)

    def test_an_image_that_is_not_on_a_public_registry_is_refused(self) -> None:
        for name in (
            "localhost:5000/team/app",
            "ghcr.io/org/app:1.0",
            "ghcr.io/org/app@sha256:" + "aa" * 32,
        ):
            with pytest.raises(
                RegistryError, match=r"is not an image on a public registry"
            ):
                ImageRegistries.image_attestations(name, "1.0")


class TestWhatAnImageSaysOfItself:
    def test_the_source_is_read_from_the_manifests_annotations_first(self) -> None:
        document = {
            "annotations": {
                "org.opencontainers.image.source": "https://github.com/org/app"
            }
        }
        assert (
            ImageRegistries._image_source(BASE, document)
            == "https://github.com/org/app"
        )

    def test_a_source_that_is_not_https_is_not_one(self) -> None:
        document = {
            "annotations": {
                "org.opencontainers.image.source": "git://github.com/org/app"
            }
        }
        assert ImageRegistries._image_source(BASE, document) is None

    def test_the_source_is_read_from_the_first_real_platforms_config_labels(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = json.dumps(
            {
                "config": {
                    "Labels": {
                        "org.opencontainers.image.source": "https://github.com/org/app"
                    }
                }
            }
        ).encode()
        platform = "sha256:" + "77" * 32
        child = json.dumps({"config": {"digest": Kit.digest_of(config)}}).encode()
        Registry(
            monkeypatch,
            {
                f"{BASE}/manifests/{platform}": child,
                f"{BASE}/blobs/{Kit.digest_of(config)}": config,
            },
        )
        index = {
            "manifests": [
                {"digest": "sha256:" + "88" * 32, "platform": {"os": "unknown"}},
                {"digest": platform, "platform": {"os": "linux"}},
            ]
        }
        assert (
            ImageRegistries._image_source(BASE, index) == "https://github.com/org/app"
        )

    def test_an_image_that_states_no_source_has_none(self) -> None:
        assert (
            ImageRegistries._image_source(BASE, {"config": {"digest": "not a digest"}})
            is None
        )

    def test_a_config_blob_that_is_not_its_digest_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = b'{"config": {}}'
        Registry(monkeypatch, {f"{BASE}/blobs/{Kit.digest_of(config)}": b"other"})
        with pytest.raises(RegistryError, match=r"bytes do not match its digest"):
            ImageRegistries._image_source(
                BASE, {"config": {"digest": Kit.digest_of(config)}}
            )
