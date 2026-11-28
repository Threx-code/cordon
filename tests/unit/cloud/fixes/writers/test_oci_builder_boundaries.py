"""The OCI reading of a repository: what is asked of the registry and with what, which tags are listed, and what each kind of
failure is refused with."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.infra.oci import OciBuilder
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.image_registries import ImageRegistries
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.intel.registries.registry_client import (
    PackageNotFound,
    RegistryError,
)

REGISTRY = PrivateRegistry("https://registry.acme.example", "ACME_TOKEN")


class Registry:
    """The registry's answers by address, and what it was asked."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]
    ) -> None:
        self.answers, self.asked = answers, []
        monkeypatch.setenv("ACME_TOKEN", "t")
        monkeypatch.setattr(
            PrivateRegistries,
            "_oci_authorization",
            staticmethod(lambda *a: "Bearer granted"),
        )
        monkeypatch.setattr(PrivateRegistries, "get", staticmethod(self.get))

    def get(self, registry: Any, url: str, credential: str, **keywords: Any) -> bytes:
        self.asked.append((url, keywords.get("accept"), keywords.get("authorization")))
        answer = self.answers.get(url)
        if isinstance(answer, Exception):
            raise answer
        if answer is None:
            raise PackageNotFound("none")
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()


class TestTheRepository:
    @pytest.mark.parametrize(
        "name", ["", "Team/App", "a//b", "a/b/", "-a", "a b", "a/../b", "a:b"]
    )
    def test_a_name_that_is_not_a_repository_is_refused_naming_it_and_the_registry(
        self, name: str
    ) -> None:
        with pytest.raises(
            BuildRefused, match=r"is not a repository on registry\.acme\.example"
        ) as raised:
            OciBuilder(REGISTRY).repository_url(name)
        assert repr(name) in str(raised.value)

    @pytest.mark.parametrize("name", ["app", "team/app", "a.b/c_d/e-f", "a__b", "a--b"])
    def test_a_repository_name_is_put_under_the_v2_path(self, name: str) -> None:
        assert (
            OciBuilder(REGISTRY).repository_url(name)
            == f"https://registry.acme.example/v2/{name}"
        )


class TestTheCredential:
    def test_a_credential_that_is_not_set_is_refused_naming_the_variable_and_not_asked_with(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = Registry(monkeypatch, {})
        monkeypatch.delenv("ACME_TOKEN")
        with pytest.raises(
            BuildRefused,
            match=r"ACME_TOKEN is not set, so registry\.acme\.example was not asked",
        ):
            OciBuilder(REGISTRY).tags("team/app")
        assert registry.asked == []

    def test_a_registry_that_refuses_to_grant_a_token_is_refused_with_its_reason(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Registry(monkeypatch, {})

        def refuse(*args: Any) -> str:
            raise RegistryError("no token for you")

        monkeypatch.setattr(
            PrivateRegistries, "_oci_authorization", staticmethod(refuse)
        )
        with pytest.raises(BuildRefused, match="no token for you"):
            OciBuilder(REGISTRY).tags("team/app")


class TestTags:
    URL = "https://registry.acme.example/v2/team/app/tags/list"

    def test_the_list_is_asked_for_as_json_with_the_granted_authorization(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = Registry(monkeypatch, {self.URL: {"tags": ["1.0"]}})
        assert OciBuilder(REGISTRY).tags("team/app") == ["1.0"]
        assert registry.asked == [(self.URL, "application/json", "Bearer granted")]

    def test_only_tags_that_are_text_and_well_formed_are_kept(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tags = ["1.0", 5, None, "-x", "a b", "t" * 128, "t" * 129, "_ok", ".no", ""]
        Registry(monkeypatch, {self.URL: {"tags": tags}})
        assert OciBuilder(REGISTRY).tags("team/app") == ["1.0", "t" * 128, "_ok"]

    @pytest.mark.parametrize("answer", [{"tags": None}, {}, {"name": "x"}])
    def test_a_repository_with_no_tags_lists_none(
        self, monkeypatch: pytest.MonkeyPatch, answer: Any
    ) -> None:
        Registry(monkeypatch, {self.URL: answer})
        assert OciBuilder(REGISTRY).tags("team/app") == []

    @pytest.mark.parametrize("answer", [b"not json", b"[1, 2]", b"null", b"3"])
    def test_an_answer_that_is_not_a_tag_list_is_refused_naming_the_registry(
        self, monkeypatch: pytest.MonkeyPatch, answer: bytes
    ) -> None:
        Registry(monkeypatch, {self.URL: answer})
        with pytest.raises(
            BuildRefused,
            match=r"registry\.acme\.example answered with something that is not a tag list",
        ):
            OciBuilder(REGISTRY).tags("team/app")

    def test_a_repository_or_tag_the_registry_does_not_hold_and_any_other_failure_are_refused_each_with_its_own_reason(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Registry(monkeypatch, {})
        with pytest.raises(
            BuildRefused,
            match=r"registry\.acme\.example does not hold this repository or tag",
        ):
            OciBuilder(REGISTRY).tags("team/app")
        Registry(monkeypatch, {self.URL: RegistryError("the registry is down")})
        with pytest.raises(BuildRefused, match="the registry is down"):
            OciBuilder(REGISTRY).tags("team/app")


class TestDigest:
    URL = "https://registry.acme.example/v2/team/app/manifests/1.0"

    def test_the_digest_is_the_sha256_of_the_manifest_bytes_asked_for_in_every_manifest_type(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        manifest = b'{"schemaVersion": 2}'
        registry = Registry(monkeypatch, {self.URL: manifest})
        assert (
            OciBuilder(REGISTRY).digest("team/app", "1.0")
            == "sha256:" + hashlib.sha256(manifest).hexdigest()
        )
        assert registry.asked == [
            (self.URL, ImageRegistries.MANIFEST_TYPES, "Bearer granted")
        ]

    @pytest.mark.parametrize("tag", ["", "-x", "a/b", "a b", "t" * 129, "a:b"])
    def test_a_tag_that_is_not_one_is_refused_before_the_registry_is_asked(
        self, monkeypatch: pytest.MonkeyPatch, tag: str
    ) -> None:
        registry = Registry(monkeypatch, {})
        with pytest.raises(BuildRefused, match="not a tag"):
            OciBuilder(REGISTRY).digest("team/app", tag)
        assert registry.asked == []
