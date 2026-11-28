"""How a dependency's source is judged, how the check log travels, and what a fetched policy must be."""

from __future__ import annotations

import hashlib
import pickle
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.foundation import dependencies as dependencies_module
from cordon_scanner.foundation import distribution as distribution_module
from cordon_scanner.foundation.dependencies import (
    CheckLog,
    DependencyResolution,
    DependencySource,
    EcosystemFactsProvider,
)
from cordon_scanner.foundation.distribution import MAX_POLICY_BYTES, PolicyDistribution
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.results import Dependency


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def dependency(**kw: Any) -> Dependency:
        fields: dict[str, Any] = {
            "purl": "pkg:npm/a@1",
            "ecosystem": "npm",
            "name": "a",
        }
        fields.update(kw)
        return Dependency(**fields)


class TestSanitisedUrl:
    @pytest.mark.parametrize("empty", [None, ""])
    def test_nothing_gives_nothing(self, empty: str | None) -> None:
        assert DependencySource.sanitise(empty) is None

    def test_a_token_in_the_query_and_the_user_part_are_removed_but_the_fragment_stays(
        self,
    ) -> None:
        got = DependencySource.sanitise("https://user:tok@host.test/p.tgz?token=abc#sha256=ff")
        assert got == "https://host.test/p.tgz#sha256=ff"


class TestSourceKind:
    @pytest.mark.parametrize(
        "url",
        [
            "https://github.com/o/r/archive/main.tar.gz",
            "https://www.github.com/o/r/archive/refs/tags/v1.zip",
            "https://gitlab.example/g/p/-/archive/main/p-main.tar.gz",
        ],
    )
    def test_a_forge_archive_of_a_branch_is_a_git_dependency(self, url: str) -> None:
        assert DependencySource._kind("npm", url) == "git"


class TestResolutionStatus:
    def test_a_git_dependency_with_no_commit_ref_or_version_says_so(self) -> None:
        got = DependencyResolution.status(
            Kit.dependency(resolved_from="git+https://github.com/o/r.git")
        )
        assert got == ("unresolved", "a git dependency with no recorded commit")

    def test_a_git_branch_is_named_as_movable(self) -> None:
        got = DependencyResolution.status(
            Kit.dependency(resolved_from="git+https://github.com/o/r.git#main")
        )
        assert got[0] == "unresolved"
        assert "'main'" in got[1]

    @pytest.mark.parametrize(
        "ecosystem",
        [
            e
            for e in EcosystemRegistry.BY_ID
            if EcosystemFactsProvider.versions().pinned_by_digest(e)
        ],
    )
    def test_an_image_with_no_tag_or_digest_is_unresolved(self, ecosystem: str) -> None:
        got = DependencyResolution.status(Kit.dependency(ecosystem=ecosystem, version=None))
        assert got == ("unresolved", "no tag or digest")

    def test_at_least_one_ecosystem_is_pinned_by_digest(self) -> None:
        assert any(
            EcosystemFactsProvider.versions().pinned_by_digest(e) for e in EcosystemRegistry.BY_ID
        )


class TestInstalledFactsProvider:
    def test_without_the_builtin_entry_point_the_install_is_called_broken(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(dependencies_module, "entry_points", lambda group: [])
        with pytest.raises(RuntimeError, match="reinstall cordon-scanner"):
            EcosystemFactsProvider.facts.__wrapped__()  # type: ignore[attr-defined]


class TestCheckLog:
    def test_results_are_counted_and_read_back_by_package_and_check(self) -> None:
        log = CheckLog()
        assert len(log) == 0
        log.record("pkg:npm/a@1", "provenance", "verified")
        assert len(log) == 1
        assert log.get("pkg:npm/a@1", "provenance") == "verified"
        assert log.get("pkg:npm/a@1", "other") is None

    def test_a_log_crosses_into_a_worker_with_its_results_and_a_working_lock(self) -> None:
        log = CheckLog()
        log.record("pkg:npm/a@1", "provenance", "verified")
        again = pickle.loads(pickle.dumps(log))  # noqa: S301 - bytes made one line above
        assert again.get("pkg:npm/a@1", "provenance") == "verified"
        again.record("pkg:npm/b@1", "provenance", "missing")
        assert len(again) == 2
        assert len(log) == 1


class FakeResponse:
    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class TestPolicyFiles:
    def test_a_policy_larger_than_a_policy_can_be_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "p.yml"
        path.write_bytes(b"x" * 20)
        monkeypatch.setattr(distribution_module, "MAX_POLICY_BYTES", 10)
        with pytest.raises(ConfigError, match="larger than a policy can be"):
            PolicyDistribution.digest_of(path)

    def test_a_published_policy_that_is_not_there_is_named(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="no published policy at"):
            PolicyDistribution.published_digest(str(tmp_path / "gone.yml"))

    def test_a_published_policy_url_with_no_digest_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="carries no #sha256= digest"):
            PolicyDistribution.published_digest("https://host.test/p.yml")

    def test_a_local_pin_with_no_digest_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="policy pin is not #sha256=<64 hex>"):
            PolicyDistribution.verify_local(f"{tmp_path / 'p.yml'}#sha256=short")

    def test_a_local_policy_that_changed_since_it_was_pinned_is_refused_with_both_digests(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "p.yml"
        path.write_text("enforce: {}\n", encoding="utf-8")
        wrong = "0" * 64
        with pytest.raises(ConfigError) as caught:
            PolicyDistribution.verify_local(f"{path}#sha256={wrong}")
        right = hashlib.sha256(path.read_bytes()).hexdigest()
        assert "does not match its pinned digest" in str(caught.value)
        assert right in str(caught.value.hint)

    def test_a_local_policy_that_matches_its_pin_is_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "p.yml"
        path.write_text("enforce: {}\n", encoding="utf-8")
        right = hashlib.sha256(path.read_bytes()).hexdigest()
        assert PolicyDistribution.verify_local(f"{path}#sha256={right}") == str(path)


class TestFetchingAPolicy:
    URL = "https://host.test/p.yml"

    def test_a_failure_to_connect_is_a_configuration_error_naming_the_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(request: object, timeout: float) -> None:
            raise urllib.error.URLError("no route")

        monkeypatch.setattr(distribution_module.urllib.request, "urlopen", refuse)
        with pytest.raises(ConfigError, match=r"could not fetch policy https://host\.test/p\.yml"):
            PolicyDistribution._fetch(self.URL)

    def test_an_answer_over_the_cap_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            distribution_module.urllib.request, "urlopen", lambda request, timeout: FakeResponse()
        )
        monkeypatch.setattr(
            distribution_module.Download,
            "read",
            staticmethod(lambda response, limit: b"x" * (MAX_POLICY_BYTES + 1)),
        )
        with pytest.raises(ConfigError, match="is larger than") as caught:
            PolicyDistribution._fetch(self.URL)
        assert "small document" in str(caught.value.hint)

    def test_an_answer_within_the_cap_is_returned_as_it_came(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            distribution_module.urllib.request, "urlopen", lambda request, timeout: FakeResponse()
        )
        monkeypatch.setattr(
            distribution_module.Download, "read", staticmethod(lambda response, limit: b"enforce:")
        )
        assert PolicyDistribution._fetch(self.URL) == b"enforce:"
