"""The Bazel and CocoaPods planners at their edges: a lock that is not JSON, names no registry files or pins a hash that is no
sha256, source files that are unreadable or name members that leave their folder, module extensions, and pods the lock does not
place, that come from another spec repository, or whose podspec names no source Cordon can hold to a hash."""

from __future__ import annotations

import base64
import hashlib
import json
import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources
from cordon_scanner.sources.install.managers.bazel import BazelPlanner
from cordon_scanner.sources.install.managers.cocoapods import CocoaPodsPlanner
from cordon_scanner.sources.install.plan import InstallRefused

SHA = "ab" * 32
SRI = "sha256-" + base64.b64encode(bytes(range(32))).decode()
REGISTRY = "https://bcr.example/modules"


class Fetched:
    @staticmethod
    def nothing(url: str) -> bytes:
        return b""


nothing = Fetched.nothing


class TestBazelLocks:
    def test_a_lock_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"is not JSON Cordon can read"):
            BazelPlanner.files("{nope", nothing)

    def test_a_lock_with_no_registry_files_names_nothing_to_check(self) -> None:
        with pytest.raises(InstallRefused, match=r"names no registry files"):
            BazelPlanner.files("{}", nothing)

    def test_urls_that_are_not_module_files_are_passed_over(self) -> None:
        text = json.dumps(
            {"registryFileHashes": {"https://x.example/other": SHA, f"{REGISTRY}/a/1/x": SHA}}
        )
        assert BazelPlanner.files(text, nothing) == []

    def test_a_hash_that_is_not_a_sha256_is_refused(self) -> None:
        text = json.dumps({"registryFileHashes": {f"{REGISTRY}/a/1.0/MODULE.bazel": "short"}})
        with pytest.raises(
            InstallRefused, match=r"the lock's hash for MODULE.bazel is not a sha256"
        ):
            BazelPlanner.files(text, nothing)

    def test_a_module_file_is_held_to_its_hash(self) -> None:
        text = json.dumps({"registryFileHashes": {f"{REGISTRY}/a/1.0/MODULE.bazel": SHA}})
        [found] = BazelPlanner.files(text, nothing)
        assert (found.name, found.algorithm) == ("a", "sha256")

    def test_a_project_with_a_lock_is_planned_from_it(self, tmp_path: Path) -> None:
        (tmp_path / "MODULE.bazel").write_text("", encoding="utf-8")
        (tmp_path / "MODULE.bazel.lock").write_text(
            json.dumps({"registryFileHashes": {f"{REGISTRY}/a/1.0/MODULE.bazel": SHA}}),
            encoding="utf-8",
        )
        assert [f.name for f in BazelPlanner.plan(tmp_path, nothing).files] == ["a"]


class TestBazelSources:
    @staticmethod
    def pinned(document: Any) -> tuple[bytes, str]:
        data = document if isinstance(document, bytes) else json.dumps(document).encode()
        return data, hashlib.sha256(data).hexdigest()

    def test_a_source_file_that_is_not_json_is_refused(self) -> None:
        data, pin = self.pinned(b"not json")
        with pytest.raises(InstallRefused, match=r"a source.json Cordon cannot read"):
            BazelPlanner.source(REGISTRY, "a", "1", "u", pin, lambda url: data)

    def test_a_patch_whose_name_leaves_its_folder_is_refused(self) -> None:
        data, pin = self.pinned(
            {"url": "https://x.example/a.tgz", "integrity": SRI, "patches": {"../x": SRI}}
        )
        with pytest.raises(InstallRefused, match=r"a patches name Cordon cannot read"):
            BazelPlanner.source(REGISTRY, "a", "1", "u", pin, lambda url: data)

    def test_patches_are_held_to_their_integrity(self) -> None:
        document = {
            "url": "https://x.example/a.tgz",
            "integrity": SRI,
            "patches": {"fix.patch": SRI},
        }
        data, pin = self.pinned(document)
        found = BazelPlanner.source(REGISTRY, "a", "1", "u", pin, lambda url: data)
        assert [f.url for f in found][-1].endswith("/patches/fix.patch")

    def test_an_integrity_that_is_not_one_is_refused_with_the_address(self) -> None:
        with pytest.raises(InstallRefused, match=r"has no integrity in the registry's source.json"):
            BazelPlanner.integrity("a", "1", "https://x.example/a.tgz", "md5-aa")


class TestBazelExtensions:
    def test_no_extensions_download_nothing(self) -> None:
        assert BazelPlanner.generated(None) == []

    def test_a_repository_that_is_neither_http_nor_git_is_passed_over(self) -> None:
        extensions = {"e": {"u": {"generatedRepoSpecs": {"r": {"repoRuleId": "local.bzl%x"}}}}}
        assert BazelPlanner.generated(extensions) == []

    def test_a_git_repository_is_refused_for_having_no_bytes_to_pin(self) -> None:
        spec = {"repoRuleId": "@@x//:git.bzl%git_repository"}
        with pytest.raises(InstallRefused, match=r"is fetched from git"):
            BazelPlanner.generated({"e": {"u": {"generatedRepoSpecs": {"r": spec}}}})

    def test_a_download_with_a_sha256_is_held_to_it(self) -> None:
        attributes = {"urls": ["https://x.example/f.tgz"], "sha256": SHA}
        found = BazelPlanner.download("r", attributes)
        assert (found.algorithm, found.digest) == ("sha256", bytes.fromhex(SHA))

    def test_a_download_with_no_hash_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"no integrity or sha256 in the lock"):
            BazelPlanner.download("r", {"url": "https://x.example/f.tgz"})


class TestPodfileLocks:
    LOCK = (
        "PODS:\n  - AFNetworking (4.0.1)\n\nSPEC REPOS:\n  trunk:\n    - AFNetworking\n\n"
        f"SPEC CHECKSUMS:\n  AFNetworking: {'c' * 40}\n"
    )

    def test_an_update_is_refused_in_words(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"`pod update` chooses pod versions"):
            CocoaPodsPlanner.plan(["update"], tmp_path, nothing)

    def test_no_lock_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no Podfile.lock here"):
            CocoaPodsPlanner.plan(["install"], tmp_path, nothing)

    def test_a_pod_from_another_spec_repository_is_refused(self, tmp_path: Path) -> None:
        text = "PODS:\n  - A (1.0)\n\nSPEC REPOS:\n  https://other.example/specs.git:\n    - A\n"
        (tmp_path / "Podfile.lock").write_text(text, encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"from the spec repository https://other"):
            CocoaPodsPlanner.plan(["install"], tmp_path, nothing)

    def test_a_pod_the_lock_does_not_place_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "Podfile.lock").write_text("PODS:\n  - Lost (1.0)\n", encoding="utf-8")
        with pytest.raises(
            InstallRefused, match=r"the lock does not say where this pod comes from"
        ):
            CocoaPodsPlanner.plan(["install"], tmp_path, nothing)

    def test_a_trunk_pod_with_no_checksum_is_refused(self, tmp_path: Path) -> None:
        text = "PODS:\n  - A (1.0)\n\nSPEC REPOS:\n  trunk:\n    - A\n"
        (tmp_path / "Podfile.lock").write_text(text, encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"has no podspec checksum"):
            CocoaPodsPlanner.plan(["install"], tmp_path, nothing)

    def test_a_pod_by_path_inside_the_project_is_local_code_and_one_missing_is_nothing(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Local").mkdir()
        plan = types.SimpleNamespace(files=[], local=[])
        CocoaPodsPlanner.external(plan, "L", {"path": "Local"}, {}, tmp_path)  # type: ignore[arg-type]
        CocoaPodsPlanner.external(plan, "M", {"path": "Missing"}, {}, tmp_path)  # type: ignore[arg-type]
        assert plan.local == [(tmp_path / "Local").resolve()]

    def test_a_pod_by_path_outside_the_project_is_refused(self, tmp_path: Path) -> None:
        plan = types.SimpleNamespace(files=[], local=[])
        with pytest.raises(InstallRefused, match=r"is a :path pod outside this project"):
            CocoaPodsPlanner.external(plan, "L", {"path": "../out"}, {}, tmp_path)  # type: ignore[arg-type]


class TestPodspecs:
    @staticmethod
    def served(spec: Any) -> tuple[bytes, str]:
        data = spec if isinstance(spec, bytes) else json.dumps(spec).encode()
        return data, hashlib.sha1(data, usedforsecurity=False).hexdigest()

    def test_a_podspec_that_is_not_the_one_the_lock_pins_is_refused(self) -> None:
        with pytest.raises(
            InstallRefused, match=r"is not the one Podfile.lock's SPEC CHECKSUMS pins"
        ):
            CocoaPodsPlanner.trunk("A", "1.0", "d" * 40, lambda url: b"{}")

    def test_a_podspec_that_is_not_json_is_refused(self) -> None:
        data, checksum = self.served(b"not json")
        with pytest.raises(InstallRefused, match=r"a podspec Cordon cannot read"):
            CocoaPodsPlanner.trunk("A", "1.0", checksum, lambda url: data)

    def test_a_podspec_with_no_source_to_hold_a_download_to_is_refused(self) -> None:
        data, checksum = self.served({"source": {}})
        with pytest.raises(InstallRefused, match=r"names no source Cordon can fetch and check"):
            CocoaPodsPlanner.trunk("A", "1.0", checksum, lambda url: data)

    def test_a_source_checked_by_something_cordon_does_not_hold_downloads_to_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = types.SimpleNamespace(digests=[("md5", "aa" * 16)], url="https://x.example/a.zip")
        stand_in = types.SimpleNamespace(locate=lambda name, version, docs: found)
        monkeypatch.setattr(ArchiveSources, "of", staticmethod(lambda ecosystem: stand_in))
        data, checksum = self.served({"source": {"http": "https://x.example/a.zip"}})
        with pytest.raises(InstallRefused, match=r"is checked by md5"):
            CocoaPodsPlanner.trunk("A", "1.0", checksum, lambda url: data)

    def test_a_source_checked_by_a_digest_cordon_holds_downloads_to_is_listed_with_its_podspec(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = types.SimpleNamespace(digests=[("sha256", SHA)], url="https://x.example/a.zip")
        stand_in = types.SimpleNamespace(locate=lambda name, version, docs: found)
        monkeypatch.setattr(ArchiveSources, "of", staticmethod(lambda ecosystem: stand_in))
        data, checksum = self.served({"source": {"http": "https://x.example/a.zip"}})
        files = CocoaPodsPlanner.trunk("A", "1.0", checksum, lambda url: data)
        assert [f.name for f in files] == ["A.podspec", "A"]


class TestPodfileText:
    def test_options_only_leave_the_command_as_typed(self) -> None:
        assert CocoaPodsPlanner.arguments(["--verbose"]) == ["--verbose"]
        assert CocoaPodsPlanner.arguments(["install"]) == ["install", "--deployment"]

    def test_text_before_any_section_belongs_to_none(self) -> None:
        assert CocoaPodsPlanner.sections("  stray\nPODS:\n  - A (1)\n") == {"PODS": ["  - A (1)"]}

    def test_lines_before_the_first_entry_of_a_block_belong_to_none(self) -> None:
        assert CocoaPodsPlanner.blocks(["    stray", "  A:", "    - x"]) == {"A": ["    - x"]}
