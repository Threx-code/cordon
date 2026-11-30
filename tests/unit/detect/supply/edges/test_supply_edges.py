"""The supply detectors on the inputs they rarely get: units that are not files, readers that fail, notes with no date, digests with no hex (`detect/supply`)."""

from __future__ import annotations

import ast
import dataclasses
import types
from typing import Any

import pytest

from cordon_scanner.detect.base import FileUnit, GraphUnit
from cordon_scanner.detect.supply.attestation import AttestationDetector
from cordon_scanner.detect.supply.campaign_sibling import CampaignSiblingDetector
from cordon_scanner.detect.supply.composer_plugins import ComposerPluginHooks
from cordon_scanner.detect.supply.dependency import DependencyDetector
from cordon_scanner.detect.supply.lockfile import CONFLICT_RULE, LockfileDetector
from cordon_scanner.detect.supply.obfuscated_hook import ObfuscatedHookDetector
from cordon_scanner.detect.supply.package_policy import PackagePatterns, PackagePolicyDetector
from cordon_scanner.detect.supply.provenance import ProvenanceDetector
from cordon_scanner.detect.supply.reachability import GoUsage, ImportReachability, Reachability
from cordon_scanner.detect.supply.recipe_digests import RecipeDigestDetector, RecipeDigests
from cordon_scanner.detect.supply.registries.evidence import RegistryEvidence
from cordon_scanner.detect.supply.registries.notices import RegistryNotices
from cordon_scanner.detect.supply.release_diff import Profile, ReleaseDiff
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.models import Severity
from cordon_scanner.intel.registry import HomebrewProvenance


class TestUnitsThatAreNotFiles:
    @pytest.mark.parametrize(
        "detector",
        [
            AttestationDetector,
            CampaignSiblingDetector,
            LockfileDetector,
            ObfuscatedHookDetector,
            RecipeDigestDetector,
        ],
    )
    def test_a_detector_that_reads_files_reads_nothing_from_another_unit(
        self, detector: Any
    ) -> None:
        assert list(detector().inspect(object(), None)) == []


class TestCampaignSiblingsOnOddManifests:
    def test_a_manifest_cut_short_is_not_compared(self) -> None:
        content = types.SimpleNamespace(path="a.tgz!package/package.json", truncated=True, raw=b"")
        unit = types.SimpleNamespace(content=content)
        assert CampaignSiblingDetector.siblings_of(unit, None) is None  # type: ignore[arg-type]

    def test_a_manifest_the_adapter_cannot_read_names_no_package(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class Refusing:
            @staticmethod
            def parse_manifest(content: Any) -> Any:
                raise ValueError("unreadable")

        monkeypatch.setattr(EcosystemRegistry, "get", staticmethod(lambda ecosystem: Refusing()))
        assert CampaignSiblingDetector.identity("cargo", None) == ("", "")


class TestRecipeDigestsOnOddFiles:
    @staticmethod
    def unit(path: str, raw: bytes = b"x = 1\n") -> FileUnit:
        return FileUnit(content=FileContent.from_bytes(path, raw))

    def test_a_bundle_that_was_not_read_whole_is_not_matched(self) -> None:
        unit = self.unit("a.mcpb")
        content = dataclasses.replace(unit.content, size=len(unit.content.raw) + 1)
        assert list(RecipeDigestDetector().inspect(FileUnit(content=content), None)) == []  # type: ignore[arg-type]

    def test_an_index_that_cannot_be_read_matches_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(ecosystem: str) -> Any:
            raise OSError("gone")

        monkeypatch.setattr(RecipeDigests, "load", staticmethod(refuse))
        assert list(RecipeDigestDetector().inspect(self.unit("Formula/x.rb"), None)) == []  # type: ignore[arg-type]


class TestProvenanceOnTheEdges:
    def test_the_pass_stops_and_says_so_when_the_scan_runs_out_of_time(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.supply.registries.detector import RegistryDetector

        dependency = types.SimpleNamespace(ecosystem="npm", local=False, version="1.0.0")
        monkeypatch.setattr(RegistryDetector, "_order", staticmethod(lambda deps: list(deps)))
        monkeypatch.setattr(ProvenanceDetector, "_not_checked", lambda self, *a: "NOT-CHECKED")
        unit = GraphUnit.__new__(GraphUnit)
        object.__setattr__(unit, "dependencies", [dependency, dependency])
        ctx = types.SimpleNamespace(offline=False, out_of_time=lambda: True)
        assert ProvenanceDetector().inspect(unit, ctx) == ["NOT-CHECKED"]  # type: ignore[arg-type]

    @pytest.mark.parametrize(("outcome", "found"), [("verified", 0), ("absent", 0), ("invalid", 1)])
    def test_each_bottle_outcome_is_recorded(
        self, monkeypatch: pytest.MonkeyPatch, outcome: str, found: int
    ) -> None:
        check = types.SimpleNamespace(outcome=outcome, version="1", detail="d")
        monkeypatch.setattr(HomebrewProvenance, "check", staticmethod(lambda name, version: check))
        monkeypatch.setattr(ProvenanceDetector, "_finding", lambda self, *a, **k: "FINDING")
        recorded: list[tuple[Any, ...]] = []
        ctx = types.SimpleNamespace(
            checks=types.SimpleNamespace(record=lambda *a: recorded.append(a))
        )
        dependency = types.SimpleNamespace(name="wget", version="1", purl="pkg:brew/wget")
        out = list(ProvenanceDetector()._verify_homebrew(dependency, ctx))  # type: ignore[arg-type]
        assert len(out) == found
        assert recorded == [("pkg:brew/wget", "provenance", outcome)]

    def test_a_github_repository_whose_path_cannot_be_split_keeps_the_lowercased_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            ProvenanceDetector, "_github_owner_repo", staticmethod(lambda text: None)
        )
        found = ProvenanceDetector._source_identity("https://github.com/Foo/Bar")
        assert found == ("github.com", "foo", "bar")


class TestReachabilityOnOddCode:
    def test_an_import_under_type_checking_is_type_only(self) -> None:
        source = (
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from yaml import Loader\n"
        )
        usage: dict[str, Any] = {}
        ImportReachability._python_usage(ast.parse(source), usage, set())
        assert usage["yaml"].type_only_import is True

    def test_an_attribute_of_a_call_is_not_a_dotted_name(self) -> None:
        tree = ast.parse("import os\nx = os.getcwd().upper()\n")
        usage: dict[str, Any] = {}
        ImportReachability._python_usage(tree, usage, {"os"})
        assert ImportReachability._dotted(tree.body[1].value.func) is None  # type: ignore[attr-defined]

    def test_an_exported_function_is_not_unreached(self) -> None:
        text = "function helper() { return 1 }\nmodule.exports = { helper }\n"
        assert ImportReachability._js_unreached_spans(text, {"helper": 1}) == []

    def test_a_function_header_with_no_body_is_skipped(self) -> None:
        assert ImportReachability._js_unreached_spans("function lonely()\n", {}) == []

    def test_vendored_and_test_go_files_are_not_read(self) -> None:
        units = [
            FileUnit(content=FileContent.from_bytes("a/vendor/m/x.go", b"package x\n")),
            FileUnit(content=FileContent.from_bytes("a/x_test.go", b"package x\n")),
        ]
        assert GoUsage.of(units).files == []

    def test_an_import_line_that_is_not_one_is_skipped(self) -> None:
        assert GoUsage._imports("import (\n\t!!!\n)\n") == {}

    def test_an_entry_with_no_symbol_names_nothing_to_find(self) -> None:
        verdict, symbols = GoUsage.of([]).verdict(["only/a/path"])
        assert isinstance(verdict, Reachability)
        assert symbols == []

    def test_a_blank_import_and_a_dot_import_are_read_apart(self) -> None:
        usage = GoUsage.of([])
        usage.files.append(({"example.com/m": "_"}, "x"))
        usage.files.append(({"example.com/m": "."}, "Run()"))
        verdict, _ = usage.verdict(["example.com/m:Run"])
        assert isinstance(verdict, Reachability)


class TestReleaseDiffOnObfuscationAndBinaries:
    def test_new_obfuscation_and_a_new_binary_are_each_a_change(self) -> None:
        changes = ReleaseDiff.compare(
            Profile(obfuscated=frozenset({"a.js"}), binaries=frozenset({"b.node"})),
            Profile(),
            previous="1.0.0",
        )
        assert len(changes) == 2

    def test_an_obfuscation_finding_is_part_of_the_profile(self) -> None:
        finding = types.SimpleNamespace(
            location=types.SimpleNamespace(path="a.tgz!package/a.js"),
            attack_category=None,
            rule_id="SUSPECT.OBFUSCATION.001",
            category=None,
            capabilities=(),
        )
        profile = Profile.of(types.SimpleNamespace(findings=[finding]))  # type: ignore[arg-type]
        assert profile.obfuscated == frozenset({"package/a.js"})


class TestRegistryHelpersOnBadInput:
    @pytest.mark.parametrize("url", ["https:///owner/repo", "github.com/owner/.git"])
    def test_a_repository_with_no_host_or_no_name_has_no_identity(self, url: str) -> None:
        assert RegistryEvidence.repository_identity(url) is None

    def test_a_blank_digest_is_none(self) -> None:
        assert RegistryEvidence._canonical_digest("   ") is None

    def test_a_digest_that_is_not_hex_is_none(self) -> None:
        assert RegistryEvidence._as_hex("z" * 64, 64, "sha256") is None

    def test_a_date_with_no_zone_is_read_as_utc(self) -> None:
        assert RegistryNotices.older_than("2000-01-01T00:00:00", 5) is True


class TestNameCheckingOnOddNames:
    def test_a_name_far_in_length_is_over_the_limit(self) -> None:
        assert DependencyDetector._damerau_levenshtein("a", "abcdef", 2) == 3

    def test_the_same_name_is_not_a_slip_of_itself(self) -> None:
        assert DependencyDetector._slip_kind("lodash", "lodash") is None

    def test_a_letter_beside_the_intended_one_on_the_keyboard_is_an_adjacent_key(self) -> None:
        assert DependencyDetector._slip_kind("lodasg", "lodash") == "adjacent-key"

    def test_an_ascii_name_folds_to_itself(self) -> None:
        assert DependencyDetector.fold_confusables("lodash") == "lodash"

    def test_a_record_of_an_ecosystem_nobody_reads_is_left_out(self) -> None:
        record = types.SimpleNamespace(
            installed=False, ecosystem="no-such-ecosystem", name="x", resolved_from=None
        )
        assert DependencyDetector().not_installed([record], None) == []  # type: ignore[list-item,arg-type]

    def test_popular_names_of_an_ecosystem_with_no_adapter_are_kept_as_they_are(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.intel.registry import PopularPackageNames

        monkeypatch.setattr(PopularPackageNames, "popular", staticmethod(lambda ecosystem: ["Abc"]))
        monkeypatch.setattr(DependencyDetector, "_NORMALISED_CACHE", {})
        assert DependencyDetector._popular_normalised("no-such-ecosystem") == frozenset({"Abc"})

    def test_a_name_with_a_cyrillic_letter_is_the_popular_name_it_imitates(self) -> None:
        assert DependencyDetector._typosquat_target("npm", "\u0430xios") == "axios"


class TestLockfilesOnOddAnswers:
    def test_a_host_written_scp_style_is_read(self) -> None:
        assert LockfileDetector._code_host("git@github.com:owner/repo") == "github.com"

    def test_a_string_with_no_host_has_none(self) -> None:
        assert LockfileDetector._code_host("plain") == ""

    def test_a_source_with_no_scheme_is_named_by_its_start(self) -> None:
        assert LockfileDetector._host_of("plain") == "plain"

    def test_a_lockfile_of_an_ecosystem_with_no_adapter_is_left_alone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            EcosystemRegistry, "lockfile_ecosystem", staticmethod(lambda path: "none")
        )
        monkeypatch.setattr(EcosystemRegistry, "get", staticmethod(lambda ecosystem: None))
        unit = FileUnit(content=FileContent.from_bytes("x.lock", b""))
        assert list(LockfileDetector().inspect(unit, None)) == []  # type: ignore[arg-type]

    def test_a_file_the_ecosystem_calls_unsupported_is_silent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ecosystem = types.SimpleNamespace(
            parse_lockfile=lambda content: types.SimpleNamespace(
                parse_error="an unsupported format", entries=[]
            )
        )
        monkeypatch.setattr(
            EcosystemRegistry, "lockfile_ecosystem", staticmethod(lambda path: "none")
        )
        monkeypatch.setattr(EcosystemRegistry, "get", staticmethod(lambda name: ecosystem))
        unit = FileUnit(content=FileContent.from_bytes("x.lock", b""))
        assert list(LockfileDetector().inspect(unit, None)) == []  # type: ignore[arg-type]

    def test_one_version_with_two_digests_of_one_algorithm_is_a_conflict(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def entry(digest: str) -> Any:
            return types.SimpleNamespace(
                name="a", version="1", integrity=digest, local=False, platform=()
            )

        graph = types.SimpleNamespace(entries=[entry("sha512-AAAA"), entry("sha512-BBBB")])
        ecosystem = types.SimpleNamespace(normalize_name=lambda name: name)
        monkeypatch.setattr(LockfileDetector, "_finding", lambda self, **k: k["rule_id"])
        found = list(LockfileDetector()._tamper_findings(graph, ecosystem, None, None))  # type: ignore[arg-type]
        assert found == [CONFLICT_RULE]


class TestPoliciesOnOddPatterns:
    @staticmethod
    def dependency(**fields: Any) -> Any:
        values: dict[str, Any] = {
            "ecosystem": "npm",
            "name": "lodash",
            "version": "4.17.21",
            "purl": "pkg:npm/lodash@4.17.21",
            "local": False,
            "license": None,
        }
        return types.SimpleNamespace(**(values | fields))

    def test_a_blank_pattern_matches_nothing(self) -> None:
        assert PackagePatterns.matches(self.dependency(), "  ") is False

    def test_a_purl_pattern_matches_the_purl_with_or_without_the_version(self) -> None:
        assert PackagePatterns.matches(self.dependency(), "pkg:npm/lodash") is True

    def test_a_pattern_with_no_ecosystem_matches_any(self) -> None:
        assert PackagePatterns.matches(self.dependency(), "lodash") is True

    def test_a_pattern_for_another_ecosystem_does_not_match(self) -> None:
        assert PackagePatterns.matches(self.dependency(), "pypi:lodash") is False

    def test_a_unit_that_is_not_a_dependency_graph_is_not_judged(self) -> None:
        ctx = types.SimpleNamespace(config=types.SimpleNamespace(policy=None))
        unit = types.SimpleNamespace(dependencies=[self.dependency()])
        assert list(PackagePolicyDetector().inspect(unit, ctx)) == []  # type: ignore[arg-type]

    def test_a_local_dependency_is_not_judged(self) -> None:
        policy = types.SimpleNamespace(package_allow=(), package_deny=())
        ctx = types.SimpleNamespace(config=types.SimpleNamespace(policy=policy))
        unit = GraphUnit.__new__(GraphUnit)
        object.__setattr__(unit, "dependencies", [self.dependency(local=True)])
        assert list(PackagePolicyDetector().inspect(unit, ctx)) == []  # type: ignore[arg-type]

    def test_unknown_in_the_deny_list_makes_an_unknown_licence_high(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = types.SimpleNamespace(
            license_unknown="allow", license_allow=(), license_deny=("unknown",)
        )
        ctx = types.SimpleNamespace(config=types.SimpleNamespace(policy=policy))
        monkeypatch.setattr(
            PackagePolicyDetector, "_finding", lambda self, rule, severity, *a: severity
        )
        found = list(PackagePolicyDetector()._licences(self.dependency(), ctx))  # type: ignore[arg-type]
        assert found == [Severity.HIGH]


class TestAComposerPluginClassMapWithAnOddDirectory:
    def test_a_directory_that_is_not_a_string_is_skipped(self) -> None:
        document = {
            "extra": {"class": "Acme\\Plugin"},
            "autoload": {"psr-4": {"Acme\\": [1, "src/"]}},
        }
        assert ComposerPluginHooks.candidates(document, "") == ["src/Plugin.php"]


class TestTheLastOddCases:
    def test_a_pattern_naming_another_package_does_not_match(self) -> None:
        dependency = types.SimpleNamespace(ecosystem="npm", name="lodash", version="1", purl="")
        assert PackagePatterns.matches(dependency, "npm:other") is False

    def test_a_pattern_naming_another_version_does_not_match(self) -> None:
        dependency = types.SimpleNamespace(ecosystem="npm", name="lodash", version="1", purl="")
        assert PackagePatterns.matches(dependency, "npm:lodash@2") is False

    def test_a_binary_finding_is_part_of_the_profile(self) -> None:
        finding = types.SimpleNamespace(
            location=types.SimpleNamespace(path="a.tgz!package/a.node"),
            attack_category=None,
            rule_id="POLICY.BINARY.001",
            category=None,
            capabilities=(),
        )
        profile = Profile.of(types.SimpleNamespace(findings=[finding]))  # type: ignore[arg-type]
        assert profile.binaries == frozenset({"package/a.node"})


class TestEntryPointsThatDoNotParse:
    def test_a_setup_cfg_that_does_not_parse_declares_no_plugins(self) -> None:
        from cordon_scanner.engine.entries import PythonScripts

        assert PythonScripts._plugins("setup.cfg", "[options.entry_points\nx = y\n") == []

    def test_an_entry_points_txt_declares_the_targets_of_every_group(self) -> None:
        from cordon_scanner.engine.entries import PythonScripts

        text = "[console_scripts]\nx = a:b\n[other]\ny = c:d\n"
        assert PythonScripts._plugins("entry_points.txt", text) == ["a:b", "c:d"]

    def test_a_file_that_is_not_a_plugin_manifest_declares_none(self) -> None:
        from cordon_scanner.engine.entries import PythonScripts

        assert PythonScripts._plugins("README.md", "[options.entry_points]\nx = a:b\n") == []


class TestARecipeAtTheRootOfAnArchive:
    def test_each_recipe_is_found_after_the_bang_as_after_a_slash(self) -> None:
        assert RecipeDigests.ecosystem_of("tap.tgz!Formula/a.rb") == "homebrew"
        assert RecipeDigests.ecosystem_of("pkg.tgz!conanfile.py") == "conan"
        assert RecipeDigests.ecosystem_of("reg.zip!ports/zlib/vcpkg.json") == "vcpkg"
        assert RecipeDigests.ecosystem_of("pkg.tgz!notconanfile.py") is None
