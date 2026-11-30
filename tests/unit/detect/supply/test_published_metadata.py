"""Every ecosystem's own metadata, read from the real published file (`published_metadata_captures/CAPTURES.md`).

The fixtures are files as their registries publish them: a crate's `Cargo.toml`, a Maven `.pom`, a Hex
`metadata.config`, a conda `info/index.json`, a Go `go.mod`, a Homebrew formula and the rest. A format that has no
field for a fact says so in its row, so the absence of that fact is not counted as evidence.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass

import pytest

from cordon_scanner.detect.supply.name_risk import NameRisk, PackageIdentities, PackageIdentity
from cordon_scanner.detect.supply.published_metadata import (
    OWN,
    PublishedMetadata,
    Row,
)
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from support import ROOT

UNIT = ROOT / "tests" / "unit"
FIXTURES = UNIT / "detect" / "supply" / "published_metadata_captures"
IMAGE = UNIT / "intel" / "advisories" / "upstream" / "charts_images_records.json"


@dataclass(frozen=True)
class Case:
    ecosystem: str
    fixture: str
    member: str
    name: str
    version: str
    described: bool
    source: bool


CASES = (
    Case("cargo", "serde-Cargo.toml", "serde-1.0.210/Cargo.toml", "serde", "1.0.210", True, True),
    Case(
        "composer",
        "monolog-3.9.0-composer.json",
        "composer.json",
        "monolog/monolog",
        "",
        True,
        True,
    ),
    Case(
        "gomod",
        "google-uuid-v1.6.0.mod",
        "github.com/google/uuid@v1.6.0/go.mod",
        "github.com/google/uuid",
        "",
        False,
        False,
    ),
    Case(
        "maven",
        "gson-2.11.0.pom",
        "gson-2.11.0.pom",
        "com.google.code.gson:gson",
        "2.11.0",
        True,
        False,
    ),
    Case(
        "gradle",
        "kotlin-jvm-gradle-plugin-2.0.21.pom",
        "org.jetbrains.kotlin.jvm.gradle.plugin-2.0.21.pom",
        "org.jetbrains.kotlin.jvm:org.jetbrains.kotlin.jvm.gradle.plugin",
        "2.0.21",
        False,
        False,
    ),
    Case("hex", "jason-1.4.4-metadata.config", "metadata.config", "jason", "1.4.4", True, True),
    Case("pub", "http-1.2.2-pubspec.yaml", "pubspec.yaml", "http", "1.2.2", True, True),
    Case(
        "cocoapods",
        "Alamofire-5.9.1.podspec.json",
        "Alamofire.podspec.json",
        "Alamofire",
        "5.9.1",
        True,
        True,
    ),
    Case("conda", "six-1.17.0-conda-index.json", "info/index.json", "six", "1.17.0", False, False),
    Case(
        "cran",
        "jsonlite-2.0.0-DESCRIPTION",
        "jsonlite/DESCRIPTION",
        "jsonlite",
        "2.0.0",
        True,
        True,
    ),
    Case(
        "hackage",
        "aeson-2.2.3.0.cabal",
        "aeson-2.2.3.0/aeson.cabal",
        "aeson",
        "2.2.3.0",
        True,
        True,
    ),
    Case(
        "ansible",
        "ansible-eda-2.13.0-MANIFEST.json",
        "MANIFEST.json",
        "ansible.eda",
        "2.13.0",
        True,
        True,
    ),
    Case("opam", "opam-dune.3.15.3-opam", "packages/dune/dune.3.15.3/opam", "dune", "", True, True),
    Case("conan", "zlib-conanfile.py", "conanfile.py", "zlib", "", True, True),
    Case("homebrew", "jq.rb", "Formula/j/jq.rb", "jq", "", True, True),
    Case(
        "swift",
        "swift-argument-parser-Package.swift",
        "Package.swift",
        "swift-argument-parser",
        "",
        False,
        False,
    ),
    Case("actions", "actions-checkout-action.yml", "action.yml", "Checkout", "", True, False),
    Case(
        "vscode",
        "vscode-java-pack-0.31.2-package.json",
        "extension/package.json",
        "vscjava.vscode-java-pack",
        "0.31.2",
        True,
        True,
    ),
    Case("helm", "redis-Chart.yaml", "redis/Chart.yaml", "redis", "23.1.3", True, True),
    Case("julia", "DataFrames-Project.toml", "Project.toml", "DataFrames", "1.8.3", False, False),
    Case("bazel", "rules_go-MODULE.bazel", "MODULE.bazel", "rules_go", "", False, False),
    Case("vcpkg", "zlib-vcpkg.json", "vcpkg.json", "zlib", "1.4", True, True),
    Case("nix", "hello-package.nix", "package.nix", "hello", "2.12.3", True, True),
)


class Fixtures:
    @staticmethod
    def facts_of(case: Case):  # type: ignore[no-untyped-def]
        text = (FIXTURES / case.fixture).read_text(encoding="utf-8", errors="replace")
        return PublishedMetadata.read(case.ecosystem, text, case.member, frozenset())


class TestEveryEcosystemHasARow:
    def test_the_table_names_all_of_them(self) -> None:
        assert set(PublishedMetadata.ROWS) == set(EcosystemRegistry.BY_ID)

    def test_the_four_read_by_name_risk_itself_say_so(self) -> None:
        assert {e for e, r in PublishedMetadata.ROWS.items() if r.reader == OWN} == {
            "npm",
            "pypi",
            "nuget",
            "rubygems",
        }

    def test_every_other_ecosystem_is_a_reader_of_name_risk(self) -> None:
        assert set(PackageIdentities.READERS) == set(EcosystemRegistry.BY_ID)

    def test_every_row_sets_both_flags_explicitly(self) -> None:
        """A row cannot be written without saying whether its format has a description and names its source."""
        required = {f.name for f in dataclasses.fields(Row) if f.default is dataclasses.MISSING}
        assert {"carries_description", "source_implied"} <= required

    def test_every_case_has_a_fixture_and_every_row_a_case(self) -> None:
        covered = {c.ecosystem for c in CASES} | {"image", "terraform"}
        assert covered == set(PublishedMetadata.READ)
        assert all((FIXTURES / c.fixture).is_file() for c in CASES)


class TestTheRealFiles:
    @pytest.mark.parametrize("case", CASES, ids=lambda c: c.ecosystem)
    def test_the_member_is_recognised_as_that_ecosystems(self, case: Case) -> None:
        assert PublishedMetadata.kind(case.member) == case.ecosystem or (case.ecosystem == "gradle")

    @pytest.mark.parametrize("case", CASES, ids=lambda c: c.ecosystem)
    def test_the_file_is_read(self, case: Case) -> None:
        facts = Fixtures.facts_of(case)
        assert facts is not None
        assert facts.name == case.name
        assert facts.version == case.version
        assert bool(facts.description) is case.described
        assert facts.source is case.source

    def test_a_go_module_path_is_its_source(self) -> None:
        row = PublishedMetadata.ROWS["gomod"]
        assert row.source_implied and not row.carries_description

    def test_a_pom_is_not_read_for_a_dependencys_group_or_version(self) -> None:
        """gson's pom lists a dependency (error_prone_annotations 2.27.0) after its own parent."""
        facts = Fixtures.facts_of(next(c for c in CASES if c.ecosystem == "maven"))
        assert facts is not None
        assert facts.name == "com.google.code.gson:gson"
        assert facts.version == "2.11.0"


class TestAbsenceOfAFactThatTheFormatCannotHold:
    """A Go module has no description field and its path names its source: neither is evidence of an empty package."""

    @staticmethod
    def identity(case: Case, *, describes: bool, source_implied: bool) -> PackageIdentity:
        facts = Fixtures.facts_of(case)
        assert facts is not None
        return PackageIdentity(
            ecosystem=case.ecosystem,
            name=facts.name,
            version=facts.version,
            description=facts.description,
            has_source=facts.source or source_implied,
            hooks=(),
            code_files=0,
            hook_runs_file=False,
            dependencies=facts.dependencies,
            describes=describes,
        )

    @pytest.mark.parametrize("ecosystem", ["gomod", "conda", "julia", "bazel", "swift"])
    def test_a_format_without_those_fields_is_not_marked_down_for_lacking_them(
        self, ecosystem: str
    ) -> None:
        case = next(c for c in CASES if c.ecosystem == ecosystem)
        row = PublishedMetadata.ROWS[ecosystem]
        honest = self.identity(
            case, describes=row.carries_description, source_implied=row.source_implied
        )
        careless = self.identity(case, describes=True, source_implied=False)
        honest_ids = {s.id for s in NameRisk.signals(honest)}
        careless_ids = {s.id for s in NameRisk.signals(careless)}
        assert "no-description" not in honest_ids
        assert "no-description" in careless_ids
        if row.source_implied:
            assert "no-source" not in honest_ids
            assert "no-source" in careless_ids

    @pytest.mark.parametrize("case", CASES, ids=lambda c: c.ecosystem)
    def test_no_real_package_is_blocked_by_its_own_metadata(self, case: Case) -> None:
        row = PublishedMetadata.ROWS[case.ecosystem]
        identity = self.identity(
            case, describes=row.carries_description, source_implied=row.source_implied
        )
        assessment = NameRisk.assess(identity)
        assert assessment is None or not assessment.blocks


class TestImagesAndProviders:
    def test_an_image_config_is_read_by_its_labels(self) -> None:
        config = json.loads(IMAGE.read_text(encoding="utf-8"))["image"]["config"]
        facts = PublishedMetadata.read(
            "image", json.dumps(config), f"blobs/sha256/{'0' * 64}", frozenset()
        )
        assert facts is not None
        assert facts.name
        assert PublishedMetadata.kind(f"blobs/sha256/{'0' * 64}") == "image"

    def test_a_layer_blob_is_not_an_image_config(self) -> None:
        assert (
            PublishedMetadata.read(
                "image", '{"not": "a config"}', f"blobs/sha256/{'1' * 64}", frozenset()
            )
            is None
        )

    def test_a_provider_release_names_itself_in_its_binary(self) -> None:
        member = "terraform-provider-null_v3.2.2_x5"
        assert PublishedMetadata.kind(member) == "terraform"
        facts = PublishedMetadata.read("terraform", "", member, frozenset())
        assert facts is not None
        assert (facts.name, facts.version) == ("null", "3.2.2")

    @pytest.mark.parametrize(
        "member",
        [
            "terraform-provider-null_v3.2.2",
            "terraform-provider-null_v3.2.2_x5",
            "terraform-provider-null_3.2.2",
            "terraform-provider-null_v3.2.2.exe",
        ],
    )
    def test_a_provider_binary_is_read_with_or_without_the_protocol_suffix(
        self, member: str
    ) -> None:
        assert PublishedMetadata.kind(member) == "terraform"
        facts = PublishedMetadata.read("terraform", "", member, frozenset())
        assert facts is not None
        assert (facts.name, facts.version) == ("null", "3.2.2")

    def test_a_provider_binary_with_no_version_in_its_name_still_names_the_provider(self) -> None:
        member = "terraform-provider-cloudstack"
        assert PublishedMetadata.kind(member) == "terraform"
        facts = PublishedMetadata.read("terraform", "", member, frozenset())
        assert facts is not None
        assert (facts.name, facts.version) == ("cloudstack", "")

    def test_a_readme_beside_the_binary_is_not_a_provider(self) -> None:
        assert PublishedMetadata.kind("terraform-provider-notes.md") != "terraform"

    def test_a_terraform_module_has_no_name_to_read_and_the_table_says_why(self) -> None:
        reason = PublishedMetadata.MODULE_REASON
        assert "module" in reason.lower()
        assert "registry address" in reason
        assert PublishedMetadata.kind("main.tf") is None


class TestPodspecInARepository:
    """A pod's source repository carries its podspec in Ruby, not as the registry's `.podspec.json`."""

    RUBY = (
        "Pod::Spec.new do |s|\n"
        "  s.name         = 'Example'\n"
        '  s.version      = "2.3.1"\n'
        "  s.summary      = 'A small example pod.'\n"
        "  s.homepage     = 'https://example.org/example'\n"
        "  s.source       = { :git => 'https://example.org/example.git', :tag => s.version.to_s }\n"
        "  s.dependency 'Other', '~> 1.0'\n"
        "end\n"
    )

    def test_a_ruby_podspec_at_the_root_is_read(self) -> None:
        member = "Example-2.3.1/Example.podspec"
        assert PublishedMetadata.kind(member) == "cocoapods"
        facts = PublishedMetadata.read("cocoapods", self.RUBY, member, frozenset())
        assert facts is not None
        assert (facts.name, facts.version) == ("Example", "2.3.1")
        assert facts.description
        assert facts.source
        assert facts.dependencies == 1

    def test_a_podspec_without_a_name_is_not_an_identity(self) -> None:
        member = "Example-2.3.1/Example.podspec"
        assert (
            PublishedMetadata.read("cocoapods", "Pod::Spec.new do |s|\nend\n", member, frozenset())
            is None
        )


class TestActionInASubfolder:
    """An action named `owner/repo/sub` is the repository's `sub` folder: its `action.yml` is one to four folders down."""

    def test_the_action_file_in_a_subfolder_is_where_it_is_read(self) -> None:
        for member in (
            "repo-1.0/action.yml",
            "repo-1.0/sub/action.yml",
            "repo-1.0/a/b/c/action.yaml",
        ):
            assert PublishedMetadata.kind(member) == "actions"

    def test_a_workflow_file_is_not_an_action(self) -> None:
        assert PublishedMetadata.kind("repo-1.0/.github/workflows/ci.yml") != "actions"


class TestHexMetadataWithUtf8Strings:
    """A release's `metadata.config` writes a string that holds non-ASCII text as `<<"..."/utf8>>`."""

    TEXT = (
        '{<<"name">>,<<"example_app">>}.\n'
        '{<<"version">>,<<"1.2.0"/utf8>>}.\n'
        '{<<"description">>,<<"A small caf\u00e9 app"/utf8>>}.\n'
    )

    def test_the_name_version_and_description_are_read(self) -> None:
        facts = PublishedMetadata.read("hex", self.TEXT, "metadata.config", frozenset())
        assert facts is not None
        assert (facts.name, facts.version) == ("example_app", "1.2.0")
        assert facts.description

    def test_a_name_written_with_the_utf8_marker_is_read(self) -> None:
        facts = PublishedMetadata.read(
            "hex", '{<<"name">>,<<"example"/utf8>>}.\n', "metadata.config", frozenset()
        )
        assert facts is not None
        assert facts.name == "example"


class TestMetadataThatNamesNothing:
    """A metadata file with no name gives no facts, so name risk has less to block on, never more."""

    NONE = frozenset()

    @pytest.mark.parametrize(
        "reader, text, member",
        [
            ("cargo", '[package]\nversion = "1.0.0"\n', "Cargo.toml"),
            ("gomod", "go 1.21\n", "go.mod"),
            ("maven", "<project><version>1</version></project>", "META-INF/maven/a/b/pom.xml"),
            ("hex", '{<<"version">>,<<"1.0.0">>}.\n', "metadata.config"),
            ("cocoapods", '{"version": "1.0.0"}', "a.podspec.json"),
            ("conda", '{"version": "1.0.0"}', "info/index.json"),
            ("ansible", '{"collection_info": {"version": "1.0.0"}}', "MANIFEST.json"),
            ("vscode", '{"version": "1.0.0"}', "extension/package.json"),
        ],
    )
    def test_no_name_is_no_facts(self, reader: str, text: str, member: str) -> None:
        from cordon_scanner.detect.supply.published_metadata import Readers

        assert getattr(Readers, reader)(text, member, self.NONE) is None

    def test_a_terraform_provider_file_naming_nothing_is_no_facts(self) -> None:
        from cordon_scanner.detect.supply.published_metadata import ImageReaders

        assert (
            ImageReaders.terraform("", "terraform-provider-x_1.0.0_SHA256SUMS", self.NONE) is None
        )

    def test_an_ecosystem_read_by_package_identities_is_not_read_here(self) -> None:
        with pytest.raises(KeyError, match="PackageIdentities"):
            PublishedMetadata.read("npm", "{}", "package/package.json", self.NONE)

    def test_a_reader_that_cannot_make_sense_of_the_file_gives_no_facts(self, monkeypatch) -> None:
        from cordon_scanner.detect.supply.published_metadata import Readers

        def raises(text, member, paths):
            raise ValueError("unreadable")

        monkeypatch.setattr(Readers, "cargo", staticmethod(raises))
        assert PublishedMetadata.read("cargo", "x", "Cargo.toml", self.NONE) is None


class TestTextHelpersAtTheEnd:
    def test_an_opening_tag_with_no_closing_tag_ends_the_blocks(self) -> None:
        from cordon_scanner.detect.supply.published_metadata import Text

        assert Text.blocks("<dependency>a</dependency><dependency>b", "dependency") == ["a"]

    def test_an_opening_bracket_with_no_closing_bracket_is_kept(self) -> None:
        from cordon_scanner.detect.supply.published_metadata import Text

        assert "(b" in Text.unparen("a (b")

    def test_a_require_line_counts_its_module(self) -> None:
        from cordon_scanner.detect.supply.published_metadata import Text

        assert Text.go_requirements("module x\nrequire github.com/a/b v1.2.3\n") == 1


class TestIdentitiesThatCannotBeRead:
    @staticmethod
    def unit(path: str, raw: bytes):  # type: ignore[no-untyped-def]
        from cordon_scanner.detect.base import FileUnit
        from cordon_scanner.foundation.content import FileContent

        return FileUnit(content=FileContent.from_bytes(path, raw))

    def test_an_exploded_wheel_that_repeats_its_member_is_rooted_above_the_first(self) -> None:
        unit = self.unit("x-1.0.dist-info/METADATA/x-1.0.dist-info/METADATA", b"Name: x\n")
        assert PackageIdentities._root(unit) == ""

    def test_a_gem_metadata_that_is_not_gzip_or_names_nothing_is_no_identity(self) -> None:
        import gzip

        assert PackageIdentities._rubygems(self.unit("metadata.gz", b"not gzip"), None) is None  # type: ignore[arg-type]
        nameless = gzip.compress(b"--- !ruby/object:Gem::Specification\nversion: 1.0.0\n")
        assert PackageIdentities._rubygems(self.unit("metadata.gz", nameless), None) is None  # type: ignore[arg-type]

    def test_a_member_that_is_no_metadata_file_is_no_published_identity(self) -> None:
        assert (
            PackageIdentities._published(self.unit("pkg.tgz!package/index.js", b"x"), None) is None
        )  # type: ignore[arg-type]

    def test_python_metadata_with_no_name_is_no_identity(self) -> None:
        unit = self.unit("pkg-1.0.dist-info/METADATA", b"Metadata-Version: 2.1\nVersion: 1.0\n")
        assert PackageIdentities._pypi(unit, None) is None  # type: ignore[arg-type]


class TestInstallFactsEdges:
    def test_a_file_outside_the_sdist_root_is_not_counted(self) -> None:
        from cordon_scanner.detect.supply.name_risk import InstallFacts

        units = [
            TestIdentitiesThatCannotBeRead.unit(
                "pkg-1.0/PKG-INFO", b"Metadata-Version: 2.1\nName: pkg\n"
            ),
            TestIdentitiesThatCannotBeRead.unit("pkg-1.0/pkg/core.py", b"x = 1\n"),
            TestIdentitiesThatCannotBeRead.unit("elsewhere/other.py", b"y = 2\n" * 50),
        ]
        total, _ = InstallFacts.of(units)
        assert total == len(b"x = 1\n")

    def test_a_setup_py_that_does_not_parse_has_no_message(self) -> None:
        from cordon_scanner.detect.supply.name_risk import InstallFacts

        assert InstallFacts.refusal("def (:\n") == ""
