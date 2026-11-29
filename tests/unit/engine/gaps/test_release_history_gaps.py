"""What a package's release history says about the release scanned (`engine/pipeline/history.py`): how the release is identified from its
manifest, what a dependency that is new and young looks like, and when a finding in a file the ecosystem has carried for months is graded
below the gate. The stored baseline and the registry facts are stand-ins; the findings and files are real."""

from __future__ import annotations

import gzip
import hashlib
from dataclasses import replace
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from cordon_scanner.detect.base import FileUnit
from cordon_scanner.ecosystems.registry import RegistryFacts
from cordon_scanner.engine.package_format import PackageFormat
from cordon_scanner.engine.pipeline.history import History
from cordon_scanner.engine.pipeline.releases import ReleaseChecks
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.models import Category, Finding, Severity
from cordon_scanner.foundation.results import OperationalFinding
from cordon_scanner.intel.registries.release_history import Baseline, ReleaseHistory
from cordon_scanner.intel.registry import RegistryRecord


class Made:
    @staticmethod
    def unit(path: str, text: str | bytes = "x") -> FileUnit:
        raw = text if isinstance(text, bytes) else text.encode()
        return FileUnit(content=FileContent(path=path, raw=raw, size=len(raw)))

    @staticmethod
    def finding(
        path: str,
        rule: str = "SUSPECT.X.001",
        severity: Severity = Severity.HIGH,
        category: Category = Category.SUSPICIOUS,
    ) -> Finding:
        built = OperationalFinding.build(
            path=path, rule_id=rule, message="a finding.", remediation="r", category=category
        )
        return replace(built, severity=severity)

    @staticmethod
    def baseline(**fields: Any) -> Baseline:
        base: dict[str, Any] = {
            "ecosystem": "npm",
            "name": "pkg",
            "version": "2.0.0",
            "baseline_version": "1.0.0",
            "baseline_published": "2026-01-01T00:00:00+00:00",
            "published": "2026-06-01T00:00:00+00:00",
        }
        return Baseline(**{**base, **fields})

    @staticmethod
    def loading(monkeypatch: pytest.MonkeyPatch, baseline: Baseline | None) -> None:
        monkeypatch.setattr(
            ReleaseHistory, "load", staticmethod(lambda e, n, v, root=None: baseline)
        )

    @staticmethod
    def identified(monkeypatch: pytest.MonkeyPatch, identity: tuple[str, str, str] | None) -> None:
        monkeypatch.setattr(History, "history_identity", staticmethod(lambda units, dist: identity))


class TestWhatReleaseAnArchiveIs:
    def test_a_format_whose_manifest_names_it_in_metadata_is_read_from_its_identities(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryFacts, "identity_in_metadata", staticmethod(lambda d: True))
        monkeypatch.setattr(
            ReleaseChecks,
            "release_identities",
            staticmethod(
                lambda units: ([("nuget", "A", "1", 0), ("npm", "pkg", "2.0.0", 0)], None)
            ),
        )
        assert History.history_identity([], "npm") == ("npm", "pkg", "2.0.0")

    def test_none_of_the_identities_being_its_own_is_no_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryFacts, "identity_in_metadata", staticmethod(lambda d: True))
        monkeypatch.setattr(
            ReleaseChecks,
            "release_identities",
            staticmethod(lambda units: ([("nuget", "A", "1", 0)], None)),
        )
        assert History.history_identity([], "npm") is None

    def test_open_vsx_is_asked_under_the_editor_extensions_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []
        monkeypatch.setattr(
            RegistryFacts, "identity_in_metadata", staticmethod(lambda d: asked.append(d) or False)
        )
        monkeypatch.setattr(RegistryFacts, "release_manifest", staticmethod(lambda d: None))
        assert History.history_identity([], "openvsx") is None
        assert asked == ["vscode"]

    def test_a_format_with_no_manifest_pattern_has_no_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryFacts, "identity_in_metadata", staticmethod(lambda d: False))
        monkeypatch.setattr(RegistryFacts, "release_manifest", staticmethod(lambda d: None))
        assert History.history_identity([Made.unit("a/b")], "npm") is None

    def test_the_first_manifest_that_names_a_release_decides_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import re

        monkeypatch.setattr(RegistryFacts, "identity_in_metadata", staticmethod(lambda d: False))
        monkeypatch.setattr(
            RegistryFacts, "release_manifest", staticmethod(lambda d: re.compile(r"MANIFEST$"))
        )
        seen: list[str] = []

        def identity(dist: str, path: str, text: str, found: Any) -> tuple[str, str] | None:
            seen.append(path)
            return ("pkg", "1.0") if path.startswith("b") else None

        monkeypatch.setattr(RegistryFacts, "release_identity", staticmethod(identity))
        units = [Made.unit("a/MANIFEST"), Made.unit("other.txt"), Made.unit("b/MANIFEST")]
        assert History.history_identity(units, "gem") == ("gem", "pkg", "1.0")
        assert seen == ["a/MANIFEST", "b/MANIFEST"]

    def test_a_gzipped_manifest_is_read_decompressed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import re

        monkeypatch.setattr(RegistryFacts, "identity_in_metadata", staticmethod(lambda d: False))
        monkeypatch.setattr(
            RegistryFacts, "release_manifest", staticmethod(lambda d: re.compile(r"metadata\.gz$"))
        )
        texts: list[str] = []

        def identity(dist: str, path: str, text: str, found: Any) -> tuple[str, str] | None:
            texts.append(text)
            return ("pkg", "1.0")

        monkeypatch.setattr(RegistryFacts, "release_identity", staticmethod(identity))
        unit = Made.unit("g.gem!metadata.gz", gzip.compress(b"name: pkg\n"))
        assert History.history_identity([unit], "gem") == ("gem", "pkg", "1.0")
        assert texts == ["name: pkg\n"]

    def test_a_gzipped_manifest_that_does_not_decompress_is_passed_over(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import re

        monkeypatch.setattr(RegistryFacts, "identity_in_metadata", staticmethod(lambda d: False))
        monkeypatch.setattr(
            RegistryFacts, "release_manifest", staticmethod(lambda d: re.compile(r"metadata\.gz$"))
        )
        monkeypatch.setattr(
            RegistryFacts, "release_identity", staticmethod(lambda *a: ("pkg", "1.0"))
        )
        assert (
            History.history_identity([Made.unit("g.gem!metadata.gz", b"not gzip")], "gem") is None
        )


class TestWhatTheRegistryRecordedOfTheRelease:
    def test_an_archive_of_no_known_ecosystem_adds_no_facts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: "unknown"))
        assert History.registry_facts([Made.unit("a")]) == {}

    def test_a_release_that_cannot_be_identified_adds_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: "npm"))
        Made.identified(monkeypatch, None)
        assert History.registry_facts([Made.unit("a")]) == {}

    def test_a_release_with_no_stored_record_adds_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: "npm"))
        Made.identified(monkeypatch, ("npm", "pkg", "1"))
        monkeypatch.setattr(RegistryRecord, "load", staticmethod(lambda e, n, v, root=None: None))
        assert History.registry_facts([Made.unit("a")]) == {}

    def test_a_stored_record_is_its_facts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: "npm"))
        Made.identified(monkeypatch, ("npm", "pkg", "1"))
        record = SimpleNamespace(facts=lambda: {"reg_known": 1.0})
        monkeypatch.setattr(RegistryRecord, "load", staticmethod(lambda e, n, v, root=None: record))
        assert History.registry_facts([Made.unit("a")]) == {"reg_known": 1.0}


class TestWhichArchiveFormatReleaseHistoryKnows:
    def test_a_published_packages_format_is_its_own(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(PackageFormat, "of", staticmethod(lambda units: "pypi"))
        assert History.history_distribution([Made.unit("a")]) == "pypi"

    def test_an_editor_extension_archive_is_open_vsx(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(PackageFormat, "of", staticmethod(lambda units: ""))
        units = [
            Made.unit("e.vsix!extension.vsixmanifest"),
            Made.unit("e.vsix!extension/package.json"),
        ]
        assert History.history_distribution(units) == "vscode"

    def test_anything_else_has_no_history(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(PackageFormat, "of", staticmethod(lambda units: ""))
        assert History.history_distribution([Made.unit("e.vsix!extension/package.json")]) == ""


class TestADependencyTheReleaseAddedYoung:
    CTX: ClassVar[Any] = SimpleNamespace(scorer=SimpleNamespace(score=lambda s, c: None))
    UNITS: ClassVar[Any] = [
        Made.unit("pkg.tgz!package/package.json"),
        Made.unit("pkg.tgz!package/index.js"),
    ]

    def found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        introduced: dict[str, str],
        name: str = "pkg",
        **fields: Any,
    ) -> list[Finding]:
        Made.identified(monkeypatch, ("npm", name, "2.0.0"))
        Made.loading(monkeypatch, Made.baseline(introduced=introduced, **fields))
        return History.young_dependency_introduced(self.UNITS, "npm", self.CTX)

    def test_a_dependency_first_published_days_before_the_release_is_reported_at_the_manifest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (found,) = self.found(monkeypatch, {"easy-day-js": "2026-05-25T00:00:00+00:00"})
        assert found.location.path == "pkg.tgz!package/package.json"
        assert found.severity is Severity.MEDIUM and found.category is Category.SUSPICIOUS
        assert "adds the dependency easy-day-js" in found.message
        assert "first published 7 day(s) before this release" in found.message
        assert found.detector == "release-history"

    def test_a_release_with_no_identity_or_no_stored_baseline_reports_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Made.identified(monkeypatch, None)
        assert History.young_dependency_introduced(self.UNITS, "npm", self.CTX) == []
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(monkeypatch, None)
        assert History.young_dependency_introduced(self.UNITS, "npm", self.CTX) == []

    @pytest.mark.parametrize(
        "fields",
        [
            {"baseline_version": None},
            {"baseline_version": ""},
            {"published": None},
            {"published": ""},
            {"published": "not a date"},
        ],
    )
    def test_a_baseline_without_a_version_or_a_readable_release_time_reports_nothing(
        self, monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any]
    ) -> None:
        assert self.found(monkeypatch, {"d": "2026-05-25T00:00:00+00:00"}, **fields) == []

    @pytest.mark.parametrize(
        "introduced",
        [
            {"d": ""},
            {"d": "not a date"},
            {"d": "2026-01-01T00:00:00+00:00"},
            {"d": "2026-06-02T00:00:00+00:00"},
        ],
    )
    def test_a_dependency_with_no_date_an_unreadable_one_an_old_one_or_one_after_the_release_is_not_young(
        self, monkeypatch: pytest.MonkeyPatch, introduced: dict[str, str]
    ) -> None:
        assert self.found(monkeypatch, introduced) == []

    def test_the_edges_of_the_window_are_young(self, monkeypatch: pytest.MonkeyPatch) -> None:
        found = self.found(
            monkeypatch,
            {
                "a-day": "2026-06-01T00:00:00+00:00",
                "a-month": "2026-05-02T00:00:00+00:00",
                "too-old": "2026-05-01T23:59:59+00:00",
            },
        )
        assert sorted(f.message.split("dependency ")[1].split(",")[0] for f in found) == [
            "a-day",
            "a-month",
        ]

    def test_a_dependency_of_the_packages_own_scope_is_the_maintainers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.found(
            monkeypatch,
            {
                "@mastra/sibling": "2026-05-25T00:00:00+00:00",
                "@other/dep": "2026-05-25T00:00:00+00:00",
            },
            name="@mastra/core",
        )
        assert [f.message.split("dependency ")[1].split(",")[0] for f in found] == ["@other/dep"]

    def test_a_package_split_into_siblings_is_not_a_new_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.found(
            monkeypatch,
            {
                "astn-runtime": "2026-05-25T00:00:00+00:00",
                "easy-day-js": "2026-05-25T00:00:00+00:00",
            },
            name="astn",
        )
        assert [f.message.split("dependency ")[1].split(",")[0] for f in found] == ["easy-day-js"]

    def test_a_short_name_is_not_taken_for_a_split(self, monkeypatch: pytest.MonkeyPatch) -> None:
        found = self.found(monkeypatch, {"abc-extra": "2026-05-25T00:00:00+00:00"}, name="abc")
        assert len(found) == 1

    def test_with_no_manifest_among_the_files_the_first_file_is_named(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(monkeypatch, Made.baseline(introduced={"d": "2026-05-25T00:00:00+00:00"}))
        units = [Made.unit("pkg.tgz!package/a.js")]
        (found,) = History.young_dependency_introduced(units, "npm", self.CTX)
        assert found.location.path == "pkg.tgz!package/a.js"
        assert History.young_dependency_introduced([], "npm", self.CTX)[0].location.path == ""

    @pytest.mark.parametrize(
        "suffix", ["!package/package.json", "x/PKG-INFO", "p.dist-info/METADATA"]
    )
    def test_each_formats_manifest_is_the_place_it_is_reported(
        self, monkeypatch: pytest.MonkeyPatch, suffix: str
    ) -> None:
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(monkeypatch, Made.baseline(introduced={"d": "2026-05-25T00:00:00+00:00"}))
        units = [
            Made.unit("a.tgz!other.js"),
            Made.unit("a.tgz" + suffix if suffix.startswith("!") else "a.tgz!" + suffix),
        ]
        (found,) = History.young_dependency_introduced(units, "npm", self.CTX)
        assert found.location.path == units[1].path


class TestAFindingInAFileThatHasNotChanged:
    FILE = "pkg.tgz!package/lib.js"

    def setup_method(self) -> None:
        self.units = [
            Made.unit(self.FILE, "same bytes"),
            Made.unit("pkg.tgz!package/new.js", "new bytes"),
        ]
        self.digest = hashlib.sha256(b"same bytes").hexdigest()

    def graded(
        self,
        monkeypatch: pytest.MonkeyPatch,
        findings: list[Finding],
        baseline: Baseline | None,
        **keywords: Any,
    ) -> list[Finding]:
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(monkeypatch, baseline)
        return History.established_release_ceiling(findings, self.units, "npm", **keywords)

    def unchanged(self) -> Baseline:
        return Made.baseline(files={ReleaseHistory.key(self.FILE, "2.0.0"): self.digest})

    def test_it_is_reported_below_the_gate_with_what_the_established_release_shows(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (out,) = self.graded(monkeypatch, [Made.finding(self.FILE)], self.unchanged())
        assert out.severity is Severity.MEDIUM
        assert "byte-identical in 1.0.0, published 2026-01-01" in out.message

    def test_a_file_that_is_new_or_changed_keeps_its_grade(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        new = Made.finding("pkg.tgz!package/new.js")
        changed = Made.baseline(files={ReleaseHistory.key(self.FILE, "2.0.0"): "other-digest"})
        assert self.graded(monkeypatch, [new, Made.finding(self.FILE)], self.unchanged())[0] is new
        assert (
            self.graded(monkeypatch, [Made.finding(self.FILE)], changed)[0].severity
            is Severity.HIGH
        )

    def test_a_malicious_finding_is_never_lowered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        malicious = Made.finding(self.FILE, category=Category.MALICIOUS)
        assert self.graded(monkeypatch, [malicious], self.unchanged()) == [malicious]

    def test_a_finding_already_at_or_below_the_gate_is_left(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        low = Made.finding(self.FILE, severity=Severity.MEDIUM)
        assert self.graded(monkeypatch, [low], self.unchanged()) == [low]

    def test_a_finding_about_a_path_that_is_not_a_scanned_file_is_left(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        elsewhere = Made.finding("tree")
        assert self.graded(monkeypatch, [elsewhere], self.unchanged()) == [elsewhere]

    def test_a_release_with_no_identity_or_no_baseline_keeps_every_grade(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        finding = Made.finding(self.FILE)
        Made.identified(monkeypatch, None)
        assert History.established_release_ceiling([finding], self.units, "npm") == [finding]
        assert self.graded(monkeypatch, [finding], None) == [finding]
        assert self.graded(monkeypatch, [finding], Made.baseline(baseline_version=None)) == [
            finding
        ]


class TestObfuscatedOutputThatWasAlreadyObfuscated:
    FILE = "pkg.tgz!package/dist.js"
    PACKED = "SUSPECT.OBFUSCATION.PACKED.001"

    def setup_method(self) -> None:
        self.units = [Made.unit(self.FILE, "packed output")]

    def graded(
        self, monkeypatch: pytest.MonkeyPatch, finding: Finding, **keywords: Any
    ) -> list[Finding]:
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(
            monkeypatch, Made.baseline(obfuscated=(ReleaseHistory.key(self.FILE, "2.0.0"),))
        )
        return History.established_release_ceiling([finding], self.units, "npm", **keywords)

    def test_it_is_below_the_gate_because_it_was_obfuscated_months_ago(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (out,) = self.graded(monkeypatch, Made.finding(self.FILE, self.PACKED))
        assert out.severity is Severity.MEDIUM
        assert "already obfuscated in 1.0.0, published 2026-01-01" in out.message

    def test_a_file_an_install_hook_runs_keeps_its_grade(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        finding = Made.finding(self.FILE, self.PACKED)
        assert self.graded(monkeypatch, finding, hook_paths=frozenset({self.FILE})) == [finding]

    def test_a_readable_file_turned_obfuscated_keeps_its_grade(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(monkeypatch, Made.baseline(obfuscated=()))
        finding = Made.finding(self.FILE, self.PACKED)
        assert History.established_release_ceiling([finding], self.units, "npm") == [finding]

    def test_a_baseline_with_no_published_date_still_explains_itself(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Made.identified(monkeypatch, ("npm", "pkg", "2.0.0"))
        Made.loading(
            monkeypatch,
            Made.baseline(
                baseline_published=None, obfuscated=(ReleaseHistory.key(self.FILE, "2.0.0"),)
            ),
        )
        (out,) = History.established_release_ceiling(
            [Made.finding(self.FILE, self.PACKED)], self.units, "npm"
        )
        assert "published ," in out.message
