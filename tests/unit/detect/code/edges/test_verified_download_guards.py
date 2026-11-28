"""The conditions every verified or official download must meet before its source is read at all (`detect/code/verified_download.py`): the
language, the size, what else the file does, and the installer a fetch-and-run names. Fixtures are inert text."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.detect.code.verified_download import (
    DISQUALIFYING_CAPABILITIES,
    UNVERIFIABLE_RUNS,
    VerifiedDownload,
)
from cordon_scanner.foundation.capabilities import Capability
from cordon_scanner.intel.registries.installers import OfficialInstallers

GITHUB = '"https://github.com/o/r/releases/download/v1/a.tgz"'


class Hits:
    @staticmethod
    def hit(
        capability: Capability = Capability.EGRESS,
        rule: str = "CAP.JS.X.001",
        start: int = 0,
        end: int = 0,
    ) -> Any:
        return SimpleNamespace(capability=capability, rule_id=rule, byte_start=start, byte_end=end)

    @staticmethod
    def disqualifying() -> list[Any]:
        return [Hits.hit(capability=c) for c in sorted(DISQUALIFYING_CAPABILITIES, key=str)]

    @staticmethod
    def blocking_sets() -> list[list[Any]]:
        sets = [[hit] for hit in Hits.disqualifying()]
        sets += [[Hits.hit(rule=rule)] for rule in sorted(UNVERIFIABLE_RUNS)]
        sets.append([Hits.hit(rule="INTEL.KNOWN.001")])
        return sets


class Predicates:
    """Each predicate as a function of the language, the text and the hits, the rest held fixed."""

    @staticmethod
    def verified(text: str, language: str | None, hits: list[Any]) -> bool:
        return VerifiedDownload.verified(text, language, "p.js", hits, frozenset(), "o/r")

    @staticmethod
    def own_release(text: str, language: str | None, hits: list[Any]) -> bool:
        return VerifiedDownload.own_release(text, language, hits, "o/r")

    @staticmethod
    def registry_install(text: str, language: str | None, hits: list[Any]) -> bool:
        return VerifiedDownload.registry_install(text, language, hits, frozenset({"left-pad"}))

    @staticmethod
    def official_install(text: str, language: str | None, hits: list[Any]) -> bool:
        return VerifiedDownload.official_install(text, language, hits)


PREDICATES = [
    Predicates.verified,
    Predicates.own_release,
    Predicates.registry_install,
    Predicates.official_install,
]


@pytest.mark.parametrize("predicate", PREDICATES, ids=lambda p: p.__name__)
class TestWhatRulesAFileOutBeforeItIsRead:
    def test_a_language_the_conditions_do_not_read_is_never_verified(self, predicate: Any) -> None:
        assert predicate(f"const u = {GITHUB};", "go", []) is False
        assert predicate(f"const u = {GITHUB};", None, []) is False

    def test_a_file_past_the_size_it_is_read_to_is_never_verified(
        self, predicate: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(VerifiedDownload, "MAX_CHARS", 10)
        assert predicate("// " + "x" * 20 + f"\nconst u = {GITHUB};", "javascript", []) is False

    @pytest.mark.parametrize(
        "hits", Hits.blocking_sets(), ids=lambda h: f"{h[0].capability}-{h[0].rule_id}"
    )
    def test_a_file_that_does_anything_else_a_dropper_does_is_never_verified(
        self, predicate: Any, hits: list[Any]
    ) -> None:
        assert predicate(f"const u = {GITHUB};", "javascript", hits) is False


class TestWhatTheOtherConditionsNeed:
    def test_a_release_of_its_own_repository_needs_the_repository_declared(self) -> None:
        assert VerifiedDownload.own_release(f"const u = {GITHUB};", "javascript", [], None) is False
        assert VerifiedDownload.own_release(f"const u = {GITHUB};", "javascript", [], "") is False

    def test_a_registry_install_needs_a_declared_package(self) -> None:
        assert (
            VerifiedDownload.registry_install(f"const u = {GITHUB};", "javascript", [], frozenset())
            is False
        )

    def test_a_registry_install_is_not_read_in_python(self) -> None:
        assert (
            VerifiedDownload.registry_install("x = 1", "python", [], frozenset({"left-pad"}))
            is False
        )

    def test_an_official_install_is_not_read_in_python(self) -> None:
        assert VerifiedDownload.official_install("x = 1", "python", []) is False

    def test_a_file_that_makes_no_request_is_not_an_official_install(self) -> None:
        assert VerifiedDownload.official_install("const a = 1;\n", "javascript", []) is False

    def test_a_file_that_makes_no_registry_request_is_not_a_registry_install(self) -> None:
        assert (
            VerifiedDownload.registry_install(
                "const a = 1;\n", "javascript", [], frozenset({"left-pad"})
            )
            is False
        )


class TestAFetchAndRunThatNamesAnOfficialInstaller:
    RAW = b"curl -LsSf https://example.invalid/install.sh | sh\n"

    @staticmethod
    def fetch(start: int = 0, end: int = 10) -> Any:
        return Hits.hit(capability=Capability.FETCH_EXEC, start=start, end=end)

    def test_every_fetch_and_run_naming_a_listed_installer_is_official(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list[str] = []
        monkeypatch.setattr(
            OfficialInstallers,
            "is_official_installer",
            staticmethod(lambda text: seen.append(text) or True),
        )
        assert VerifiedDownload.official_installs_only(self.RAW, [self.fetch(), self.fetch(5, 20)])
        assert seen[0] == self.RAW[0 : 10 + 300].decode()
        assert seen[1] == self.RAW[5 : 20 + 300].decode()

    def test_one_that_names_no_listed_installer_makes_the_file_not_official(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        answers = iter([True, False])
        monkeypatch.setattr(
            OfficialInstallers, "is_official_installer", staticmethod(lambda text: next(answers))
        )
        assert not VerifiedDownload.official_installs_only(self.RAW, [self.fetch(), self.fetch()])

    def test_a_file_with_no_fetch_and_run_is_not_official(self) -> None:
        assert not VerifiedDownload.official_installs_only(self.RAW, [])
        assert not VerifiedDownload.official_installs_only(self.RAW, [Hits.hit()])

    def test_a_file_that_also_decodes_is_not_official_whatever_it_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            OfficialInstallers, "is_official_installer", staticmethod(lambda t: True)
        )
        hits = [self.fetch(), Hits.hit(capability=Capability.DECODE)]
        assert not VerifiedDownload.official_installs_only(self.RAW, hits)


class TestADigestFileShippedInThePackage:
    CODE = 'const sums = fs.readFileSync(path.join(__dirname, "checksums.sha256"));\n'

    def test_a_digest_file_named_read_and_present_in_the_package_is_one(self) -> None:
        tree = frozenset({"pkg.tgz!package/checksums.sha256", "pkg.tgz!package/install.js"})
        assert VerifiedDownload._reads_a_shipped_digest(
            self.CODE, "pkg.tgz!package/install.js", tree
        )

    def test_one_the_package_does_not_hold_is_not(self) -> None:
        tree = frozenset({"pkg.tgz!package/install.js"})
        assert not VerifiedDownload._reads_a_shipped_digest(
            self.CODE, "pkg.tgz!package/install.js", tree
        )

    def test_one_that_is_only_named_and_never_read_is_not(self) -> None:
        code = "// the checksums are in\nconst name = 'checksums.sha256';\n" + "\n" * 400
        tree = frozenset({"pkg.tgz!package/checksums.sha256"})
        assert not VerifiedDownload._reads_a_shipped_digest(
            code, "pkg.tgz!package/install.js", tree
        )

    def test_a_package_of_another_archive_does_not_supply_it(self) -> None:
        tree = frozenset({"other.tgz!package/checksums.sha256"})
        assert not VerifiedDownload._reads_a_shipped_digest(
            self.CODE, "pkg.tgz!package/install.js", tree
        )

    def test_a_tree_with_no_archive_prefix_is_read_whole(self) -> None:
        tree = frozenset({"checksums.sha256"})
        assert VerifiedDownload._reads_a_shipped_digest(self.CODE, "install.js", tree)


class TestAReleaseOfThePackagesOwnRepository:
    RELEASE = f"const url = {GITHUB};\nfetch(url);\n"

    def test_a_download_of_its_own_release_is_one(self) -> None:
        assert VerifiedDownload.own_release(self.RELEASE, "javascript", [], "o/r") is True

    def test_the_same_release_of_another_repository_is_not(self) -> None:
        assert VerifiedDownload.own_release(self.RELEASE, "javascript", [], "x/y") is False

    def test_a_file_that_also_posts_somewhere_is_not(self) -> None:
        text = self.RELEASE + "axios.post('https://other.example.invalid/', data);\n"
        assert VerifiedDownload.own_release(text, "javascript", [], "o/r") is False

    def test_a_release_download_from_another_host_is_not_its_own(self) -> None:
        text = 'fetch("https://nodejs.org/dist/v1/node.tar.gz");\n'
        assert VerifiedDownload.own_release(text, "javascript", [], "o/r") is False

    def test_any_one_of_the_three_kinds_of_install_makes_a_package_install(self) -> None:
        context = SimpleNamespace(declared_dependencies=frozenset())
        assert VerifiedDownload.package_install(
            self.RELEASE,
            "javascript",
            [],
            "o/r",
            context,  # type: ignore[arg-type]
        )
        assert not VerifiedDownload.package_install(
            self.RELEASE,
            "javascript",
            [],
            "x/y",
            context,  # type: ignore[arg-type]
        )


class TestTheDigestCheckRefusesWhatItCannotPlace:
    DIGEST = "a" * 64

    def test_a_digest_fetched_from_the_network_is_not_a_check(self) -> None:
        code = 'fetch("https://github.com/o/r/releases/download/v1/checksums.txt");\n'
        assert (
            VerifiedDownload._digest_checked_first(code, "javascript", "p.js", frozenset()) is False
        )

    def test_python_that_does_not_parse_cannot_be_ordered_and_is_not_verified(self) -> None:
        code = f'EXPECTED = "{self.DIGEST}"\ndef (:\n'
        assert VerifiedDownload._digest_checked_first(code, "python", "p.py", frozenset()) is False

    def test_code_with_no_digest_at_all_is_not_verified(self) -> None:
        assert not VerifiedDownload._digest_checked_first(
            "run(download());\n", "javascript", "p.js", frozenset()
        )


class TestTheGuardsBeforeTheReading:
    RELEASE = f"const url = {GITHUB};\nfetch(url);\n"

    def test_the_positive_control_is_what_the_guards_are_measured_against(self) -> None:
        assert VerifiedDownload.own_release(self.RELEASE, "javascript", [], "o/r") is True

    def test_a_language_the_conditions_do_not_read_stops_a_file_that_is_otherwise_one(self) -> None:
        assert VerifiedDownload.own_release(self.RELEASE, "go", [], "o/r") is False

    def test_a_file_of_exactly_the_most_is_read_and_one_character_more_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(VerifiedDownload, "MAX_CHARS", len(self.RELEASE))
        assert VerifiedDownload.own_release(self.RELEASE, "javascript", [], "o/r") is True
        monkeypatch.setattr(VerifiedDownload, "MAX_CHARS", len(self.RELEASE) - 1)
        assert VerifiedDownload.own_release(self.RELEASE, "javascript", [], "o/r") is False

    @pytest.mark.parametrize(
        "hit", Hits.blocking_sets(), ids=lambda h: f"{h[0].capability}-{h[0].rule_id}"
    )
    def test_one_blocking_hit_alone_stops_a_file_that_is_otherwise_one(
        self, hit: list[Any]
    ) -> None:
        assert VerifiedDownload.own_release(self.RELEASE, "javascript", hit, "o/r") is False
