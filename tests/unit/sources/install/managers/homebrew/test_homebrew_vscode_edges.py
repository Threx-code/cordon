"""The Homebrew and VS Code planners at their edges: options that are allowed, more formulae than a command may install, names brew
does not know or knows by alias, bottles with no version, extensions Open VSX does not hold in a form Cordon can verify, and the
bounds on how many extensions an extension may pull in."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.provenance.releases.openvsx_signature import OpenVsxSignature
from cordon_scanner.intel.registries.openvsx import OpenVsx
from cordon_scanner.intel.registries.registry_image import RegistryImage
from cordon_scanner.intel.registries.registry_request import RegistryError
from cordon_scanner.sources.install.managers.homebrew import HomebrewPlanner
from cordon_scanner.sources.install.managers.vscode import VscodePlanner, _Run
from cordon_scanner.sources.install.plan import InstallRefused


class Brew:
    """A `brew` that answers each subcommand from a table."""

    def __init__(self, **answers: str) -> None:
        self.answers = answers

    def __call__(self, argv: Any) -> str:
        return self.answers.get(argv[0], "")


class TestHomebrewCommands:
    def test_an_option_brew_allows_is_passed_over(self) -> None:
        assert HomebrewPlanner.names(["install", "--formula", "wget"]) == ("install", ["wget"])

    def test_more_formulae_than_the_limit_are_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(HomebrewPlanner, "MAX_FORMULAE", 1)
        brew = Brew(deps="b c")
        with pytest.raises(InstallRefused, match=r"more than 1 formulae"):
            HomebrewPlanner.plan(["install", "a"], tmp_path, brew)

    def test_a_name_brew_does_not_know_is_refused(self, tmp_path: Path) -> None:
        brew = Brew(info=json.dumps({"formulae": []}))
        with pytest.raises(InstallRefused, match=r"brew knows no formula named zzz"):
            HomebrewPlanner.plan(["install", "zzz"], tmp_path, brew)


class TestHomebrewFormulae:
    def test_an_answer_that_is_not_a_table_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"an answer Cordon cannot read"):
            HomebrewPlanner.formulae([], ["a"])

    def test_a_name_that_is_an_alias_is_read_as_the_formula_it_names(self) -> None:
        document = {"formulae": [{"name": "real", "aliases": ["old"]}]}
        known = HomebrewPlanner.formulae(document, ["old"])
        assert known["old"] is known["real"]

    def test_a_name_that_is_neither_a_formula_nor_an_alias_stays_unknown(self) -> None:
        document = {"formulae": [{"name": "real", "aliases": ["old"]}]}
        assert "other" not in HomebrewPlanner.formulae(document, ["other"])


class TestHomebrewBottles:
    def test_a_revision_is_part_of_the_version_and_a_formula_with_no_bottle_is_refused(
        self, tmp_path: Path
    ) -> None:
        entry = {"name": "a", "versions": {"stable": "1.0"}, "revision": 2}
        with pytest.raises(InstallRefused, match=r"a has no bottle"):
            HomebrewPlanner.pour(entry, tmp_path, lambda registry, repository: None)  # type: ignore[arg-type,return-value]

    def test_a_formula_with_no_stable_version_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"a: brew names no stable version"):
            HomebrewPlanner.pour({"name": "a", "versions": {}}, tmp_path, lambda r, p: None)  # type: ignore[arg-type,return-value]

    def test_the_registry_client_is_one_for_the_named_repository(self) -> None:
        client = HomebrewPlanner.registry("ghcr.io", "homebrew/core/a")
        assert isinstance(client, RegistryImage) and client.repository == "homebrew/core/a"


class Packages:
    @staticmethod
    def vsix(manifest: dict[str, Any] | None = None, raw: bytes | None = None) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "extension/package.json", raw if raw is not None else json.dumps(manifest or {})
            )
        return buffer.getvalue()


vsix = Packages.vsix


class TestOpenVsxLookups:
    def test_a_release_open_vsx_does_not_hold_is_refused_with_the_terms(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def missing(url: str) -> Any:
            raise RegistryError("404")

        monkeypatch.setattr(OpenVsx, "_json", staticmethod(missing))
        with pytest.raises(InstallRefused, match=r"pub.ext 1.0 is not on Open VSX \(404\)"):
            VscodePlanner.signed("pub.ext", "1.0")

    def test_a_release_built_per_platform_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            OpenVsx, "_json", staticmethod(lambda url: {"targetPlatform": "linux-x64"})
        )
        with pytest.raises(InstallRefused, match=r"built per platform"):
            VscodePlanner.signed("pub.ext", "1.0")

    def test_a_universal_release_is_the_package_open_vsx_signed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            OpenVsx, "_json", staticmethod(lambda url: {"targetPlatform": "universal"})
        )
        monkeypatch.setattr(
            OpenVsxSignature, "signed_package", staticmethod(lambda name, version: (b"p", "sig"))
        )
        assert VscodePlanner.signed("pub.ext", "1.0") == (b"p", "sig")

    def test_an_extension_open_vsx_does_not_list_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def missing(url: str) -> Any:
            raise RegistryError("404")

        monkeypatch.setattr(OpenVsx, "_json", staticmethod(missing))
        with pytest.raises(InstallRefused, match=r"pub.ext is not on Open VSX \(404\)"):
            VscodePlanner.latest("pub.ext")

    @pytest.mark.parametrize("document", [{}, {"version": 3}, {"version": "!!"}])
    def test_an_answer_with_no_usable_version_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, document: dict[str, Any]
    ) -> None:
        monkeypatch.setattr(OpenVsx, "_json", staticmethod(lambda url: document))
        with pytest.raises(InstallRefused, match=r"is not on Open VSX"):
            VscodePlanner.latest("pub.ext")

    def test_the_newest_version_is_the_one_listed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(OpenVsx, "_json", staticmethod(lambda url: {"version": "2.1.0"}))
        assert VscodePlanner.latest("pub.ext") == "2.1.0"


class TestAnExtensionsNeeds:
    def test_a_manifest_larger_than_any_real_one_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(VscodePlanner, "MAX_MANIFEST", 4)
        with pytest.raises(InstallRefused, match=r"manifest larger than any real one"):
            VscodePlanner.needs(vsix({"name": "x"}))

    def test_dependencies_and_packs_are_listed_and_other_entries_are_not(self) -> None:
        manifest = {"extensionDependencies": ["a.b", 3], "extensionPack": ["c.d"]}
        assert VscodePlanner.needs(vsix(manifest)) == ["a.b", "c.d"]


class TestOneResolution:
    def test_more_extensions_than_the_limit_are_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(VscodePlanner, "MAX_EXTENSIONS", 1)
        run = _Run(tmp_path, lambda n, v: (vsix({}), "sig"), lambda n: "1.0")
        run.add("a.one", 0)
        with pytest.raises(InstallRefused, match=r"more than 1 extensions would be installed"):
            run.add("b.two", 0)

    def test_a_version_that_is_not_one_is_refused(self, tmp_path: Path) -> None:
        run = _Run(tmp_path, lambda n, v: (vsix({}), "sig"), lambda n: "1.0")
        with pytest.raises(InstallRefused, match=r"is not a version"):
            run.add("a.one@!!", 0)


class TestCasksBesideFormulae:
    def test_a_cask_nobody_asked_for_is_not_a_refusal(self) -> None:
        document = {"formulae": [{"name": "a"}], "casks": [{"token": "other"}]}
        assert list(HomebrewPlanner.formulae(document, ["a"])) == ["a"]
