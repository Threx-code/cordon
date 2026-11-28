"""Every ecosystem names the release a published archive is, from the member its adapter declares, or says why no member does (`RegistryFacts.named_release`)."""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from cordon_scanner.ecosystems.registry import EcosystemRegistry, RegistryFacts
from cordon_scanner.sources.previous import Identity, PreviousRelease
from support import ROOT

CAPTURES = ROOT / "tests" / "unit" / "detect" / "supply" / "own_name_captures"
NUPKG = (
    ROOT
    / "tests"
    / "unit"
    / "intel"
    / "provenance"
    / "nuget"
    / "microsoft.netcore.targets.5.0.0.nupkg"
)


class _Kit:
    @staticmethod
    def text(name: str) -> str:
        return (CAPTURES / name).read_text(encoding="utf-8")

    @staticmethod
    def named(
        member: str, capture: str, archive: str = "release.tar.gz"
    ) -> tuple[str, str, str] | None:
        return RegistryFacts.named_release(f"{archive}!{member}", _Kit.text(capture))


class TestEveryEcosystemIsRead:
    def test_each_ecosystem_names_its_release_from_a_member_or_gives_the_reason_it_cannot(
        self,
    ) -> None:
        for ecosystem in EcosystemRegistry.all_ecosystems():
            declared = RegistryFacts.release_manifest(ecosystem.id) is not None
            reason = ecosystem.release_unnamed()
            assert declared != bool(reason), ecosystem.id
            assert declared or len(reason) >= 20, ecosystem.id

    def test_the_ecosystems_read_from_their_archives_are_the_ones_that_declare_it(self) -> None:
        assert RegistryFacts.names_its_release() == {
            "ansible", "cargo", "cocoapods", "conda", "cran", "hackage", "helm", "julia", "npm", "nuget", "pypi", "vcpkg", "vscode",
        }  # fmt: skip

    def test_the_previous_release_is_fetched_for_the_ecosystems_whose_archives_name_themselves(
        self,
    ) -> None:
        assert RegistryFacts.names_its_release() == PreviousRelease.FROM_ARCHIVE


class TestRealMembers:
    @pytest.mark.parametrize(
        ("member", "capture", "expected"),
        [
            (
                "MANIFEST.json",
                "ansible-eda-2.13.0-MANIFEST.json",
                ("ansible", "ansible.eda", "2.13.0"),
            ),
            (
                "Alamofire.podspec.json",
                "Alamofire-5.9.1.podspec.json",
                ("cocoapods", "Alamofire", "5.9.1"),
            ),
            ("info/index.json", "six-1.17.0-conda-index.json", ("conda", "six", "1.17.0")),
            ("jsonlite/DESCRIPTION", "jsonlite-2.0.0-DESCRIPTION", ("cran", "jsonlite", "2.0.0")),
            ("aeson-2.2.3.0/aeson.cabal", "aeson-2.2.3.0.cabal", ("hackage", "aeson", "2.2.3.0")),
            (
                "DataFrames/Project.toml",
                "DataFrames-Project.toml",
                ("julia", "DataFrames", "1.8.3"),
            ),
            ("zlib/vcpkg.json", "zlib-vcpkg.json", ("vcpkg", "zlib", "1.4")),
            ("package/package.json", "cdxgen-package.json", ("npm", "@cdxgen/cdxgen", "")),
            (
                "extension/package.json",
                "vscode-java-pack-0.31.2-package.json",
                ("vscode", "", "0.31.2"),
            ),
        ],
    )
    def test_a_real_manifest_names_the_release_its_ecosystem_keeps_in_it(
        self, member: str, capture: str, expected: tuple[str, str, str]
    ) -> None:
        named = _Kit.named(member, capture)
        assert named is not None
        ecosystem, name, version = named
        assert ecosystem == expected[0]
        assert name.endswith(expected[1]) and (not expected[2] or version == expected[2])

    def test_a_chart_names_its_release_by_name_and_version(self) -> None:
        named = _Kit.named("redis/Chart.yaml", "redis-Chart.yaml")
        assert named is not None and named[:2] == ("helm", "redis") and named[2][0].isdigit()

    def test_a_signed_nupkgs_root_nuspec_names_the_package(self) -> None:
        with zipfile.ZipFile(io.BytesIO(NUPKG.read_bytes())) as archive:
            member = next(n for n in archive.namelist() if n.endswith(".nuspec"))
            text = archive.read(member).decode("utf-8")
        assert RegistryFacts.named_release(f"x.nupkg!{member}", text) == (
            "nuget",
            "Microsoft.NETCore.Targets",
            "5.0.0",
        )

    def test_a_manifest_outside_an_archive_names_no_release_where_the_format_puts_it_in_one(
        self,
    ) -> None:
        assert RegistryFacts.named_release("repo/Chart.yaml", _Kit.text("redis-Chart.yaml")) is None
        assert (
            RegistryFacts.named_release("repo/Project.toml", _Kit.text("DataFrames-Project.toml"))
            is None
        )


class TestIdentifyAnArchive:
    def test_a_tarball_is_identified_by_the_member_nearest_its_root(self, tmp_path: Path) -> None:
        archive = tmp_path / "chart.tgz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, data in (
                ("redis/charts/common/Chart.yaml", b"name: common\nversion: 2.0.0\n"),
                ("redis/Chart.yaml", b"name: redis\nversion: 1.2.3\n"),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        assert PreviousRelease.identify(archive) == Identity("helm", "redis", "1.2.3")

    def test_a_zip_archive_is_identified_the_same_way(self, tmp_path: Path) -> None:
        archive = tmp_path / "six.whl"
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr("six-1.17.0.dist-info/METADATA", "Name: six\nVersion: 1.17.0\n")
        assert PreviousRelease.identify(archive) == Identity("pypi", "six", "1.17.0")

    def test_an_archive_that_names_nothing_or_cannot_be_read_is_not_identified(
        self, tmp_path: Path
    ) -> None:
        empty = tmp_path / "empty.tgz"
        with tarfile.open(empty, "w:gz"):
            pass
        assert PreviousRelease.identify(empty) is None
        broken = tmp_path / "broken.tgz"
        broken.write_bytes(gzip.compress(b"not a tar"))
        assert PreviousRelease.identify(broken) is None
