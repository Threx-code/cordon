"""The conda builder against channel documents built here: how the channel is named from the registry address, which rows
of a platform's repodata are offered, and the limit on the files carried for one version.
"""

from __future__ import annotations

from typing import Any

import pytest
from test_runner_builds import BASE, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders import conda as conda_module
from cordon_scanner.cloud.fix_builders.conda import CondaBuilder
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.intel.registries.registry_client import RegistryError

MD5 = "a" * 32
SHA = "b" * 64


class Rows:
    @staticmethod
    def row(
        version: str = "1.0", build: str = "py_0", **changes: Any
    ) -> dict[str, Any]:
        return {
            "name": "pkg",
            "version": version,
            "build": build,
            "build_number": 0,
            "md5": MD5,
            "sha256": SHA,
            "size": 10,
            "depends": ["python"],
            **changes,
        }

    @staticmethod
    def builder(base: str = BASE) -> CondaBuilder:
        return CondaBuilder(PrivateRegistry(base, "ACME_TOKEN"))

    @staticmethod
    def serve(
        monkeypatch: pytest.MonkeyPatch,
        packages: dict[str, Any],
        conda: dict[str, Any] | None = None,
    ) -> None:
        FakeRegistry(
            monkeypatch,
            {
                "/noarch/repodata.json": {
                    "packages": packages,
                    "packages.conda": conda or {},
                }
            },
        )


class TestTheChannel:
    @pytest.mark.parametrize(
        ("base", "channel"),
        [
            (BASE, "repo"),
            (BASE + "/", "repo"),
            ("https://registry.acme.example/a/" + "c" * 64, "c" * 64),
            ("https://h.example/0", "0"),
        ],
    )
    def test_the_last_path_segment_is_the_channel(
        self, base: str, channel: str
    ) -> None:
        assert Rows.builder(base).channel() == channel

    @pytest.mark.parametrize("last", ["Repo", "-x", "c" * 65, "a b"])
    def test_a_last_segment_that_is_not_a_channel_name_is_refused(
        self, last: str
    ) -> None:
        with pytest.raises(BuildRefused, match="does not end in a conda channel name"):
            Rows.builder(f"https://registry.acme.example/x/{last}").channel()

    def test_the_versions_are_not_read_from_an_address_with_no_channel_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = FakeRegistry(monkeypatch, {})
        with pytest.raises(BuildRefused, match="conda channel name"):
            Rows.builder("https://registry.acme.example/x/Bad").versions("pkg")
        assert registry.asked == []

    def test_a_package_name_that_is_not_one_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a conda package name"):
            Rows.builder().versions("Pkg")


class TestWhichRowsAreOffered:
    def offered(
        self,
        monkeypatch: pytest.MonkeyPatch,
        packages: dict[str, Any],
        conda: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        Rows.serve(monkeypatch, packages, conda)
        return Rows.builder().versions("pkg")

    def test_a_good_row_is_offered_with_its_address_on_the_channel_whichever_way_the_base_is_written(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Rows.serve(
            monkeypatch,
            {"pkg-1.0-py_0.tar.bz2": Rows.row()},
            {"pkg-1.0-py_0.conda": Rows.row()},
        )
        for base in (BASE, BASE + "/"):
            found = Rows.builder(base).versions("pkg")["1.0"]
            assert {f["url"] for f in found} == {
                f"{BASE}/noarch/pkg-1.0-py_0.tar.bz2",
                f"{BASE}/noarch/pkg-1.0-py_0.conda",
            }
            assert found[0]["depends"] == ["python"] and found[0]["subdir"] == "noarch"

    def test_the_depends_of_a_row_that_are_not_text_are_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.offered(
            monkeypatch, {"pkg-1.0-py_0.tar.bz2": Rows.row(depends=["a", 3, None, "b"])}
        )
        assert found["1.0"][0]["depends"] == ["a", "b"]

    @pytest.mark.parametrize(
        "bad",
        [
            Rows.row(name="other"),
            Rows.row(md5=None),
            Rows.row(md5="A" * 32),
            Rows.row(md5="a" * 31),
            Rows.row(sha256=None),
            Rows.row(sha256="b" * 63),
            Rows.row(size="10"),
            Rows.row(size=True),
            Rows.row(build_number="0"),
            Rows.row(version="-1"),
            Rows.row(version="1" * 65),
            Rows.row(build="py 0"),
            Rows.row(build=""),
            Rows.row(version="2.0"),
        ],
        ids=lambda r: f"{r['name']}-{str(r['md5'])[:3]}-{str(r['sha256'])[:3]}-{r['size']}-{r['build_number']}-{r['version'][:3]}-{r['build'][:3]}",
    )
    def test_a_row_that_is_not_complete_or_not_the_packages_is_not_offered(
        self, monkeypatch: pytest.MonkeyPatch, bad: dict[str, Any]
    ) -> None:
        found = self.offered(
            monkeypatch,
            {
                "pkg-1.0-py_0.tar.bz2": bad,
                "pkg-1.0-py_1.tar.bz2": Rows.row(build="py_1"),
            },
        )
        assert [f["build"] for f in found["1.0"]] == ["py_1"]

    @pytest.mark.parametrize(
        "basename",
        [
            "other-1.0-py_0.tar.bz2",
            "pkg-1.0-py_0.zip",
            "pkg-1.0-py 0.tar.bz2",
            "pkg-1.0-py_0/x.conda",
            "pkg-1.0-py_0",
        ],
    )
    def test_a_file_name_that_is_not_a_conda_package_of_that_name_and_version_is_not_offered(
        self, monkeypatch: pytest.MonkeyPatch, basename: str
    ) -> None:
        assert self.offered(monkeypatch, {basename: Rows.row(build="py_0")}) == {}

    def test_a_row_that_is_not_an_object_is_skipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert (
            self.offered(
                monkeypatch,
                {"pkg-1.0-py_0.tar.bz2": "text", "pkg-1.0-py_1.tar.bz2": None},
            )
            == {}
        )


class TestThePlatformsOfTheChannel:
    def test_a_platform_the_channel_does_not_hold_is_skipped_and_any_other_failure_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Rows.serve(monkeypatch, {"pkg-1.0-py_0.tar.bz2": Rows.row()})
        assert set(Rows.builder().versions("pkg")) == {"1.0"}
        real = PrivateRegistries.get

        def failing(registry: Any, url: str, credential: str, **keywords: Any) -> bytes:
            if "linux-64" in url:
                raise RegistryError("the channel is on fire")
            return real(registry, url, credential, **keywords)

        monkeypatch.setattr(PrivateRegistries, "get", staticmethod(failing))
        with pytest.raises(BuildRefused, match="on fire"):
            Rows.builder().versions("pkg")


class TestTheFilesOfOneVersion:
    def found(self, count: int) -> dict[str, Any]:
        return {
            "1.0": [
                {
                    "subdir": "noarch",
                    "build_number": n,
                    "basename": f"f{n}",
                    "build": f"b{n}",
                }
                for n in range(count)
            ]
        }

    def test_up_to_the_limit_are_carried_and_one_more_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(conda_module, "MOST_FILES", 3)
        out = Rows.builder().payload(self.found(3), "0.9", "1.0")
        assert (
            out["channel"] == "repo"
            and len(out["files"]) == 3
            and out["current_builds"] == []
        )
        with pytest.raises(
            BuildRefused, match="more files for this version than a fix carries"
        ):
            Rows.builder().payload(self.found(4), "0.9", "1.0")

    def test_the_files_are_ordered_by_platform_then_newest_build_and_the_current_builds_are_listed_once(
        self,
    ) -> None:
        found = {
            "1.0": [
                {"subdir": "win-64", "build_number": 0, "basename": "w", "build": "x"},
                {"subdir": "noarch", "build_number": 1, "basename": "b", "build": "x"},
                {"subdir": "noarch", "build_number": 2, "basename": "a", "build": "x"},
            ],
            "0.9": [{"build": "z"}, {"build": "z"}, {"build": "y"}],
        }
        out = Rows.builder().payload(found, "0.9", "1.0")
        assert [f["basename"] for f in out["files"]] == ["a", "b", "w"]
        assert out["current_builds"] == ["y", "z"]
