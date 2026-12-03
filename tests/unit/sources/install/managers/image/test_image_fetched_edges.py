"""The container image planner and the fetched-tree guard at their edges: a flag written with its value, a manifest with no layers,
an index entry with no platform, a tool that fetches nothing, what a fetch left that is a dangling link or past the byte bound, and a
fetch that finished with nothing changed."""

from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.registries.registry_image import RegistryImage
from cordon_scanner.sources.install.managers.fetched import FetchedPlaces, FetchedTree
from cordon_scanner.sources.install.managers.image import ImageCommand, ImagePlanner
from cordon_scanner.sources.install.plan import InstallRefused


class TestImageCommands:
    def test_a_flag_written_with_its_value_takes_no_following_word(self) -> None:
        flag = sorted(ImagePlanner.LONG_FLAGS)[0]
        assert ImagePlanner._option(f"--{flag}=yes", ["next"]) == (0, "yes")

    def test_the_registry_client_is_one_for_the_named_repository(self) -> None:
        client = ImagePlanner.registry(None, "library/nginx")
        assert isinstance(client, RegistryImage) and client.repository == "library/nginx"

    def test_a_manifest_with_no_layers_is_refused(self, tmp_path: Path) -> None:
        client = types.SimpleNamespace(manifest=lambda reference: (b'{"config": {}}', "m"))
        command = ImageCommand("pull", 0, "nginx:1", "")
        with pytest.raises(
            InstallRefused, match=r"an image manifest Cordon cannot read the layers of"
        ):
            ImagePlanner.plan(command, "linux/amd64", tmp_path, lambda registry, repository: client)  # type: ignore[arg-type,return-value]

    def test_an_index_entry_with_no_platform_is_passed_over(self) -> None:
        index: dict[str, Any] = {
            "manifests": [
                "junk",
                {"digest": "sha256:" + "a" * 64},
                {
                    "digest": "sha256:" + "b" * 64,
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
            ]
        }
        assert ImagePlanner.choose(index, ("linux", "amd64", "")) == "sha256:" + "b" * 64


class TestFetchedTrees:
    def test_a_tool_that_fetches_nothing_is_not_guarded(self) -> None:
        assert FetchedTree.installs("make", ["all"]) is False

    def test_a_link_to_nothing_is_a_dangling_special_entry(self, tmp_path: Path) -> None:
        link = tmp_path / "gone"
        link.symlink_to(tmp_path / "missing")
        assert FetchedTree._entry(link, [10, 10]) == FetchedTree.SPECIAL + "dangling link"

    def test_a_file_past_the_byte_budget_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "big"
        path.write_bytes(b"xx")
        with pytest.raises(InstallRefused, match=r"holds more than"):
            FetchedTree._entry(path, [10, 1])

    def test_a_directory_the_tool_has_not_made_is_not_walked(self, tmp_path: Path) -> None:
        places = FetchedPlaces("terraform", (tmp_path / "none",), ())
        assert FetchedTree.snapshot(places) == {}

    def test_what_an_over_large_fetch_wrote_is_listed_unread(self, tmp_path: Path) -> None:
        (tmp_path / "d").mkdir()
        (tmp_path / "d" / "f").write_text("x", encoding="utf-8")
        places = FetchedPlaces("terraform", (tmp_path,), ())
        assert tmp_path / "d" / "f" in FetchedTree._entries_only(places)

    def test_a_fetch_that_changed_nothing_returns_its_exit_code_without_a_scan(
        self, tmp_path: Path
    ) -> None:
        scanned: list[Path] = []
        code = FetchedTree.run(
            "terraform",
            ["init"],
            tmp_path,
            lambda: 3,
            lambda path: scanned.append(path) or True,
            tmp_path / "scratch",
        )
        assert (code, scanned) == (3, [])
