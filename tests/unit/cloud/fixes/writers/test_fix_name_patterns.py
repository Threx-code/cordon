"""What the fixers' name and path patterns accept and refuse: written without nested unbounded repeats, so they must read exactly the
names they read before (an OCI repository, an image name, a Git host path, a CRAN subdirectory, a forge archive address)."""

from __future__ import annotations

import re

import pytest

from cordon_scanner.cloud.fix_builders.git_host import GitHost
from cordon_scanner.cloud.fix_builders.infra.oci import REPOSITORY
from cordon_scanner.cloud.fix_writers.cran import SUBDIR
from cordon_scanner.cloud.fix_writers.infra.image import ImageWriter
from cordon_scanner.ecosystems.packages.nix import FlakeRef


class Cases:
    @staticmethod
    def check(pattern: re.Pattern[str], accepted: list[str], refused: list[str]) -> None:
        assert [t for t in accepted if not pattern.match(t)] == []
        assert [t for t in refused if pattern.match(t)] == []


class TestTheNamePatterns:
    def test_an_oci_repository_is_lowercase_parts_joined_by_one_separator(self) -> None:
        Cases.check(
            REPOSITORY,
            ["a", "library/nginx", "org/team/app-1", "a.b", "a_b", "a__b", "a---b", "x/y.z/w"],
            ["", "A", "a//b", "/a", "a/", "a-", "-a", "a._b", "a___b", "a b", "a/B"],
        )

    def test_an_image_name_is_lowercase_parts_joined_by_one_separator(self) -> None:
        Cases.check(
            ImageWriter.NAME,
            ["nginx", "library/nginx", "host:5000/img", "a.b-c_d", "a/b/c"],
            ["", "Nginx", "a//b", "a::b", "-a", "a-", "a b"],
        )

    def test_a_git_host_path_is_segments_of_name_characters(self) -> None:
        Cases.check(
            GitHost.PATH,
            ["a", "a/b", "grp/sub/repo.git", "a@b/c+d~e", "x_y/z-w"],
            ["", "/a", "a/", "a//b", "a b", "a?x", "a#b"],
        )

    def test_a_cran_subdirectory_is_empty_or_names_that_climb_nowhere(self) -> None:
        Cases.check(
            SUBDIR,
            ["", "pkg", "a/b", "a/b.c/d-e_f"],
            ["/a", "a/", "a//b", ".", "..", "../a", "a/..", "a/../b", "./a", "a/./b", "a b"],
        )

    def test_names_of_the_longest_length_are_taken_and_one_more_is_not(self) -> None:
        assert SUBDIR.match("a" * 100)
        assert not SUBDIR.match("a" * 101)
        assert SUBDIR.match("/".join(["a" * 100] * 3))


class TestAForgeArchiveAddress:
    @pytest.mark.parametrize(
        ("url", "name"),
        [
            ("https://codeberg.org/owner/repo/archive/v1.tar.gz", "repo"),
            ("https://git.example.org/api/v1/repos/owner/repo/archive/abc.tar.gz", "repo"),
            ("https://gitlab.com/group/sub/repo/-/archive/v1/repo-v1.tar.gz", "repo"),
            ("https://h.example/a/b/c/d/archive/main.zip", "d"),
        ],
    )
    def test_the_repository_is_the_segment_before_the_archive(self, url: str, name: str) -> None:
        found = FlakeRef.FORGE_ARCHIVE.match(url)
        assert found is not None and found.group(1) == name

    @pytest.mark.parametrize(
        "url",
        [
            "https://h.example/repo/archive/v1.tar.gz",
            "http://h.example/o/repo/archive/v1.tar.gz",
            "https://h.example/o/repo/archive/v1/extra",
            "https://h.example/o/repo",
            "https://h.example/o//repo/archive/v1",
        ],
    )
    def test_anything_else_is_not_one(self, url: str) -> None:
        assert FlakeRef.FORGE_ARCHIVE.match(url) is None
