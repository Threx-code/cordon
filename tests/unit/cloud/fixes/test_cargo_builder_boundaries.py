"""The Cargo builder against sparse-index answers built here: where each length of crate name is kept in the index, which
lines of a crate's file are releases, and how a dependency is named."""

from __future__ import annotations

import json
from typing import Any

import pytest
from test_runner_builds import BASE, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.cargo import CargoBuilder
from cordon_scanner.intel.base import PrivateRegistry

SUM = "c" * 64


class Index:
    @staticmethod
    def line(vers: str = "1.0.0", cksum: str = SUM, **fields: Any) -> str:
        return json.dumps({"vers": vers, "cksum": cksum, "deps": [], **fields})

    @staticmethod
    def versions(
        monkeypatch: pytest.MonkeyPatch, path: str, name: str, body: bytes
    ) -> tuple[dict[str, Any], FakeRegistry]:
        registry = FakeRegistry(monkeypatch, {f"/{path}": body})
        return (
            CargoBuilder(PrivateRegistry(BASE, "ACME_TOKEN")).versions(name),
            registry,
        )


class TestWhereACratesFileIs:
    @pytest.mark.parametrize(
        ("name", "path"),
        [
            ("a", "1/a"),
            ("Ab", "2/ab"),
            ("Abc", "3/a/abc"),
            ("Serde", "se/rd/serde"),
            ("ab-cd", "ab/-c/ab-cd"),
            ("a" * 64, "aa/aa/" + "a" * 64),
        ],
    )
    def test_the_index_keeps_a_crate_under_a_folder_by_the_length_of_its_lowercased_name(
        self, name: str, path: str
    ) -> None:
        assert CargoBuilder.index_path(name) == path

    def test_the_file_is_asked_for_as_text_at_that_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found, registry = Index.versions(
            monkeypatch, "3/a/abc", "abc", Index.line().encode()
        )
        assert set(found) == {"1.0.0"} and registry.asked == [
            (f"{BASE}/3/a/abc", "text/plain")
        ]

    @pytest.mark.parametrize("name", ["", "1a", "-a", "a b", "a/b", "a" * 65])
    def test_a_name_that_is_not_a_crate_name_is_refused(self, name: str) -> None:
        with pytest.raises(BuildRefused, match="not a crate name"):
            CargoBuilder(PrivateRegistry(BASE, "ACME_TOKEN")).versions(name)


class TestWhichLinesAreReleases:
    def test_a_line_that_is_not_json_an_object_a_yanked_release_or_one_without_a_checksum_is_skipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = "\n".join(
            [
                "not json",
                json.dumps([1, 2]),
                Index.line("1.0.0", yanked=True),
                Index.line("1.1.0", cksum="C" * 64),
                Index.line("1.2.0", cksum="c" * 63),
                json.dumps({"vers": "1.3.0", "deps": []}),
                Index.line("2.0.0"),
                "",
            ]
        )
        found, _ = Index.versions(monkeypatch, "1/a", "a", body.encode())
        assert set(found) == {"2.0.0"}

    def test_a_file_that_is_not_utf8_is_read_around(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = b"\xff\xfe\n" + Index.line("1.0.0").encode()
        found, _ = Index.versions(monkeypatch, "1/a", "a", body)
        assert set(found) == {"1.0.0"}

    def test_a_dependency_is_named_by_its_package_when_it_is_renamed_and_dev_dependencies_are_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        deps = [
            {"name": "alias", "package": "real", "kind": "normal"},
            {"name": "plain"},
            {"name": "tool", "kind": "build"},
            {"name": "tests", "kind": "dev"},
            "text",
        ]
        found, _ = Index.versions(
            monkeypatch, "1/a", "a", Index.line("1.0.0", deps=deps).encode()
        )
        assert found["1.0.0"] == {
            "checksum": SUM,
            "dependencies": ["plain", "real", "tool"],
        }
