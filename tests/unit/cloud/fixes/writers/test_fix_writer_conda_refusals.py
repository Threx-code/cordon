"""conda's fix writer on payloads and lock entries it will not move: a package file that is not an object or has an unusable
name, a repository with no conda file, a lock entry at another version, one missing what a move needs, or one off the channels
the runner knows. A blank line inside an entry's dependency map is kept."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

SHARED = json.loads(
    (ROOT / "tests/unit/cloud/fixes/payloads/conda.json").read_text(encoding="utf-8")
)
OLD_URL = "https://conda.anaconda.org/conda-forge/noarch/tzdata-2026c-h151e31d_0.conda"
OLD_MD5, OLD_SHA = "0" * 32, "1" * 64


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ecosystem": "conda",
            "name": "tzdata",
            "from_version": "2026c",
            "to_version": "2026e",
            "branch": "cordon/fix-tzdata-2026e",
            "commit_message": "Bump tzdata from 2026c to 2026e",
            "payload": SHARED["payload"] if payload is None else payload,
        }

    @staticmethod
    def spec(payload: dict[str, Any] | None = None) -> FixSpec:
        return FixSpec.from_options(Kit.options(payload))

    @staticmethod
    def entry(
        *, version: str = "2026c", url: str = OLD_URL, dependencies: str = "  dependencies: {}\n"
    ) -> str:
        return (
            f"version: 1\npackage:\n- name: tzdata\n  version: {version}\n  manager: conda\n"
            f"  platform: noarch\n{dependencies}  url: {url}\n  hash:\n    md5: {OLD_MD5}\n"
            f"    sha256: {OLD_SHA}\n"
        )


class TestThePayload:
    def test_a_package_file_that_is_not_an_object_is_refused(self) -> None:
        payload = {**SHARED["payload"], "files": ["tzdata-2026e-0.conda"]}
        with pytest.raises(FixRefused, match="not an object"):
            Kit.spec(payload)

    @pytest.mark.parametrize("basename", ["tzdata 2026e.conda", "tzdata-2026e-0.zip", 7])
    def test_a_package_file_with_an_unusable_name_is_refused(self, basename: Any) -> None:
        payload = copy.deepcopy(SHARED["payload"])
        payload["files"][0]["basename"] = basename
        with pytest.raises(FixRefused, match="unusable name"):
            Kit.spec(payload)


class TestTheFiles:
    def test_a_repository_with_no_conda_file_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(FixRefused, match="no conda file here pins tzdata 2026c"):
            DependencyFixer.apply(tmp_path, Kit.spec())

    def test_a_lock_entry_at_another_version_is_left_alone(self, tmp_path: Path) -> None:
        text = Kit.entry(version="2025a")
        (tmp_path / "conda-lock.yml").write_text(text, encoding="utf-8")
        with pytest.raises(FixRefused, match="no conda file here pins"):
            DependencyFixer.apply(tmp_path, Kit.spec())
        assert (tmp_path / "conda-lock.yml").read_text(encoding="utf-8") == text

    def test_a_lock_entry_without_its_dependencies_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "conda-lock.yml").write_text(Kit.entry(dependencies=""), encoding="utf-8")
        with pytest.raises(FixRefused, match="no url, hashes or dependencies"):
            DependencyFixer.apply(tmp_path, Kit.spec())

    def test_a_lock_entry_on_an_address_the_runner_does_not_know_is_refused(
        self, tmp_path: Path
    ) -> None:
        text = Kit.entry(url="https://mirror.example/conda-forge/noarch/tzdata-2026c-0.conda")
        (tmp_path / "conda-lock.yml").write_text(text, encoding="utf-8")
        with pytest.raises(FixRefused, match="not on a channel"):
            DependencyFixer.apply(tmp_path, Kit.spec())

    def test_a_blank_line_after_the_dependency_map_stays_where_it_was(self, tmp_path: Path) -> None:
        text = Kit.entry(dependencies="  dependencies:\n    python: '>=3'\n\n")
        (tmp_path / "conda-lock.yml").write_text(text, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, Kit.spec()) == ["conda-lock.yml"]
        moved = (tmp_path / "conda-lock.yml").read_text(encoding="utf-8")
        assert "  version: 2026e\n" in moved
        assert "{}\n\n  url:" in moved
