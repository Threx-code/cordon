"""CRAN's fix writer: a CRAN entry of renv.lock gets the new version and renv's hash, an exact dependency in a DESCRIPTION
moves; an entry from another source, a range and another package do not."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

HASH_OLD, HASH_NEW = "a" * 32, "b" * 32


class Kit:
    @staticmethod
    def options(**over: Any) -> dict[str, Any]:
        payload = {"hash": HASH_NEW, "requirements": []}
        payload.update(over)
        return {
            "ecosystem": "cran",
            "name": "R6",
            "from_version": "2.5.0",
            "to_version": "2.5.1",
            "branch": "cordon/fix-R6-2.5.1",
            "commit_message": "Bump R6 from 2.5.0 to 2.5.1",
            "payload": payload,
        }

    @staticmethod
    def lock(**over: Any) -> str:
        entry = {
            "Package": "R6",
            "Version": "2.5.0",
            "Source": "Repository",
            "Repository": "CRAN",
            "Hash": HASH_OLD,
        }
        entry.update(over)
        other = {
            "Package": "R6extra",
            "Version": "2.5.0",
            "Source": "Repository",
            "Repository": "CRAN",
            "Hash": HASH_OLD,
        }
        document = {"R": {"Version": "4.3.0"}, "Packages": {"R6": entry, "R6extra": other}}
        return json.dumps(document, indent=2) + "\n"

    @staticmethod
    def github_options(**over: Any) -> dict[str, Any]:
        remote = {
            "type": "github",
            "host": "api.github.com",
            "username": "r-lib",
            "repo": "R6",
            "subdir": "",
            "ref": "v2.5.1",
            "sha": SHA_NEW,
        }
        remote.update(over)
        return {
            **Kit.options(),
            "from_version": "2.5.0",
            "payload": {"hash": HASH_NEW, "requirements": [], "remote": remote},
        }

    @staticmethod
    def github_lock(**over: Any) -> str:
        entry = {
            "Package": "R6",
            "Version": "2.5.0",
            "Source": "GitHub",
            "RemoteType": "github",
            "RemoteHost": "api.github.com",
            "RemoteUsername": "r-lib",
            "RemoteRepo": "R6",
            "RemoteRef": "v2.5.0",
            "RemoteSha": SHA_OLD,
            "Hash": HASH_OLD,
        }
        entry.update(over)
        return json.dumps({"R": {"Version": "4.3.0"}, "Packages": {"R6": entry}}, indent=2) + "\n"


class TestCran:
    def test_the_cran_entry_gets_the_new_version_and_hash_and_another_package_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "renv.lock").write_text(Kit.lock(), encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == ["renv.lock"]
        packages = json.loads((tmp_path / "renv.lock").read_text(encoding="utf-8"))["Packages"]
        assert (packages["R6"]["Version"], packages["R6"]["Hash"]) == ("2.5.1", HASH_NEW)
        assert (packages["R6extra"]["Version"], packages["R6extra"]["Hash"]) == ("2.5.0", HASH_OLD)

    @pytest.mark.parametrize("over", [{"Source": "GitHub"}, {"Repository": "BioCsoft"}])
    def test_an_entry_that_is_not_from_cran_is_not_touched(
        self, tmp_path: Path, over: dict
    ) -> None:
        (tmp_path / "renv.lock").write_text(Kit.lock(**over), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins R6 2\.5\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    def test_an_exact_dependency_in_a_description_moves_and_a_range_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "renv.lock").write_text(Kit.lock(), encoding="utf-8")
        (tmp_path / "DESCRIPTION").write_text(
            "Package: app\nImports: R6 (== 2.5.0),\n    R6extra (== 2.5.0), cli (>= 2.5.0)\nSuggests: R6 (>= 2.5.0)\n",
            encoding="utf-8",
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        text = (tmp_path / "DESCRIPTION").read_text(encoding="utf-8")
        assert "R6 (== 2.5.1)," in text and "R6extra (== 2.5.0)" in text and "R6 (>= 2.5.0)" in text

    def test_nothing_that_pins_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "renv.lock").write_text(Kit.lock(Version="2.4.0"), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins R6 2\.5\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize("over", [{"hash": "short"}, {"hash": "B" * 32}, {"hash": None}])
    def test_a_hash_that_is_not_an_md5_is_refused(self, over) -> None:
        with pytest.raises(FixRefused, match=r"MD5"):
            FixSpec.from_options(Kit.options(**over))

    def test_the_hash_the_platform_derives_from_the_description_cran_serves_is_written(
        self, tmp_path: Path
    ) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/cran.json").read_text(encoding="utf-8")
        )
        (tmp_path / "renv.lock").write_text(Kit.lock(), encoding="utf-8")
        document = Kit.options()
        document["payload"] = shared["payload"]
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        assert (
            json.loads((tmp_path / "renv.lock").read_text(encoding="utf-8"))["Packages"]["R6"][
                "Hash"
            ]
            == shared["payload"]["hash"]
        )


SHA_OLD, SHA_NEW = "1" * 40, "f00e6b10e5500b3186a9c8983ab44f73594a661c"


class TestCranGitHub:
    def test_a_github_entry_takes_the_new_version_ref_commit_and_hash(self, tmp_path: Path) -> None:
        (tmp_path / "renv.lock").write_text(Kit.github_lock(), encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.github_options())) == [
            "renv.lock"
        ]
        entry = json.loads((tmp_path / "renv.lock").read_text(encoding="utf-8"))["Packages"]["R6"]
        assert (entry["Version"], entry["RemoteRef"], entry["RemoteSha"], entry["Hash"]) == (
            "2.5.1",
            "v2.5.1",
            SHA_NEW,
            HASH_NEW,
        )
        assert entry["RemoteUsername"] == "r-lib" and entry["Source"] == "GitHub"

    @pytest.mark.parametrize(
        "over",
        [
            {"RemoteUsername": "someone"},
            {"RemoteRepo": "other"},
            {"RemoteSubdir": "pkg"},
            {"RemoteHost": "ghe.example"},
        ],
    )
    def test_an_entry_from_another_repository_host_or_subdirectory_is_not_touched(
        self, tmp_path: Path, over: dict
    ) -> None:
        (tmp_path / "renv.lock").write_text(Kit.github_lock(**over), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins R6 2\.5\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.github_options()))

    def test_a_cran_entry_is_not_moved_by_a_github_fix_and_a_github_entry_not_by_a_cran_fix(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "renv.lock").write_text(Kit.lock(), encoding="utf-8")
        with pytest.raises(FixRefused):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.github_options()))
        (tmp_path / "renv.lock").write_text(Kit.github_lock(), encoding="utf-8")
        with pytest.raises(FixRefused):
            DependencyFixer.apply(
                tmp_path, FixSpec.from_options({**Kit.options(), "from_version": "2.5.0"})
            )

    @pytest.mark.parametrize(
        "over",
        [
            {"host": "evil.example"},
            {"sha": "abc"},
            {"ref": "../x"},
            {"username": "-x"},
            {"subdir": "../x"},
            {"type": "git"},
        ],
    )
    def test_a_remote_that_is_not_a_plain_github_one_is_refused(self, over: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.github_options(**over))
