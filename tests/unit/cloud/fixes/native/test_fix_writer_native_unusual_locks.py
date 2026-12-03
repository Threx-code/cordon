"""The CocoaPods and Nix fix writers on locks that are not what a move needs: a pod's checksum missing or its repository
unnamed, a Podfile that holds no pin or a lock with no Podfile checksum, a flake lock that is not JSON, one whose input
is written in a flake.nix that is not there, and the inputs a lock names in each of its forms."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.fix_writers.native.nix import FlakeInputs
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from kits.cloudfixkit import FixWriterKit as Kit

SHA1 = "c" * 40
OLD_REV, NEW_REV = "a" * 40, "b" * 40


class TestCocoapods:
    def lock(self, *, repo: bool = True, checksum: bool = True, podfile: bool = True) -> str:
        parts = ["PODS:\n  - Pod (1.0.0)\n\nDEPENDENCIES:\n  - Pod\n\n"]
        parts.append(
            "SPEC REPOS:\n  trunk:\n    - Pod\n\n" if repo else "SPEC REPOS:\n    - Pod\n\n"
        )
        if checksum:
            parts.append(f"SPEC CHECKSUMS:\n  Pod: {'d' * 40}\n\n")
        if podfile:
            parts.append(f"PODFILE CHECKSUM: {'e' * 40}\n\n")
        return "".join(parts) + "COCOAPODS: 1.15.0\n"

    def options(self, **payload: Any) -> dict[str, Any]:
        return {
            **Kit.options("cocoapods", "Pod", "1.0.0", "1.0.1", {"checksum": SHA1, **payload}),
            "branch": "cordon/fix-Pod-1.0.1",
        }

    def apply(self, folder: Path) -> list[str]:
        return DependencyFixer.apply(folder, FixSpec.from_options(self.options()))

    def test_a_dependency_list_that_is_not_pods_and_their_requirements_is_refused(self) -> None:
        with pytest.raises(FixRefused, match=r"malformed"):
            FixSpec.from_options(self.options(dependencies_from={"Pod": "1.0"}))

    def test_a_lock_with_no_checksum_for_the_pod_is_refused(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"Podfile.lock": self.lock(checksum=False)})
        with pytest.raises(FixRefused, match=r"no SPEC CHECKSUMS entry for Pod"):
            self.apply(tmp_path)

    def test_a_pod_listed_before_any_repository_is_not_from_the_public_one(
        self, tmp_path: Path
    ) -> None:
        Kit.put(tmp_path, {"Podfile.lock": self.lock(repo=False)})
        with pytest.raises(FixRefused, match=r"does not come from the public spec repository"):
            self.apply(tmp_path)

    def test_a_podfile_without_an_exact_pin_is_left_as_it_is(self, tmp_path: Path) -> None:
        podfile = "target 'App' do\n  pod 'Pod', '~> 1.0'\nend\n"
        Kit.put(tmp_path, {"Podfile.lock": self.lock(), "Podfile": podfile})
        assert self.apply(tmp_path) == ["Podfile.lock"]
        assert Kit.get(tmp_path, "Podfile") == podfile

    def test_a_pin_moves_with_a_lock_that_records_no_podfile_checksum(self, tmp_path: Path) -> None:
        Kit.put(
            tmp_path,
            {
                "Podfile.lock": self.lock(podfile=False),
                "Podfile": "target 'App' do\n  pod 'Pod', '1.0.0'\nend\n",
            },
        )
        assert sorted(self.apply(tmp_path)) == ["Podfile", "Podfile.lock"]
        assert "'1.0.1'" in Kit.get(tmp_path, "Podfile")
        assert "PODFILE CHECKSUM" not in Kit.get(tmp_path, "Podfile.lock")


class TestFlakeInputs:
    @pytest.mark.parametrize(
        ("locked", "named"),
        [
            ({"type": "git", "url": "https://example.test/owner/repo.git"}, "owner/repo"),
            ({"type": "git", "url": "ssh://example.test/owner/repo.git"}, ""),
            ({"type": "git", "url": "https:///owner/repo"}, ""),
            ({"type": "github", "owner": "owner", "repo": "repo"}, "owner/repo"),
        ],
    )
    def test_a_locked_input_is_named_by_its_owner_and_repository(
        self, locked: dict[str, Any], named: str
    ) -> None:
        assert FlakeInputs.named(locked) == named

    @pytest.mark.parametrize(
        ("locked", "host"),
        [
            ({"type": "git", "url": "https://Git.Example.test/o/r"}, "git.example.test"),
            ({"type": "gitlab", "host": "GitLab.Example.test"}, "gitlab.example.test"),
            ({"type": "github"}, ""),
        ],
    )
    def test_a_locked_input_names_the_host_it_is_not_on_by_default(
        self, locked: dict[str, Any], host: str
    ) -> None:
        assert FlakeInputs.host(locked) == host

    def test_an_input_at_another_commit_or_of_another_name_is_not_matched(self) -> None:
        mine = {"locked": {"type": "github", "owner": "o", "repo": "r", "rev": OLD_REV}}
        other = {"locked": {"type": "github", "owner": "o", "repo": "q", "rev": OLD_REV}}
        document = {"nodes": {"r": mine, "q": other}}
        assert FlakeInputs.matching(document, "o/r", OLD_REV) == [mine]


class TestNix:
    NODE: ClassVar[dict[str, Any]] = {
        "locked": {"type": "github", "owner": "o", "repo": "r", "rev": OLD_REV, "narHash": "x"},
        "original": {"type": "github", "owner": "o", "repo": "r"},
    }

    def lock(self, node: dict[str, Any] | None = None) -> str:
        document = {
            "nodes": {
                "root": {"inputs": {"r": "r"}},
                "r": node or self.NODE,
                "other": {"inputs": "none"},
            },
            "root": "root",
            "version": 7,
        }
        return json.dumps(document)

    def apply(self, folder: Path, ref: str = "v2") -> list[str]:
        payload = {"rev": NEW_REV, "ref": ref, "fallback": "budget"}
        options = Kit.options("nix", "o/r", OLD_REV, NEW_REV, payload)
        return DependencyFixer.apply(
            folder, FixSpec.from_options({**options, "branch": "cordon/fix-o-r"})
        )

    def test_a_lock_that_is_not_json_is_passed_over(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"flake.lock": "{ not json"})
        with pytest.raises(FixRefused, match=r"no flake.lock here locks"):
            self.apply(tmp_path)

    def test_an_input_that_follows_a_ref_written_in_a_flake_that_is_not_there_is_refused(
        self, tmp_path: Path
    ) -> None:
        node = {**self.NODE, "original": {**self.NODE["original"], "ref": "v1"}}
        Kit.put(tmp_path, {"flake.lock": self.lock(node)})
        with pytest.raises(FixRefused, match=r"flake.nix this repository does not hold"):
            self.apply(tmp_path)

    def test_a_node_whose_inputs_are_not_a_table_is_left_as_it_is(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"flake.lock": self.lock()})
        assert self.apply(tmp_path) == ["flake.lock"]
        document = json.loads(Kit.get(tmp_path, "flake.lock"))
        assert "r" not in document["nodes"] and document["nodes"]["other"] == {"inputs": "none"}

    def test_a_flake_string_that_names_the_input_with_another_ref_is_left_as_it_is(
        self, tmp_path: Path
    ) -> None:
        node = {**self.NODE, "original": {**self.NODE["original"], "ref": "v1"}}
        manifest = '{ inputs.r.url = "git+https://example.test/o/r?ref=v1"; inputs.q.url = "git+https://example.test/o/r-extra?ref=main"; }\n'
        Kit.put(tmp_path, {"flake.lock": self.lock(node), "flake.nix": manifest})
        assert self.apply(tmp_path) == ["flake.lock", "flake.nix"]
        text = Kit.get(tmp_path, "flake.nix")
        assert "o/r?ref=v2" in text and "o/r-extra?ref=main" in text
