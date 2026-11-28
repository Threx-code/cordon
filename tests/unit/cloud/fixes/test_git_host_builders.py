"""The builders that read an organisation's own git host (actions, swift, cocoapods, julia, opam, vcpkg) and its Open VSX registry
(vscode), on what real public hosts answered (`git_captures/`, with the host, commit and command of each in its CAPTURES.md): the
builders are given the answers of `git ls-remote`, `ls-tree` and `cat-file` as git printed them, and report what the platform's
own readers report for the same registries. Nothing here runs git or reaches a network.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fix_builders import BuildRefused, RunnerBuilders
from cordon_scanner.cloud.fix_builders.base import RunnerBuilder
from cordon_scanner.cloud.fix_builders.hosts.actions import ActionsBuilder
from cordon_scanner.cloud.fix_builders.hosts.cocoapods import CocoapodsBuilder
from cordon_scanner.cloud.fix_builders.hosts.julia import JuliaBuilder
from cordon_scanner.cloud.fix_builders.hosts.opam import OpamBuilder
from cordon_scanner.cloud.fix_builders.hosts.swift import SwiftBuilder
from cordon_scanner.cloud.fix_builders.hosts.vcpkg import VcpkgBuilder
from cordon_scanner.cloud.fix_builders.hosts.vscode import VscodeBuilder
from cordon_scanner.intel.base import PrivateRegistry
from support import ROOT

FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
GIT = FIXES / "git_captures"
HOST = "git.acme.test"
SECRET = "s3cr3t-token-value"
BASELINE = "ba33ef1a2fb3c6519e819cd767bb8fd1677f1323"


class Captured:
    @staticmethod
    def sha1(path: Path) -> str:
        return hashlib.sha1(
            path.read_bytes()
        ).hexdigest()  # noqa: S324 - CocoaPods' own checksum

    @staticmethod
    def text(name: str) -> str:
        return (GIT / name).read_text(encoding="utf-8")

    @staticmethod
    def bytes(name: str) -> bytes:
        return (GIT / name).read_bytes()


class FakeGit:
    """What git printed for each of its commands, by command; every command and environment it was run with is kept."""

    def __init__(
        self,
        *,
        tags: dict[str, str] | None = None,
        trees: dict[str, str] | None = None,
        blobs: dict[str, bytes] | None = None,
    ) -> None:
        self.tags, self.trees, self.blobs = tags or {}, trees or {}, blobs or {}
        self.runs: list[tuple[list[str], dict[str, str]]] = []

    def __call__(
        self, command: list[str], **keywords: Any
    ) -> subprocess.CompletedProcess[bytes]:
        self.runs.append((list(command), dict(keywords["env"])))
        words = [
            w
            for i, w in enumerate(command)
            if i == 0 or (command[i - 1] != "-c" and w != "-c")
        ]
        verb = next(
            w
            for w in words[1:]
            if w in ("ls-remote", "clone", "fetch", "ls-tree", "cat-file")
        )
        if verb in ("clone", "fetch"):
            return subprocess.CompletedProcess(command, 0, b"", b"")
        if verb == "ls-remote":
            body = self.tags.get(command[-1])
            return subprocess.CompletedProcess(
                command,
                0 if body is not None else 128,
                (body or "").encode(),
                b"" if body is not None else b"fatal: repository not found",
            )
        if verb == "ls-tree":
            tree = command[-1]
            names = self.trees.get(tree)
            if names is None:
                return subprocess.CompletedProcess(
                    command, 128, b"", b"fatal: Not a valid object name"
                )
            return subprocess.CompletedProcess(
                command,
                0,
                "\0".join(n for n in names.splitlines() if n).encode() + b"\0",
                b"",
            )
        blob = self.blobs.get(command[-1])
        if blob is None:
            return subprocess.CompletedProcess(
                command, 128, b"", b"fatal: path does not exist"
            )
        return subprocess.CompletedProcess(command, 0, blob, b"")


class Reg:
    @staticmethod
    def of(base: str = f"https://{HOST}") -> PrivateRegistry:
        return PrivateRegistry(base, "ACME_TOKEN")


class Operator:
    """The operator's token, in the variable they named."""

    @pytest.fixture(autouse=True)
    def operator_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ACME_TOKEN", SECRET)


class TestActions(Operator):
    URL = f"https://{HOST}/actions/checkout.git"

    def builder(self, fake: FakeGit | None = None) -> ActionsBuilder:
        return ActionsBuilder(
            Reg.of(),
            fake
            or FakeGit(
                tags={self.URL: Captured.text("ls-remote-tags-actions-checkout.txt")}
            ),
        )

    def test_the_tags_are_what_git_listed_and_an_annotated_one_is_the_commit_it_points_at(
        self,
    ) -> None:
        found = self.builder().versions("actions/checkout")
        assert found["v4.2.2"] == "11bd71901bbe5b1630ceea73d27597364c9af683"
        assert (
            found["v1.1.0"] == "0b496e91ec7ae4428c3ed2eeb4c3a40df431f2cc"
        ), "the tag object ec3afac is peeled to its commit"
        assert len(found) == sum(
            1
            for line in Captured.text(
                "ls-remote-tags-actions-checkout.txt"
            ).splitlines()
            if "^{}" not in line
        )

    def test_a_move_carries_the_tag_and_its_commit_and_asks_the_host_twice(
        self,
    ) -> None:
        fake = FakeGit(
            tags={self.URL: Captured.text("ls-remote-tags-actions-checkout.txt")}
        )
        builder = self.builder(fake)
        found = builder.versions("actions/checkout")
        assert builder.payload(found, "v4.2.1", "v4.2.2") == {
            "tag": "v4.2.2",
            "commit": "11bd71901bbe5b1630ceea73d27597364c9af683",
        }
        assert sum(1 for command, _ in fake.runs if "ls-remote" in command) == 2

    def test_a_tag_that_names_another_commit_the_second_time_is_refused(self) -> None:
        fake = FakeGit(
            tags={self.URL: Captured.text("ls-remote-tags-actions-checkout.txt")}
        )
        builder = self.builder(fake)
        found = builder.versions("actions/checkout")
        fake.tags[self.URL] = Captured.text(
            "ls-remote-tags-actions-checkout.txt"
        ).replace("11bd71901bbe5b1630ceea73d27597364c9af683", "f" * 40)
        with pytest.raises(BuildRefused, match="being moved"):
            builder.payload(found, "v4.2.1", "v4.2.2")

    @pytest.mark.parametrize("name", ["checkout", "a/b/c", "../x/y", "a b/c"])
    def test_a_name_that_is_not_owner_and_repository_is_refused_before_the_host_is_asked(
        self, name: str
    ) -> None:
        fake = FakeGit()
        with pytest.raises(BuildRefused):
            self.builder(fake).versions(name)
        assert fake.runs == []

    def test_a_repository_the_host_does_not_hold_is_refused_with_a_fixed_sentence(
        self,
    ) -> None:
        with pytest.raises(BuildRefused, match="does not hold this repository"):
            self.builder(FakeGit()).versions("actions/checkout")


class TestSwift(Operator):
    URL = f"https://{HOST}/apple/swift-log"

    def builder(self, fake: FakeGit | None = None) -> SwiftBuilder:
        builder = SwiftBuilder(
            Reg.of(),
            fake
            or FakeGit(tags={self.URL: Captured.text("ls-remote-tags-swift-log.txt")}),
        )
        builder.source = self.URL
        return builder

    def test_the_versions_are_the_semantic_version_tags_of_the_repository_the_dependency_came_from(
        self,
    ) -> None:
        found = self.builder().versions("apple/swift-log")
        assert found["1.9.1"] == {
            "tag": "1.9.1",
            "commit": "2778fd4e5a12a8aaa30a3ee8285f4ce54c5f3181",
        }
        assert found["1.6.0"]["tag"] == "1.6.0"
        assert all(
            entry["commit"] and len(entry["commit"]) == 40 for entry in found.values()
        )

    def test_a_move_carries_the_commit_as_the_revision_and_the_tag(self) -> None:
        builder = self.builder()
        found = builder.versions("apple/swift-log")
        assert builder.payload(found, "1.9.0", "1.9.1") == {
            "revision": "2778fd4e5a12a8aaa30a3ee8285f4ce54c5f3181",
            "tag": "1.9.1",
        }

    def test_a_v_prefixed_tag_is_the_version_without_the_v(self) -> None:
        fake = FakeGit(
            tags={
                self.URL: f"{'a' * 40}\trefs/tags/v2.0.0\n{'b' * 40}\trefs/tags/latest\n"
            }
        )
        found = self.builder(fake).versions("apple/swift-log")
        assert found == {"2.0.0": {"tag": "v2.0.0", "commit": "a" * 40}}

    def test_a_dependency_that_does_not_say_where_it_came_from_is_refused(self) -> None:
        builder = self.builder()
        builder.source = ""
        with pytest.raises(BuildRefused, match="which repository"):
            builder.versions("apple/swift-log")


class TestCocoapods(Operator):
    SPECS = f"https://{HOST}/ios/Specs.git"
    PODSPEC = "Specs/1/1/7/SDWebImage"

    def fake(self) -> FakeGit:
        return FakeGit(
            trees={
                f"HEAD:{self.PODSPEC}": Captured.text(
                    "cocoapods-specs-ls-SDWebImage.txt"
                )
            },
            blobs={
                f"HEAD:{self.PODSPEC}/{v}/SDWebImage.podspec.json": (
                    FIXES / "fix_captures" / f"cocoapods-SDWebImage-{v}.podspec.json"
                ).read_bytes()
                for v in ("5.19.1", "5.19.2")
            },
        )

    def builder(self, fake: FakeGit | None = None) -> CocoapodsBuilder:
        return CocoapodsBuilder(Reg.of(self.SPECS), fake or self.fake())

    def test_the_versions_are_the_folders_of_the_pod_in_the_sharded_spec_repository(
        self,
    ) -> None:
        found = self.builder().versions("SDWebImage")
        assert {"5.19.1", "5.19.2"} <= set(found) and len(found) == 165

    def test_the_checksum_is_the_sha1_of_the_podspec_the_host_holds(self) -> None:
        builder = self.builder()
        found = builder.versions("SDWebImage")
        payload = builder.payload(found, "5.19.1", "5.19.2")
        assert payload["checksum"] == "dfe95b2466a9823cf9f0c6d01217c06550d7b29a"
        assert (
            Captured.sha1(
                FIXES / "fix_captures" / "cocoapods-SDWebImage-5.19.2.podspec.json"
            )
            == payload["checksum"]
        )
        assert payload["dependencies_from"] == payload["dependencies_to"]

    def test_the_old_versions_checksum_is_the_one_a_real_lock_records(self) -> None:
        old = Captured.sha1(
            FIXES / "fix_captures" / "cocoapods-SDWebImage-5.19.1.podspec.json"
        )
        assert old == "40b0b4053e36c660a764958bff99eed16610acbb"

    def test_a_flat_spec_repository_is_read_too(self) -> None:
        fake = FakeGit(trees={"HEAD:Aerodramus": "0.1.1\n0.2.0\n"})
        assert set(self.builder(fake).versions("Aerodramus")) == {"0.1.1", "0.2.0"}

    def test_a_pod_the_repository_does_not_hold_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="does not know this pod"):
            self.builder().versions("NoSuchPod")

    def test_the_old_podspec_missing_leaves_its_dependencies_unknown_not_a_failure(
        self,
    ) -> None:
        fake = self.fake()
        del fake.blobs[f"HEAD:{self.PODSPEC}/5.19.1/SDWebImage.podspec.json"]
        builder = self.builder(fake)
        found = builder.versions("SDWebImage")
        assert builder.payload(found, "5.19.1", "5.19.2")["dependencies_from"] is None


class TestJulia(Operator):
    REGISTRY = f"https://{HOST}/julia/Registry.git"
    BASE = "A/Autosampler"

    def fake(self) -> FakeGit:
        return FakeGit(
            trees={
                f"HEAD:{self.BASE}": "Compat.toml\nDeps.toml\nPackage.toml\nVersions.toml\n"
            },
            blobs={
                "HEAD:Registry.toml": Captured.bytes(
                    "julia-HolyLabRegistry-Registry.toml"
                ),
                f"HEAD:{self.BASE}/Versions.toml": Captured.bytes(
                    "julia-HolyLabRegistry-Autosampler-Versions.toml"
                ),
                f"HEAD:{self.BASE}/Deps.toml": Captured.bytes(
                    "julia-HolyLabRegistry-Autosampler-Deps.toml"
                ),
            },
        )

    def builder(self) -> JuliaBuilder:
        return JuliaBuilder(Reg.of(self.REGISTRY), self.fake())

    def test_the_versions_and_their_tree_hashes_are_the_registrys_own(self) -> None:
        found = self.builder().versions("Autosampler")
        assert (
            found["0.1.1"]["git_tree_sha1"]
            == "9db94d070358786dcbe91b4fa3d82498ccd0f0f0"
        )
        assert (
            found["0.1.4"]["git_tree_sha1"]
            == "8e7cc984fa8ca5b087d0dd58a1e25dbb10eca808"
        )

    def test_the_dependencies_are_the_names_the_compat_range_holding_the_version_lists(
        self,
    ) -> None:
        found = self.builder().versions("Autosampler")
        assert found["0.1.1"]["deps"] == [
            "CSV",
            "DataFrames",
            "ImagineFormat",
            "ImagineInterface",
            "Mmap",
            "Random",
        ]

    def test_a_move_carries_the_target_tree_hash_and_both_dependency_lists(
        self,
    ) -> None:
        builder = self.builder()
        found = builder.versions("Autosampler")
        assert builder.payload(found, "0.1.1", "0.1.4") == {
            "git_tree_sha1": "8e7cc984fa8ca5b087d0dd58a1e25dbb10eca808",
            "dependencies_from": found["0.1.1"]["deps"],
            "dependencies_to": found["0.1.4"]["deps"],
        }

    @pytest.mark.parametrize(
        ("key", "version", "held"),
        [
            ("0", "0.21.4", True),
            ("0.21", "0.21.4", True),
            ("0.21", "0.22.0", False),
            ("0 - 0.20.0", "0.19.0", True),
            ("1.2-1.4", "1.5.0", False),
        ],
    )
    def test_a_compat_range_holds_what_juliaS_registry_says_it_holds(
        self, key: str, version: str, held: bool
    ) -> None:
        assert JuliaBuilder.holds(key, version) is held

    def test_a_package_the_registry_does_not_list_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="does not know this package"):
            self.builder().versions("NoSuchPackage")


class TestOpam(Operator):
    REPOSITORY = f"https://{HOST}/ocaml/opam-repository.git"

    def fake(self) -> FakeGit:
        return FakeGit(
            trees={"HEAD:packages/dune": Captured.text("opam-repository-ls-dune.txt")},
            blobs={
                f"HEAD:packages/dune/dune.{v}/opam": Captured.bytes(
                    f"opam-repository-dune.{v}.opam"
                )
                for v in ("3.24.2", "3.25.0")
            },
        )

    def builder(self) -> OpamBuilder:
        return OpamBuilder(Reg.of(self.REPOSITORY), self.fake())

    def test_the_versions_are_the_package_folders_of_the_repository(self) -> None:
        found = self.builder().versions("dune")
        assert {"3.24.2", "3.25.0", "3.5.0"} <= set(found) and len(found) == 32

    def test_the_source_and_checksums_are_those_of_the_new_versions_opam_file(
        self,
    ) -> None:
        builder = self.builder()
        found = builder.versions("dune")
        payload = builder.payload(found, "3.24.2", "3.25.0")
        assert (
            payload["src"]
            == "https://github.com/ocaml/dune/releases/download/3.25.0/dune-3.25.0.tbz"
        )
        assert (
            payload["checksums"][0]
            == "sha256=1d706779fa8405769a1ae667e4baaf4220ed87ec9d8be9d4fea0cf75bd79013b"
        )
        assert payload["checksums"][1].startswith("sha512=5a03cac7")

    def test_the_dependencies_are_the_package_names_without_versions_or_conditions(
        self,
    ) -> None:
        builder = self.builder()
        found = builder.versions("dune")
        payload = builder.payload(found, "3.24.2", "3.25.0")
        assert "ocaml" in payload["dependencies_to"] and all(
            name.isascii() for name in payload["dependencies_to"]
        )
        assert set(payload["dependencies_from"]) - set(payload["dependencies_to"]) == {
            "uutf"
        }, "dune 3.24.2 depends on uutf and 3.25.0 does not: the real files differ, and the writer refuses such a move"
        assert not set(payload["dependencies_to"]) - set(payload["dependencies_from"])

    def test_an_opam_file_with_no_url_section_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="no url section"):
            OpamBuilder.source('opam-version: "2.0"\n')

    def test_a_package_the_repository_does_not_hold_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="does not know this package"):
            self.builder().versions("nosuchpackage")


class TestVcpkg(Operator):
    REGISTRY = f"https://{HOST}/vcpkg/registry.git"

    def builder(self, facts: dict[str, Any] | None = None) -> VcpkgBuilder:
        fake = FakeGit(
            blobs={
                f"{BASELINE}:versions/z-/zlib.json": Captured.bytes(
                    "vcpkg-versions-z-zlib.json"
                )
            }
        )
        builder = VcpkgBuilder(Reg.of(self.REGISTRY), fake)
        builder.facts = {"baseline": BASELINE} if facts is None else facts
        return builder

    def test_the_versions_are_those_of_the_database_at_the_projects_baseline_with_their_scheme_and_port_version(
        self,
    ) -> None:
        found = self.builder().versions("zlib")
        assert found["1.3.2"] == {
            "scheme": "version",
            "port_version": 3,
        }, "the highest port version of a version is kept"
        assert found["1.4"] == {"scheme": "version", "port_version": 0}

    def test_a_move_carries_the_scheme_the_version_and_the_port_version(self) -> None:
        builder = self.builder()
        found = builder.versions("zlib")
        assert builder.payload(found, "1.3.2", "1.4") == {
            "scheme": "version",
            "version": "1.4",
            "port_version": 0,
        }

    def test_the_baseline_is_fetched_before_it_is_read(self) -> None:
        builder = self.builder()
        builder.versions("zlib")
        verbs = [
            next(w for w in command if w in ("clone", "fetch", "cat-file"))
            for command, _ in builder.git.run.runs
        ]
        assert verbs == ["clone", "fetch", "cat-file"]

    @pytest.mark.parametrize(
        "facts", [{}, {"baseline": "main"}, {"baseline": "z" * 40}]
    )
    def test_without_a_baseline_no_version_is_offered_and_git_is_not_run(
        self, facts: dict[str, Any]
    ) -> None:
        builder = self.builder(facts)
        with pytest.raises(BuildRefused, match="baseline"):
            builder.versions("zlib")
        assert builder.git.run.runs == []


class TestVscode(Operator):
    def test_the_versions_are_the_registrys_own_listing_without_its_latest_alias(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []
        body = Captured.bytes("openvsx-Catppuccin-catppuccin-vsc.json")
        monkeypatch.setattr(
            RunnerBuilder,
            "read",
            lambda self, url, accept="application/json": asked.append(url) or body,
        )
        builder = VscodeBuilder(Reg.of(f"https://{HOST}/openvsx"))
        found = builder.versions("Catppuccin.catppuccin-vsc")
        assert "3.19.0" in found and "latest" not in found
        assert asked == [f"https://{HOST}/openvsx/api/Catppuccin/catppuccin-vsc"]
        assert builder.payload(found, "3.18.0", "3.19.0") == {}

    @pytest.mark.parametrize("name", ["catppuccin", "a.b.c", "../x.y", "a b.c"])
    def test_a_name_that_is_not_an_extension_id_is_refused(self, name: str) -> None:
        with pytest.raises(BuildRefused):
            VscodeBuilder(Reg.of()).versions(name)


class TestTheTable(Operator):
    def test_each_of_the_eight_is_in_the_runners_builders(self) -> None:
        eight = {
            "actions",
            "swift",
            "cocoapods",
            "julia",
            "opam",
            "vcpkg",
            "vscode",
            "nix",
        }
        assert eight <= set(RunnerBuilders.TABLE)
        assert {
            e: b for e, b in RunnerBuilders.TABLE.items() if e in eight
        }.keys() == eight


class TestTheCaptures:
    def test_the_open_vsx_listing_is_json_and_the_table_is_there(self) -> None:
        assert json.loads(Captured.text("openvsx-Catppuccin-catppuccin-vsc.json"))[
            "allVersions"
        ]
        assert Path(GIT / "CAPTURES.md").is_file()
