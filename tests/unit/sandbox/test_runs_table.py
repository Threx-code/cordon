"""The detonation run table (`cordon_sandbox/runs.py`): every ecosystem has an install in a pinned image, or is one of the three in `observe.py`."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from cordon_sandbox import runs as runs_module
from cordon_sandbox.observe import BASE_IMAGES
from cordon_sandbox.runs import EcosystemRuns, Run
from cordon_scanner.ecosystems.registry import EcosystemRegistry

IN_OBSERVE = {"npm", "pypi", "rubygems"}
DIGEST = re.compile(r"^[a-z0-9./_-]+@sha256:[0-9a-f]{64}$")


class TestEveryEcosystemHasARun:
    def test_the_table_and_observe_together_hold_exactly_the_scanners_ecosystems(
        self,
    ) -> None:
        assert set(EcosystemRuns.TABLE) | IN_OBSERVE == set(EcosystemRegistry.BY_ID)
        assert not set(EcosystemRuns.TABLE) & IN_OBSERVE
        assert set(BASE_IMAGES) >= IN_OBSERVE

    @pytest.mark.parametrize("ecosystem", sorted(EcosystemRuns.TABLE))
    def test_each_run_names_a_pinned_image_and_installs_the_artefact(
        self, ecosystem: str
    ) -> None:
        run = EcosystemRuns.TABLE[ecosystem]
        assert DIGEST.match(run.image), run.image
        assert any(
            "{artifact}" in part for part in run.install
        ), "the install never names the artefact"
        assert run.runtime in {"perl", "python3", "ruby", "node"}
        assert run.tracer in {"apt", "apk", "nix"}

    @pytest.mark.parametrize("ecosystem", sorted(EcosystemRuns.TABLE))
    def test_a_gap_is_a_sentence_and_the_toolchain_is_hosts(
        self, ecosystem: str
    ) -> None:
        run = EcosystemRuns.TABLE[ecosystem]
        assert all(len(gap) >= 20 for gap in run.gaps), run.gaps
        assert all(
            "." in host and "/" not in host for host in run.toolchain
        ), run.toolchain

    def test_a_run_that_refuses_root_names_its_user(self) -> None:
        users = {e: r.user for e, r in EcosystemRuns.TABLE.items() if r.user}
        assert {"opam", "cocoapods", "homebrew", "bazel"} == set(users)

    def test_a_run_with_no_first_use_runs_the_package_in_its_install(self) -> None:
        installs_only = {e for e, r in EcosystemRuns.TABLE.items() if not r.first_use}
        assert {
            "cargo",
            "conda",
            "cran",
            "hackage",
            "hex",
            "composer",
            "swift",
            "vcpkg",
        } <= installs_only
        assert {
            "gomod",
            "maven",
            "gradle",
            "pub",
            "nuget",
            "terraform",
            "helm",
            "ansible",
            "actions",
            "image",
            "vscode",
        } & installs_only == set()

    def test_the_vcpkg_checkout_is_pinned_by_commit_never_by_tag(self) -> None:
        prep = " ".join(EcosystemRuns.TABLE["vcpkg"].prep)
        assert re.search(
            r"git fetch -q --depth 1 https://github\.com/microsoft/vcpkg [0-9a-f]{40} ",
            prep,
        )
        assert "--branch" not in prep and "git clone" not in prep

    @pytest.mark.parametrize("ecosystem", ["conan", "ansible"])
    def test_a_pip_installed_tool_is_installed_by_hash_with_every_dependency_pinned(
        self, ecosystem: str
    ) -> None:
        (prep,) = EcosystemRuns.TABLE[ecosystem].prep
        assert "--require-hashes --no-deps" in prep
        name = {"conan": "conan", "ansible": "ansible-core"}[ecosystem]
        lock = (Path(runs_module.__file__).parent / "locks" / f"{name}.txt").read_text(
            encoding="utf-8"
        )
        assert re.search(rf"^{name}==\d+(\.\d+)+ \\$", lock, re.M)
        entries = re.findall(
            r"^\S+==\S+ \\$(?:\n    --hash=sha256:[0-9a-f]{64}(?: \\)?)+", lock, re.M
        )
        assert entries and len(entries) == len(re.findall(r"^\S+==", lock, re.M))

    def test_a_run_is_plain_data(self) -> None:
        with pytest.raises(AttributeError):
            EcosystemRuns.TABLE["cargo"].image = "x"  # type: ignore[misc]
        assert isinstance(EcosystemRuns.TABLE["cargo"], Run)
