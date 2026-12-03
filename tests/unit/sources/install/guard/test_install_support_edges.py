"""The install guard, the go planner, the verdict cache and the install registries at their edges: an empty plan, a fetch that is
refused, local code and findings that are not installed, a go module with no go.mod or a bad go.sum, where the cache lives, and
which registries are trusted or hold a token."""

from __future__ import annotations

import hashlib
import os
import subprocess
import threading
import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.sources.install.cache import VerdictCache
from cordon_scanner.sources.install.gomod import GoPlanner
from cordon_scanner.sources.install.guard import InstallGuard
from cordon_scanner.sources.install.plan import (
    InstallPlan,
    InstallRefused,
    PackageFile,
    Subprocesses,
)
from cordon_scanner.sources.install.registries import InstallRegistries
from cordon_scanner.sources.install.shims import Shims


class Built:
    @staticmethod
    def file(data: bytes = b"data", name: str = "a") -> PackageFile:
        return PackageFile(
            "npm", name, "1", f"https://registry.npmjs.org/{name}.tgz", "sha256",
            hashlib.sha256(data).digest(),
        )  # fmt: skip

    @staticmethod
    def finding(rule: str, path: str, package: str = "") -> Any:
        return types.SimpleNamespace(
            rule_id=rule, location=types.SimpleNamespace(path=path, package=package)
        )


class TestTheGuardsFetch:
    def test_an_empty_plan_fetches_nothing(self, tmp_path: Path) -> None:
        assert InstallGuard.fetch(InstallPlan("npm", []), tmp_path, lambda url, eco: b"") == {}

    def test_a_refusal_from_the_fetcher_is_raised_as_it_is(self, tmp_path: Path) -> None:
        def refuse(url: str, ecosystem: str) -> bytes:
            raise InstallRefused("not from there")

        with pytest.raises(InstallRefused, match=r"not from there"):
            InstallGuard.fetch(InstallPlan("npm", [Built.file()]), tmp_path, refuse)

    def test_a_download_that_failed_is_refused_with_its_reason(self, tmp_path: Path) -> None:
        def fail(url: str, ecosystem: str) -> bytes:
            raise OSError("reset")

        with pytest.raises(InstallRefused, match=r"could not be downloaded: reset"):
            InstallGuard.fetch(InstallPlan("npm", [Built.file()]), tmp_path, fail)


class TestTheGuardsVerdict:
    def test_local_code_the_install_would_build_blocks_under_its_own_label(
        self, tmp_path: Path
    ) -> None:
        plan = InstallPlan("npm", [])
        plan.local = [tmp_path / "mine"]
        found = Built.finding("SUSPECT.X", "mine/setup.py")
        verdict = InstallGuard.check(plan, lambda path: (found,), lambda u, e: b"", tmp_path)
        assert not verdict.ok
        assert [label.startswith(InstallGuard.LOCAL_LABEL) for label in verdict.blocking] == [True]

    def test_a_vulnerable_dependency_a_package_only_names_does_not_block(
        self, tmp_path: Path
    ) -> None:
        plan = InstallPlan("npm", [Built.file()])
        named = Built.finding("VULNERABLE.DEPENDENCY.CVE", "a.tgz!pom.xml", "pkg:maven/g/other@1.0")
        verdict = InstallGuard.check(plan, lambda path: (named,), lambda u, e: b"data", tmp_path)
        assert verdict.ok

    def test_a_vulnerable_finding_with_no_archive_path_blocks(self) -> None:
        finding = Built.finding("VULNERABLE.DEPENDENCY.CVE", "a.tgz", "pkg:maven/g/a@1.0")
        assert InstallGuard._installs(finding, set()) is True


class TestTheGoPlanner:
    @staticmethod
    def runner(code: int = 0, out: str = "", err: str = "") -> Any:
        def run(argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
            return subprocess.CompletedProcess(argv, code, out, err)

        return run

    def test_a_directory_with_no_go_mod_has_no_module(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no go.mod here"):
            GoPlanner.module("get", [], self.runner(), "go", tmp_path)

    def test_a_resolve_that_failed_restores_the_files_and_says_why(self, tmp_path: Path) -> None:
        (tmp_path / "go.mod").write_text("module m\n", encoding="utf-8")
        (tmp_path / "go.sum").write_text("kept\n", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"go could not resolve the build:\nproxy down"):
            GoPlanner.module("get", ["x"], self.runner(code=1, err="proxy down"), "go", tmp_path)
        assert (tmp_path / "go.sum").read_text(encoding="utf-8") == "kept\n"

    def test_a_go_sum_with_an_unreadable_hash_is_refused_and_the_sum_the_resolve_wrote_removed(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "go.mod").write_text("module m\n", encoding="utf-8")

        def run(argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
            (cwd / "go.sum").write_text("example.com/m v1.0.0 h1:bad\n", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "example.com/m v1.0.0\n", "")

        with pytest.raises(InstallRefused, match=r"unreadable hash for example.com/m v1.0.0"):
            GoPlanner.module("mod", [], run, "go", tmp_path)
        assert not (tmp_path / "go.sum").exists()


class TestWhereTheVerdictsAreKept:
    def test_the_cache_directory_variable_names_the_place(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("CORDON_INSTALL_CACHE", raising=False)
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path))
        assert VerdictCache.default("id").root == tmp_path / "install-verdicts"

    def test_the_xdg_cache_is_used_under_a_cordon_folder(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("CORDON_INSTALL_CACHE", raising=False)
        monkeypatch.delenv("CORDON_CACHE_DIR", raising=False)
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        assert VerdictCache.default("id").root == tmp_path / "cordon" / "install-verdicts"

    def test_without_either_the_homes_cache_is_used(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("CORDON_INSTALL_CACHE", raising=False)
        monkeypatch.delenv("CORDON_CACHE_DIR", raising=False)
        monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))  # the home directory on Windows
        assert (
            VerdictCache.default("id").root == tmp_path / ".cache" / "cordon" / "install-verdicts"
        )

    def test_a_cache_that_cannot_be_written_remembers_nothing_and_does_not_fail(
        self, tmp_path: Path
    ) -> None:
        blocker = tmp_path / "file"
        blocker.write_text("x", encoding="utf-8")
        cache = VerdictCache(blocker / "inside", "id")
        cache.remember(["k"])
        assert cache.clean("k") is False


class TestTheInstallRegistries:
    def test_the_token_variable_of_the_environment_is_read_when_none_is_given(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CORDON_REGISTRY_TOKENS", "https://r.example/p=TOK")
        seen: list[Any] = []
        monkeypatch.setattr(
            PrivateRegistries, "parse", staticmethod(lambda given: seen.append(list(given)) or ())
        )
        InstallRegistries.configured()
        assert seen == [["https://r.example/p=TOK"]]

    def test_an_ecosystem_with_no_public_registry_trusts_no_host(self) -> None:
        assert InstallRegistries.trusts("no-such-ecosystem", "registry.example") is False
        assert InstallRegistries.public("no-such-ecosystem") == frozenset()

    def test_a_private_registry_with_no_token_set_is_refused_by_variable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = types.SimpleNamespace(
            base="https://r.example/p", host="r.example", variable="TOK"
        )
        monkeypatch.setattr(PrivateRegistries, "credential", staticmethod(lambda r: None))
        with pytest.raises(InstallRefused, match=r"r.example needs the token in TOK"):
            InstallRegistries((registry,)).fetch("https://r.example/p/x.tgz", "npm")  # type: ignore[arg-type]

    def test_a_private_registry_with_a_token_is_asked_with_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = types.SimpleNamespace(
            base="https://r.example/p", host="r.example", variable="TOK"
        )
        monkeypatch.setattr(PrivateRegistries, "credential", staticmethod(lambda r: {"h": "v"}))
        monkeypatch.setattr(
            PrivateRegistries, "get", staticmethod(lambda r, url, cred, accept: b"bytes")
        )
        assert InstallRegistries((registry,)).fetch("https://r.example/p/x.tgz", "npm") == b"bytes"  # type: ignore[arg-type]


class TestGoRestoresOnlyWhatItSaved:
    def test_a_file_that_was_not_there_and_is_not_there_stays_absent(self, tmp_path: Path) -> None:
        (tmp_path / "go.mod").write_text("module m\n", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"could not resolve"):
            GoPlanner.module("get", [], TestTheGoPlanner.runner(code=1), "go", tmp_path)
        assert not (tmp_path / "go.sum").exists()


class TestRunningTheRealTool:
    def test_the_command_runs_as_typed_and_its_output_is_returned(self, tmp_path: Path) -> None:
        import sys

        done = Subprocesses.run([sys.executable, "-c", "print('hi')"], tmp_path, dict(os.environ))
        assert (done.returncode, done.stdout.strip()) == (0, "hi")

    def test_a_tool_that_is_not_on_the_path_is_refused_with_a_hint(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match=r"nope-tool is not on PATH"):
            Subprocesses.executable("nope-tool", str(tmp_path))

    def test_a_file_that_cannot_be_read_is_no_shim(self, tmp_path: Path) -> None:
        assert Subprocesses.is_shim(tmp_path / "missing") is False


class TestWhereTheShimsLive:
    def test_the_variable_names_the_directory_and_the_home_is_the_default(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CORDON_SHIM_DIR", str(tmp_path / "shims"))
        assert Shims.default_directory() == tmp_path / "shims"
        monkeypatch.delenv("CORDON_SHIM_DIR")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))  # the home directory on Windows
        assert Shims.default_directory() == tmp_path / ".cordon" / "shims"


class TestWhetherAShimDirectoryComesFirst:
    def test_it_does_when_it_is_the_first_entry_of_the_path_and_not_otherwise(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        monkeypatch.setenv("PATH", f"{tmp_path / 'a'}{os.pathsep}{tmp_path / 'b'}")
        assert Shims.on_path(tmp_path / "a") is True
        assert Shims.on_path(tmp_path / "b") is False
        monkeypatch.setenv("PATH", "")
        assert Shims.on_path(tmp_path / "a") is False


class TestTheFirstFailedDownloadStopsTheRest:
    def test_a_file_still_waiting_when_one_fails_is_never_fetched(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        # One worker: `a` fails at once, `b` holds the worker a moment, so `c` is still queued when
        # the failure is seen, and is cancelled rather than downloaded.
        monkeypatch.setattr(InstallGuard, "WORKERS", 1)
        files = [
            PackageFile(
                "npm",
                name,
                "1.0.0",
                f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz",
                "sha512",
                hashlib.sha512(name.encode()).digest(),
            )
            for name in ("a", "b", "c")
        ]
        asked: list[str] = []
        held = threading.Event()

        def fetcher(url: str, ecosystem: str) -> bytes:
            asked.append(url.rsplit("/", 1)[-1])
            if url.endswith("/b-1.0.0.tgz"):
                held.wait(0.5)
            raise OSError("refused")

        with pytest.raises(InstallRefused, match="could not be downloaded"):
            InstallGuard.fetch(InstallPlan("npm", files), tmp_path, fetcher)
        assert "c-1.0.0.tgz" not in asked
        assert list(tmp_path.iterdir()) == []
