"""RubyGems and Bundler through Cordon: what is refused, what is put back, and where a gem's hash comes from."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.gem import GemPlanner, GemSpec
from cordon_scanner.sources.install.plan import InstallRefused

SHA = "ab" * 32
RACC, NOKOGIRI = "cd" * 32, "ef" * 32
LOCK = f"""GEM
  remote: https://rubygems.org/
  specs:
    racc (1.8.1)
    nokogiri (1.16.0-arm64-darwin)

CHECKSUMS
  racc (1.8.1) sha256={RACC}
  nokogiri (1.16.0-arm64-darwin) sha256={NOKOGIRI}
"""


class Registry:
    """What rubygems.org says about a version, or what goes wrong asking."""

    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.asked: list[str] = []

    def fetch(self, url: str, ecosystem: str) -> bytes:
        self.asked.append(url)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()


class Bundler:
    """`bundle` as a runner: it records the command and what it was run with, and writes a lock if asked to."""

    def __init__(self, *, code: int = 0, writes: str | None = LOCK, stderr: str = "") -> None:
        self.calls: list[tuple[list[str], dict[str, str]]] = []
        self.code = code
        self.writes = writes
        self.stderr = stderr

    def __call__(self, argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), dict(env)))
        if self.writes is not None:
            (cwd / "Gemfile.lock").write_text(self.writes, encoding="utf-8")
        return subprocess.CompletedProcess([], self.code, "", self.stderr)


class Project:
    @staticmethod
    def made(tmp_path: Path, *, gemfile: bool = True, lock: str | None = "OLD LOCK\n") -> Path:
        project = tmp_path / "project"
        project.mkdir()
        if gemfile:
            (project / "Gemfile").write_text('source "https://rubygems.org"\n', encoding="utf-8")
        if lock is not None:
            (project / "Gemfile.lock").write_text(lock, encoding="utf-8")
        return project


class TestNames:
    @pytest.mark.parametrize("full", ["", "-1.0", "nodash", "name-notaversion"])
    def test_a_name_rubygems_would_not_write_is_refused(self, full: str) -> None:
        with pytest.raises(InstallRefused, match="not a gem name RubyGems would write"):
            GemSpec.split(full)

    def test_a_very_long_name_is_cut_in_the_message(self) -> None:
        with pytest.raises(InstallRefused) as caught:
            GemSpec.split("x" * 500)
        assert len(str(caught.value)) < 200


class TestOptions:
    def test_the_users_own_options_are_kept_for_the_local_install(self) -> None:
        options = GemPlanner.local_options(["rack", "-v", "2.0", "--no-document", "--version=2"])
        assert options == ["--no-document", "--version=2"]

    @pytest.mark.parametrize(
        "option", ["-r", "--remote", "-s=https://x", "--source=https://x", "--clear-sources"]
    )
    def test_an_option_that_lets_rubygems_fetch_afterwards_is_refused(self, option: str) -> None:
        with pytest.raises(InstallRefused, match="would let RubyGems fetch"):
            GemPlanner.local_options(["rack", option])


class TestGemInstall:
    def test_a_resolution_that_fails_shows_the_end_of_what_gem_said(self, tmp_path: Path) -> None:
        def gem(argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess([], 2, "", "y" * 3000 + "NO SUCH GEM")

        with pytest.raises(InstallRefused) as caught:
            GemPlanner.gem_install(["nothing"], gem, "gem", Registry({}), tmp_path)
        assert str(caught.value).endswith("NO SUCH GEM") and "could not resolve" in str(
            caught.value
        )


class TestBundle:
    def test_a_directory_with_no_gemfile_has_nothing_to_install(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, gemfile=False)
        with pytest.raises(InstallRefused, match="no Gemfile here"):
            GemPlanner.bundle("install", [], Bundler(), "bundle", Registry({}), project)

    def test_install_locks_with_the_lock_unfrozen_and_keeps_the_files_it_started_from(
        self, tmp_path: Path
    ) -> None:
        run = Bundler()
        project = Project.made(tmp_path)
        plan = GemPlanner.bundle("install", [], run, "bundle", Registry({}), project)
        argv, env = run.calls[0]
        assert argv == ["bundle", "lock"] and env["BUNDLE_FROZEN"] == "false"
        assert [f.name for f in plan.files] == ["racc", "nokogiri"]
        assert plan.manifests == {
            "saved:Gemfile": b'source "https://rubygems.org"\n',
            "saved:Gemfile.lock": b"OLD LOCK\n",
        }

    def test_update_names_the_gems_and_drops_the_options(self, tmp_path: Path) -> None:
        run = Bundler()
        GemPlanner.bundle(
            "update",
            ["--conservative", "rack"],
            run,
            "bundle",
            Registry({}),
            Project.made(tmp_path),
        )
        assert run.calls[0][0] == ["bundle", "lock", "--update", "rack"]

    def test_add_adds_without_installing(self, tmp_path: Path) -> None:
        run = Bundler()
        GemPlanner.bundle("add", ["rack"], run, "bundle", Registry({}), Project.made(tmp_path))
        assert run.calls[0][0] == ["bundle", "add", "rack", "--skip-install"]

    def test_a_lock_that_fails_puts_the_old_lock_back_and_shows_what_bundler_said(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        run = Bundler(code=1, writes="HALF WRITTEN\n", stderr="Could not find gem 'x'.")
        with pytest.raises(InstallRefused, match="Could not find gem 'x'"):
            GemPlanner.bundle("install", [], run, "bundle", Registry({}), project)
        assert (project / "Gemfile.lock").read_text(encoding="utf-8") == "OLD LOCK\n"

    def test_a_lock_that_did_not_exist_before_is_removed_again(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, lock=None)
        with pytest.raises(InstallRefused):
            GemPlanner.bundle("install", [], Bundler(code=1), "bundle", Registry({}), project)
        assert not (project / "Gemfile.lock").exists()

    def test_a_bundle_that_wrote_no_lock_is_refused(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path)
        run = Bundler(writes=None)
        (project / "Gemfile.lock").unlink()
        with pytest.raises(InstallRefused, match=r"no Gemfile\.lock"):
            GemPlanner.bundle("install", [], run, "bundle", Registry({}), project)

    def test_a_git_gem_in_the_new_lock_is_refused_and_the_lock_goes_back(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        run = Bundler(writes="GIT\n  remote: https://github.com/x/y.git\n")
        with pytest.raises(InstallRefused, match="git gem"):
            GemPlanner.bundle("install", [], run, "bundle", Registry({}), project)
        assert (project / "Gemfile.lock").read_text(encoding="utf-8") == "OLD LOCK\n"


class TestChecksums:
    def test_only_a_well_formed_sha256_in_the_checksums_section_is_read(self) -> None:
        text = f"""GEM
  remote: https://rubygems.org/
  specs:
    a (1.0)
    b (2.0)

CHECKSUMS
  a (1.0) sha256={SHA}
  b (2.0) sha256=not-a-digest
  c (3.0)

DEPENDENCIES
  a (1.0) sha256={"11" * 32}
"""
        assert GemPlanner.checksums(text) == {"a-1.0": bytes.fromhex(SHA)}

    def test_a_gem_with_a_recorded_checksum_is_not_looked_up(self) -> None:
        registry = Registry(RuntimeError("must not be asked"))
        files = GemPlanner.locked(LOCK, registry)
        assert registry.asked == [] and files[1].digest == bytes.fromhex("ef" * 32)


class TestThePublishedRecord:
    TEXT = "GEM\n  remote: https://rubygems.org/\n  specs:\n    racc (1.8.1)\n"

    def test_the_platform_is_part_of_the_question_and_of_the_url(self) -> None:
        registry = Registry({"sha": SHA})
        text = (
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.16.0-arm64-darwin)\n"
        )
        files = GemPlanner.locked(text, registry)
        assert registry.asked[0].endswith("/nokogiri/versions/1.16.0.json?platform=arm64-darwin")
        assert files[0].url == "https://rubygems.org/gems/nokogiri-1.16.0-arm64-darwin.gem"

    def test_a_ruby_platform_gem_is_named_without_it(self) -> None:
        registry = Registry({"sha": SHA})
        text = "GEM\n  remote: https://rubygems.org/\n  specs:\n    racc (1.8.1-ruby)\n"
        files = GemPlanner.locked(text, registry)
        assert (files[0].version, files[0].url) == (
            "1.8.1",
            "https://rubygems.org/gems/racc-1.8.1.gem",
        )

    @pytest.mark.parametrize(
        "answer",
        [RuntimeError("boom"), OSError("unreachable"), b"not json", ValueError("bad")],
    )
    def test_a_lookup_that_fails_says_so(self, answer: Any) -> None:
        with pytest.raises(InstallRefused, match=r"rubygems\.org has no record of racc 1\.8\.1"):
            GemPlanner.locked(self.TEXT, Registry(answer))

    @pytest.mark.parametrize(
        "answer", [{}, {"sha": ""}, {"sha": "xyz"}, {"sha": "AB" * 32}, ["not", "a", "record"]]
    )
    def test_a_record_with_no_usable_sha256_is_refused(self, answer: Any) -> None:
        with pytest.raises(InstallRefused, match=r"publishes no sha256 for racc 1\.8\.1"):
            GemPlanner.locked(self.TEXT, Registry(answer))
