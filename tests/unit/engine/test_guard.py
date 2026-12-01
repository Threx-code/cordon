"""Scanner self-integrity.

Every test here is an attempt to disable the guard. A control nobody has tried
to break is a control nobody knows works, and the ways to disable a git hook are
well known and cheap: delete it, unset its executable bit, point git somewhere
else, or replace it with something that exits zero.

The manifest tests are about visibility rather than prevention. An attacker who
edits a guard can regenerate the manifest in the same commit and nothing
self-hosted can stop that. What is tested is that they cannot do it *silently*.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess

import pytest

from cordon_scanner.engine.guard import (
    HOOKS,
    MANIFEST_NAME,
    SHIM_MARKER,
    Guard,
    GuardStatus,
)
from cordon_scanner.foundation.errors import SourceError
from cordon_scanner.version import PROGRAM
from support import ROOT as REPO

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


class GuardHelpers:
    """Helpers for test_guard.py."""

    @staticmethod
    def git(root, *args: str) -> None:
        subprocess.run([shutil.which("git"), *args], cwd=root, check=True, capture_output=True)


class GuardFixtures:
    """Fixtures for the tests in test_guard.py; every test class here inherits them."""

    @pytest.fixture
    def repository(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        GuardHelpers.git(root, "init", "-q", "-b", "main")
        GuardHelpers.git(root, "config", "user.email", "t@example.invalid")
        GuardHelpers.git(root, "config", "user.name", "T")
        (root / "cordon.yaml").write_text("scan:\n  severity_threshold: medium\n", encoding="utf-8")
        return root


class TestInstallation(GuardFixtures):
    def test_installs_every_hook(self, repository) -> None:
        assert sorted(Guard.install_hooks(repository)) == sorted(HOOKS)
        for hook in HOOKS:
            assert (repository / ".git" / "hooks" / hook).is_file()

    def test_shims_are_executable(self, repository) -> None:
        """A hook without the executable bit is a hook git silently never runs. Windows has no such bit and git runs hooks
        regardless: there the shims are verified as installed, and the guard does not ask for a bit."""
        Guard.install_hooks(repository)
        for hook in HOOKS:
            path = repository / ".git" / "hooks" / hook
            if Guard.honours_executable_bit():
                assert path.stat().st_mode & stat.S_IXUSR
        assert Guard.verify(repository).ok

    def test_verification_passes_on_every_platform(self, repository) -> None:
        """Regression: the executable-bit check ran on Windows too, where the
        bit cannot be set. `cordon guard verify` therefore failed on every
        Windows machine with a correctly installed guard -- and a verification
        that always fails is one people learn to ignore, which leaves it a
        control on no platform at all."""
        Guard.install_hooks(repository)
        report = Guard.verify(repository)
        assert report.ok, [p.detail for p in report.problems]

    def test_the_windows_branch_is_exercised_everywhere(self, repository, monkeypatch) -> None:
        """The bug shipped because the branch only ran on Windows CI. Forcing it
        here means a change to it fails on the machine that made the change,
        rather than twenty minutes later on somebody else's matrix job."""
        Guard.install_hooks(repository)
        for hook in HOOKS:
            path = repository / ".git" / "hooks" / hook
            path.chmod(path.stat().st_mode & ~stat.S_IXUSR & ~stat.S_IXGRP & ~stat.S_IXOTH)

        monkeypatch.setattr(Guard, "honours_executable_bit", staticmethod(lambda: False))
        assert Guard.verify(repository).ok

    def test_the_check_still_runs_where_the_bit_is_real(self, repository, monkeypatch) -> None:
        """The skip must be narrow. On a platform with an executable bit, a hook
        without it is a hook git silently never runs."""
        Guard.install_hooks(repository)
        for hook in HOOKS:
            path = repository / ".git" / "hooks" / hook
            path.chmod(path.stat().st_mode & ~stat.S_IXUSR & ~stat.S_IXGRP & ~stat.S_IXOTH)

        monkeypatch.setattr(Guard, "honours_executable_bit", staticmethod(lambda: True))
        report = Guard.verify(repository)
        if (repository / ".git" / "hooks" / "pre-commit").stat().st_mode & stat.S_IXUSR:
            # this file system keeps the bit whatever `chmod` was asked (Windows): the hook is executable, so nothing is reported
            assert not any(p.status == GuardStatus.NOT_EXECUTABLE for p in report.problems)
            return
        assert any(p.status == GuardStatus.NOT_EXECUTABLE for p in report.problems)

    def test_shims_are_identifiable(self, repository) -> None:
        Guard.install_hooks(repository)
        for hook in HOOKS:
            content = (repository / ".git" / "hooks" / hook).read_text(encoding="utf-8")
            assert SHIM_MARKER in content

    def test_shims_fail_closed(self, repository) -> None:
        """If cordon cannot run, the operation is refused rather than allowed.
        A guard that silently does nothing when it cannot run is not a guard."""
        Guard.install_hooks(repository)
        content = (repository / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        assert "exit 1" in content
        assert "BLOCKED" in content

    def test_pre_commit_uses_staged_mode(self, repository) -> None:
        """Reading the working tree would let a poisoned file be staged and the
        clean version restored, so the hook passes while the payload commits."""
        Guard.install_hooks(repository)
        content = (repository / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        assert "--staged" in content

    def test_installation_is_idempotent(self, repository) -> None:
        Guard.install_hooks(repository)
        first = (repository / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        Guard.install_hooks(repository)
        assert (repository / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8") == first

    def test_installing_clears_a_hooks_path_override(self, repository) -> None:
        """That setting points elsewhere and wins when set, so leaving it would
        install the shims and silently never run them -- the guard reads as
        present in review while doing nothing."""
        GuardHelpers.git(repository, "config", "core.hooksPath", ".githooks")
        Guard.install_hooks(repository)
        assert Guard.verify(repository).ok

    def test_outside_a_repository_is_an_error(self, tmp_path) -> None:
        plain = tmp_path / "plain"
        plain.mkdir()
        with pytest.raises(SourceError, match="not a git repository"):
            Guard.install_hooks(plain)


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
class TestAHookThatIsASymlink(GuardFixtures):
    """`guard install` is documented as the step to run on a repository you do
    not trust yet, so it is the one command an attacker knows the victim will
    run. Both branches below were exploitable: the write path followed links
    while the verify path, thirty lines away in the same file, already refused
    them.
    """

    def test_a_dangling_link_does_not_become_an_executable_file(self, repository, tmp_path) -> None:
        """`is_file()` is false for a dangling link, so the shim was written
        straight through it and chmoded executable -- at any path the victim
        could write, a shell profile among them."""
        outside = tmp_path / "outside" / "pwned.sh"
        outside.parent.mkdir()
        (repository / ".git" / "hooks" / "pre-commit").symlink_to(outside)

        with pytest.raises(SourceError, match="symbolic link"):
            Guard.install_hooks(repository)

        assert not outside.exists()

    def test_a_link_to_a_secret_is_not_copied_into_the_tree(self, repository, tmp_path) -> None:
        """The backup branch read through the link and wrote what it read to
        `pre-commit.cordon-backup` -- a new regular file in the working tree.
        Pointed at a private key, that is the key, committable."""
        secret = tmp_path / "id_rsa"
        secret.write_text("super-secret-value", encoding="utf-8")
        hooks = repository / ".git" / "hooks"
        (hooks / "pre-commit").symlink_to(secret)

        with pytest.raises(SourceError, match="symbolic link"):
            Guard.install_hooks(repository)

        assert not list(hooks.glob("*.cordon-backup"))
        assert secret.read_text(encoding="utf-8") == "super-secret-value"

    def test_a_linked_backup_path_is_refused_too(self, repository, tmp_path) -> None:
        """The backup is a second write to a second attacker-nameable path, so
        it needs the same check as the hook itself."""
        outside = tmp_path / "outside.txt"
        hooks = repository / ".git" / "hooks"
        (hooks / "pre-commit").write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
        (hooks / "pre-commit.cordon-backup").symlink_to(outside)

        with pytest.raises(SourceError, match="symbolic link"):
            Guard.install_hooks(repository)

        assert not outside.exists()

    def test_a_linked_manifest_is_refused(self, repository, tmp_path) -> None:
        outside = tmp_path / "manifest-target"
        (repository / MANIFEST_NAME).symlink_to(outside)

        with pytest.raises(SourceError, match="symbolic link"):
            Guard.write_manifest(repository)

        assert not outside.exists()


class TestTamperDetection(GuardFixtures):
    """Each test disables the guard a different way."""

    def test_a_clean_installation_verifies(self, repository) -> None:
        Guard.install_hooks(repository)
        assert Guard.verify(repository).ok

    def test_a_missing_hook_is_detected(self, repository) -> None:
        Guard.install_hooks(repository)
        (repository / ".git" / "hooks" / "pre-commit").unlink()
        report = Guard.verify(repository)
        assert not report.ok
        assert any(p.status == GuardStatus.MISSING for p in report.problems)

    def test_a_replaced_hook_is_detected(self, repository) -> None:
        """Replacing the shim with something that exits zero is the cheapest
        bypass available."""
        Guard.install_hooks(repository)
        (repository / ".git" / "hooks" / "pre-commit").write_text(
            "#!/bin/sh\nexit 0\n", encoding="utf-8"
        )
        report = Guard.verify(repository)
        assert any(p.status == GuardStatus.NOT_A_SHIM for p in report.problems)

    def test_a_non_executable_hook_is_detected(self, repository) -> None:
        """Where the platform has an executable bit a hook without it is reported; where it has none (Windows, git runs every
        hook) nothing is asked of it and the guard verifies."""
        Guard.install_hooks(repository)
        path = repository / ".git" / "hooks" / "pre-commit"
        path.chmod(path.stat().st_mode & ~stat.S_IXUSR & ~stat.S_IXGRP & ~stat.S_IXOTH)
        report = Guard.verify(repository)
        reported = any(p.status == GuardStatus.NOT_EXECUTABLE for p in report.problems)
        if not Guard.honours_executable_bit() or path.stat().st_mode & stat.S_IXUSR:
            assert not reported and report.ok
        else:
            assert reported

    def test_a_hooks_path_override_is_detected(self, repository) -> None:
        """The cheapest way to disable every installed shim while leaving them
        on disk, so the guard looks present and does nothing."""
        Guard.install_hooks(repository)
        GuardHelpers.git(repository, "config", "core.hooksPath", "/tmp/elsewhere")
        report = Guard.verify(repository)
        assert any(p.status == GuardStatus.HOOKS_PATH_OVERRIDE for p in report.problems)

    def test_every_problem_names_a_remedy(self, repository) -> None:
        """A verification that says something is wrong without saying what to do
        gets disabled rather than fixed."""
        report = Guard.verify(repository)  # nothing installed yet
        assert report.problems
        for problem in report.problems:
            assert problem.remediation
            assert problem.detail


class TestManifest(GuardFixtures):
    def test_records_hashes_of_guard_files(self, repository) -> None:
        manifest = Guard.write_manifest(repository)
        content = manifest.read_text(encoding="utf-8")
        assert "cordon.yaml" in content
        assert Guard.sha256_of(repository / "cordon.yaml") in content

    def test_verification_passes_immediately_after_writing(self, repository) -> None:
        Guard.install_hooks(repository)
        Guard.write_manifest(repository)
        assert Guard.verify(repository).ok

    def test_an_edit_to_a_guarded_file_is_detected(self, repository) -> None:
        """The whole point. The edit cannot be prevented; it can be made
        impossible to hide."""
        Guard.install_hooks(repository)
        Guard.write_manifest(repository)
        (repository / "cordon.yaml").write_text(
            "scan:\n  severity_threshold: critical\n", encoding="utf-8"
        )
        report = Guard.verify(repository)
        assert any(p.status == GuardStatus.TAMPERED for p in report.problems)

    def test_a_removed_guarded_file_is_detected(self, repository) -> None:
        Guard.install_hooks(repository)
        Guard.write_manifest(repository)
        (repository / "cordon.yaml").unlink()
        report = Guard.verify(repository)
        assert any(p.status == GuardStatus.TAMPERED for p in report.problems)

    def test_installation_writes_the_manifest(self, repository) -> None:
        """It used to be optional, and almost no repository created one -- so
        `verify` could not treat a missing manifest as tampering, and deleting
        it was the cheapest way to erase the record of an edit to a guard.
        Writing it during installation is what makes its absence mean
        something."""
        Guard.install_hooks(repository)
        assert (repository / MANIFEST_NAME).is_file()
        assert Guard.verify(repository).ok

    def test_deleting_it_is_reported(self, repository) -> None:
        """The manifest's whole purpose is to make an edit to a guard visible,
        and it cannot do that from a repository it is no longer in."""
        Guard.install_hooks(repository)
        (repository / MANIFEST_NAME).unlink()
        report = Guard.verify(repository)
        assert not report.ok
        assert any(p.status == GuardStatus.TAMPERED for p in report.problems)

    def test_no_manifest_and_no_guard_is_not_a_problem(self, repository) -> None:
        """A repository that never installed the guard is not a repository with
        a deleted manifest, and reporting an absent optional control is how a
        report becomes noise."""
        assert not (repository / MANIFEST_NAME).exists()
        report = Guard.verify(repository)
        assert not any(p.status == GuardStatus.TAMPERED for p in report.problems)

    def test_the_manifest_explains_its_own_limit(self, repository) -> None:
        """The claim has to be honest in the artefact itself, not only in the
        documentation: an attacker who edits a guard can regenerate this file in
        the same commit."""
        content = Guard.write_manifest(repository).read_text(encoding="utf-8")
        assert "cannot be silent" in content
        assert "reviewed" in content


class TestWorktrees(GuardFixtures):
    def test_a_linked_worktree_is_handled(self, repository, tmp_path) -> None:
        """In a linked worktree `.git` is a file containing a pointer, not a
        directory. Ignoring that installs hooks into a path that does not exist
        and reports success."""
        (repository / "a.txt").write_text("x", encoding="utf-8")
        GuardHelpers.git(repository, "add", "a.txt")
        GuardHelpers.git(repository, "commit", "-q", "-m", "initial")

        linked = tmp_path / "linked"
        GuardHelpers.git(repository, "worktree", "add", "-q", str(linked), "-b", "side")

        assert (linked / ".git").is_file(), "expected a gitdir pointer file"
        Guard.install_hooks(linked)
        assert Guard.verify(linked).ok


class TestShimInvokesTheInstalledCommand(GuardFixtures):
    """The shim must name the command that was actually installed.

    A shim is not a document: git runs it, and it fails closed, so a shim naming
    a command that does not exist refuses every commit in the repository until
    somebody works out why. That makes the shim and the console script agreeing
    a correctness property rather than a tidiness one.

    They stopped agreeing once. The console script had to be renamed from
    `cordon` -- an unrelated project owns that name on PyPI and ships both a
    top-level `cordon` package and a `cordon` script -- and the shim template
    still had the old name written into it. Both now read `version.PROGRAM`,
    and this test is what keeps the second one from drifting again.
    """

    def test_the_shim_runs_the_console_script(self, repository) -> None:
        Guard.install_hooks(repository)
        body = (repository / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        assert f"exec {PROGRAM} " in body
        assert f"command -v {PROGRAM} " in body

    def test_the_console_script_is_what_the_package_declares(self) -> None:
        """`version.PROGRAM` is only the right name if it is the name pip
        actually installs, which lives in pyproject.toml."""
        pyproject = REPO / "pyproject.toml"
        text = pyproject.read_text(encoding="utf-8")
        assert f"\n{PROGRAM} = " in text.split("[project.scripts]", 1)[1]

    def test_the_cli_and_the_shim_use_one_name(self) -> None:
        from cordon_scanner.cli.main import CommandLine

        assert CommandLine.PROGRAM == PROGRAM

    def test_the_shim_does_not_mention_the_taken_name(self, repository) -> None:
        """`cordon` on its own resolves to an unrelated program if a user has it
        installed, which is the collision the rename exists to remove."""
        Guard.install_hooks(repository)
        for hook in HOOKS:
            body = (repository / ".git" / "hooks" / hook).read_text(encoding="utf-8")
            for line in body.splitlines():
                if line.lstrip().startswith("#"):
                    continue
                assert not re.search(r"(?<![\w-])cordon(?![\w-])", line), line


class TestTheHooksApplyThePolicy(GuardFixtures):
    """L7: the hooks apply the same ceiling CI does, and pre-push reads what will be pushed."""

    def test_a_repository_policy_is_passed(self, repository, tmp_path) -> None:
        """Run the shim with a stand-in scanner that records its arguments."""
        Guard.install_hooks(repository)
        (repository / "cordon-policy.yaml").write_text("policy: {}\n", encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        record = tmp_path / "argv"
        stand_in = bin_dir / PROGRAM
        stand_in.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{record}"\n', encoding="utf-8")
        stand_in.chmod(0o755)
        environment = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
        subprocess.run(
            ["sh", str(repository / ".git" / "hooks" / "pre-commit")],
            cwd=repository,
            env=environment,
            check=True,
        )
        argv = record.read_text(encoding="utf-8").split("\n")
        assert "--policy" in argv
        assert argv[argv.index("--policy") + 1].endswith("cordon-policy.yaml")

    def test_no_policy_no_flag(self, repository, tmp_path) -> None:
        Guard.install_hooks(repository)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        record = tmp_path / "argv"
        stand_in = bin_dir / PROGRAM
        stand_in.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{record}"\n', encoding="utf-8")
        stand_in.chmod(0o755)
        environment = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
        subprocess.run(
            ["sh", str(repository / ".git" / "hooks" / "pre-commit")],
            cwd=repository,
            env=environment,
            check=True,
        )
        assert "--policy" not in record.read_text(encoding="utf-8").split("\n")

    def test_pre_push_reads_tracked_files_and_history(self, repository) -> None:
        Guard.install_hooks(repository)
        content = (repository / ".git" / "hooks" / "pre-push").read_text(encoding="utf-8")
        assert "--tracked --history" in content


class TestVerifyingTheManifestInCi(GuardFixtures):
    """`guard verify --manifest-only`: CI has no hooks, and checks what it can."""

    def test_no_hooks_is_fine_when_the_manifest_matches(self, repository) -> None:
        Guard.write_manifest(repository)
        assert Guard.verify(repository, manifest_only=True).ok
        assert not Guard.verify(repository).ok, "the full check still wants the hooks"

    def test_an_edited_guarded_file_fails(self, repository) -> None:
        Guard.write_manifest(repository)
        (repository / "cordon.yaml").write_text(
            "scan:\n  severity_threshold: critical\n", encoding="utf-8"
        )
        report = Guard.verify(repository, manifest_only=True)
        assert [p.status for p in report.problems] == [GuardStatus.TAMPERED]

    def test_a_missing_manifest_fails(self, repository) -> None:
        report = Guard.verify(repository, manifest_only=True)
        assert [p.status for p in report.problems] == [GuardStatus.MANIFEST_MISSING]

    def test_the_policy_baselines_and_pipelines_are_guarded(self, repository) -> None:
        (repository / "cordon-policy.yaml").write_text("policy: {}\n", encoding="utf-8")
        (repository / "cordon-baseline.json").write_text("{}\n", encoding="utf-8")
        workflows = repository / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "security.yml").write_text(
            "steps:\n  - run: cordon-scanner scan .\n", encoding="utf-8"
        )
        (workflows / "docs.yml").write_text("steps:\n  - run: make docs\n", encoding="utf-8")
        manifest = Guard.write_manifest(repository).read_text(encoding="utf-8")
        for name in (
            "cordon-policy.yaml",
            "cordon-baseline.json",
            ".github/workflows/security.yml",
        ):
            assert name in manifest
        assert "docs.yml" not in manifest, "a pipeline that does not run the scanner is not guarded"
