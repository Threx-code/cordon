"""The guard's refusals: a `.git` pointer that names no git directory, a hook it will not
overwrite, a manifest entry that points out of the repository, and the global template.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from cordon_scanner.engine import guard as guard_module
from cordon_scanner.engine.guard import (
    HOOKS,
    MANIFEST_NAME,
    SHIM_MARKER,
    Guard,
    GuardStatus,
)
from cordon_scanner.foundation.errors import SourceError

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


class Repositories:
    """A repository made the plain way."""

    @staticmethod
    def make(tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        subprocess.run(
            [shutil.which("git"), "init", "-q", "-b", "main"],
            cwd=root,
            check=True,
            capture_output=True,
        )
        return root

    @staticmethod
    def manifest(root, *lines: str) -> None:
        (root / MANIFEST_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestAGitPointer:
    def test_a_worktree_pointer_to_a_real_git_directory_is_followed(self, tmp_path) -> None:
        real = tmp_path / "main" / ".git"
        (real / "objects").mkdir(parents=True)
        (real / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        linked = tmp_path / "linked"
        linked.mkdir()
        (linked / ".git").write_text(f"gitdir: {real}\n", encoding="utf-8")
        assert Guard._git_dir(linked) == real

    def test_a_pointer_to_a_directory_git_did_not_make_is_refused(self, tmp_path) -> None:
        elsewhere = tmp_path / "home" / ".config" / "autostart"
        elsewhere.mkdir(parents=True)
        linked = tmp_path / "linked"
        linked.mkdir()
        (linked / ".git").write_text(f"gitdir: {elsewhere}\n", encoding="utf-8")
        with pytest.raises(SourceError, match="not a git directory"):
            Guard._git_dir(linked)

    def test_a_directory_is_a_git_directory_only_by_what_git_puts_in_it(self, tmp_path) -> None:
        plain = tmp_path / "plain"
        plain.mkdir()
        assert Guard._is_git_directory(tmp_path / "absent") is False
        assert Guard._is_git_directory(plain) is False
        (plain / "HEAD").write_text("ref: x\n", encoding="utf-8")
        assert Guard._is_git_directory(plain) is False
        (plain / "objects").mkdir()
        assert Guard._is_git_directory(plain) is True
        shared = tmp_path / "shared"
        shared.mkdir()
        (shared / "commondir").write_text("../..\n", encoding="utf-8")
        assert Guard._is_git_directory(shared) is True

    def test_verifying_outside_a_repository_says_so(self, tmp_path) -> None:
        report = Guard.verify(tmp_path)
        assert [p.status for p in report.problems] == [GuardStatus.NOT_A_REPOSITORY]
        assert "not a git repository" in report.problems[0].detail


class TestWritingHooks:
    def test_a_write_that_fails_after_the_open_closes_the_descriptor(
        self, tmp_path, monkeypatch
    ) -> None:
        opened = []
        real_open = os.open

        def tracking(path, flags, mode=0o777):
            descriptor = real_open(path, flags, mode)
            opened.append(descriptor)
            return descriptor

        def refuse(*_args, **_kwargs):
            raise MemoryError("no handle")

        monkeypatch.setattr(os, "open", tracking)
        monkeypatch.setattr(os, "fdopen", refuse)
        with pytest.raises(MemoryError):
            Guard._write_no_follow(tmp_path / "hook", "text")
        with pytest.raises(OSError):
            os.fstat(opened[0])

    def test_a_hook_that_is_not_ours_is_kept_and_installation_says_so(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        own = root / ".git" / "hooks" / HOOKS[0]
        own.write_text("#!/bin/sh\necho theirs\n", encoding="utf-8")
        with pytest.raises(SourceError, match="not cordon shims"):
            Guard.install_hooks(root)
        assert own.read_text(encoding="utf-8") == "#!/bin/sh\necho theirs\n"
        backup = own.with_suffix(".cordon-backup")
        assert backup.read_text(encoding="utf-8") == "#!/bin/sh\necho theirs\n"
        assert (root / ".git" / "hooks" / HOOKS[1]).read_text(encoding="utf-8").count(SHIM_MARKER)

    def test_a_backup_that_exists_is_not_written_over(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        hooks = root / ".git" / "hooks"
        (hooks / HOOKS[0]).write_text("#!/bin/sh\nnew\n", encoding="utf-8")
        backup = (hooks / HOOKS[0]).with_suffix(".cordon-backup")
        backup.write_text("older backup\n", encoding="utf-8")
        with pytest.raises(SourceError):
            Guard.install_hooks(root)
        assert backup.read_text(encoding="utf-8") == "older backup\n"

    def test_force_replaces_a_hook_that_is_not_ours(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        own = root / ".git" / "hooks" / HOOKS[0]
        own.write_text("#!/bin/sh\necho theirs\n", encoding="utf-8")
        assert HOOKS[0] in Guard.install_hooks(root, force=True)
        assert SHIM_MARKER in own.read_text(encoding="utf-8")


class TestTheGlobalTemplate:
    @staticmethod
    def environment(tmp_path, monkeypatch):
        home = tmp_path / "home"
        home.mkdir()
        config = tmp_path / "gitconfig"
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        monkeypatch.chdir(tmp_path)
        return config

    @staticmethod
    def configured(config) -> str:
        done = subprocess.run(
            [
                shutil.which("git"),
                "config",
                "--file",
                str(config),
                "--get",
                "init.templateDir",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return done.stdout.strip()

    def test_the_hooks_go_in_a_new_template_that_git_is_told_about(
        self, tmp_path, monkeypatch
    ) -> None:
        config = self.environment(tmp_path, monkeypatch)
        template, installed = Guard.install_global()
        assert template == tmp_path / "xdg" / "cordon" / guard_module.TEMPLATE_DIR
        assert installed == list(HOOKS)
        assert self.configured(config) == str(template)
        for hook in HOOKS:
            written = template / "hooks" / hook
            assert SHIM_MARKER in written.read_text(encoding="utf-8")
            assert os.access(written, os.X_OK)

    def test_an_existing_template_is_used_not_replaced(self, tmp_path, monkeypatch) -> None:
        config = self.environment(tmp_path, monkeypatch)
        mine = tmp_path / "my-template"
        subprocess.run(
            [
                shutil.which("git"),
                "config",
                "--file",
                str(config),
                "init.templateDir",
                str(mine),
            ],
            check=True,
        )
        template, installed = Guard.install_global()
        assert template == mine
        assert installed == list(HOOKS)
        assert self.configured(config) == str(mine)

    def test_a_hook_already_in_the_template_is_kept_and_reported(
        self, tmp_path, monkeypatch
    ) -> None:
        self.environment(tmp_path, monkeypatch)
        hooks = tmp_path / "xdg" / "cordon" / guard_module.TEMPLATE_DIR / "hooks"
        hooks.mkdir(parents=True)
        (hooks / HOOKS[0]).write_text("#!/bin/sh\necho theirs\n", encoding="utf-8")
        with pytest.raises(SourceError, match="already exist in"):
            Guard.install_global()
        assert (hooks / HOOKS[0]).read_text(encoding="utf-8") == "#!/bin/sh\necho theirs\n"

    def test_a_template_that_is_a_link_is_refused(self, tmp_path, monkeypatch) -> None:
        self.environment(tmp_path, monkeypatch)
        target = tmp_path / "elsewhere"
        target.mkdir()
        template = tmp_path / "xdg" / "cordon" / guard_module.TEMPLATE_DIR
        template.parent.mkdir(parents=True)
        template.symlink_to(target, target_is_directory=True)
        with pytest.raises(SourceError, match="symbolic link"):
            Guard.install_global()
        assert not list(target.iterdir())

    def test_a_git_that_will_not_record_the_template_is_reported(
        self, tmp_path, monkeypatch
    ) -> None:
        config = self.environment(tmp_path, monkeypatch)
        config.mkdir()  # a directory where git's global file should be
        with pytest.raises(SourceError, match=r"could not set init\.templateDir"):
            Guard.install_global()


class TestWhatTheManifestMayName:
    def test_an_entry_that_climbs_out_of_the_repository_is_tampering(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")
        Repositories.manifest(root, f"{'0' * 64}  ../outside.txt")
        report = Guard.verify(root, manifest_only=True)
        assert [p.status for p in report.problems] == [GuardStatus.TAMPERED]
        assert "points outside the repository" in report.problems[0].detail

    def test_an_entry_that_is_a_link_is_not_followed(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        (root / "real.txt").write_text("x", encoding="utf-8")
        (root / "link.txt").symlink_to(root / "real.txt")
        Repositories.manifest(root, f"{'0' * 64}  link.txt")
        report = Guard.verify(root, manifest_only=True)
        assert "link.txt is not a regular file" in report.problems[0].detail

    def test_an_entry_that_is_a_directory_is_not_a_regular_file(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        (root / "dir").mkdir()
        Repositories.manifest(root, f"{'0' * 64}  dir")
        report = Guard.verify(root, manifest_only=True)
        assert "dir is not a regular file" in report.problems[0].detail

    def test_an_entry_for_a_file_that_is_gone_is_tampering(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        Repositories.manifest(root, f"{'0' * 64}  cordon.yaml")
        report = Guard.verify(root, manifest_only=True)
        assert "listed in the manifest but is absent" in report.problems[0].detail

    def test_a_file_that_changed_is_named_with_both_digests(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        (root / "cordon.yaml").write_text("a", encoding="utf-8")
        Repositories.manifest(root, f"{'a' * 64}  cordon.yaml")
        (root / "cordon.yaml").write_text("b", encoding="utf-8")
        report = Guard.verify(root, manifest_only=True)
        assert "does not match the manifest" in report.problems[0].detail
        assert "expected aaaaaaaaaaaaaaaa" in report.problems[0].detail

    def test_comments_and_lines_without_a_path_are_skipped(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        Repositories.manifest(root, "# a comment", "", "nodigestorpath")
        assert Guard.verify(root, manifest_only=True).ok

    def test_a_path_the_system_cannot_resolve_is_skipped(self, tmp_path, monkeypatch) -> None:
        root = Repositories.make(tmp_path)
        Repositories.manifest(root, f"{'0' * 64}  cordon.yaml")
        real = guard_module.Path.resolve

        def refuse(self, *args, **kwargs):
            if self.name == "cordon.yaml":
                raise OSError("loop")
            return real(self, *args, **kwargs)

        monkeypatch.setattr(guard_module.Path, "resolve", refuse)
        assert list(Guard._check_manifest(root)) == []


class TestWhatTheDefaultManifestCovers:
    def test_a_pipeline_file_that_cannot_be_read_is_left_out(self, tmp_path, monkeypatch) -> None:
        root = tmp_path / "r"
        root.mkdir()
        (root / "Jenkinsfile").write_text("cordon scan", encoding="utf-8")
        (root / ".gitlab-ci.yml").write_text("cordon scan", encoding="utf-8")
        real = guard_module.Path.read_text

        def refuse(self, *args, **kwargs):
            if self.name == "Jenkinsfile":
                raise OSError("denied")
            return real(self, *args, **kwargs)

        monkeypatch.setattr(guard_module.Path, "read_text", refuse)
        assert Guard._default_guard_files(root) == [".gitlab-ci.yml"]

    def test_a_pipeline_that_does_not_run_the_scanner_is_left_out(self, tmp_path) -> None:
        root = tmp_path / "r"
        root.mkdir()
        (root / "Jenkinsfile").write_text("make test", encoding="utf-8")
        assert Guard._default_guard_files(root) == []


class TestTheHooksPath:
    def test_a_repository_whose_config_cannot_be_read_reports_no_override(
        self, tmp_path, monkeypatch
    ) -> None:
        from cordon_scanner.sources.registry import GitRepository

        def refuse(self, *_args, **_kwargs):
            raise SourceError("git failed")

        monkeypatch.setattr(GitRepository, "run", refuse)
        assert list(Guard._check_hooks_path(tmp_path)) == []

    def test_an_override_is_named(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        subprocess.run(
            [shutil.which("git"), "config", "core.hooksPath", "/nowhere"],
            cwd=root,
            check=True,
        )
        statuses = [p.status for p in Guard._check_hooks_path(root)]
        assert statuses == [GuardStatus.HOOKS_PATH_OVERRIDE]


class TestTheLastGuardShapes:
    def test_a_git_file_that_is_not_a_pointer_is_no_repository(self, tmp_path) -> None:
        root = tmp_path / "repo"
        root.mkdir()
        (root / ".git").write_text("this is not a gitdir pointer\n", encoding="utf-8")
        with pytest.raises(SourceError, match="is not a git repository"):
            Guard.install_hooks(root)

    def test_hooks_that_are_all_someone_elses_install_nothing_and_write_no_manifest(
        self, tmp_path
    ) -> None:
        root = Repositories.make(tmp_path)
        for hook in HOOKS:
            (root / ".git" / "hooks" / hook).write_text(
                "#!/bin/sh\necho theirs\n", encoding="utf-8"
            )
        with pytest.raises(SourceError, match="already exist"):
            Guard.install_hooks(root)
        assert not (root / MANIFEST_NAME).exists()

    def test_a_listed_file_that_is_not_there_has_no_line_in_the_manifest(self, tmp_path) -> None:
        root = Repositories.make(tmp_path)
        (root / "present.yaml").write_text("a: 1\n", encoding="utf-8")
        manifest = Guard.write_manifest(root, ["present.yaml", "absent.yaml"])
        text = manifest.read_text(encoding="utf-8")
        assert "present.yaml" in text and "absent.yaml" not in text
