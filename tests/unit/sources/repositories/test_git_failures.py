"""The git reader when git is absent, slow, broken or lied to: every failure is the scanner's own error or a
safe fallback that still reads the staged bytes, never the working tree's. Real repositories are made in a
temporary directory; the failures are made by replacing the one call that would fail."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import types
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner.foundation.content import Skipped, SkipReason
from cordon_scanner.foundation.errors import SourceError
from cordon_scanner.foundation.files.walk import Walker
from cordon_scanner.sources import git as git_module
from cordon_scanner.sources.git import GitIndexSource, GitRepository, GitTreeSource

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


class Repo:
    """Repositories on disk."""

    @staticmethod
    def run(root: Path, *args: str) -> None:
        subprocess.run([shutil.which("git"), *args], cwd=root, check=True, capture_output=True)

    @staticmethod
    def make(tmp_path: Path, files: dict[str, bytes]) -> Path:
        root = tmp_path / "repo"
        root.mkdir()
        Repo.run(root, "init", "-q", "-b", "main")
        Repo.run(root, "config", "user.email", "t@example.invalid")
        Repo.run(root, "config", "user.name", "T")
        for name, body in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(body)
        Repo.run(root, "add", "-A")
        return root

    @staticmethod
    def indexed(tmp_path: Path, name: str, body: bytes) -> Path:
        """A repository whose index holds `name` with `body`, made by git's plumbing: no file of that name is needed on disk, so a
        name no file system allows (a newline in it, on Windows) is still in the index."""
        root = tmp_path / "repo"
        root.mkdir()
        Repo.run(root, "init", "-q", "-b", "main")
        Repo.run(root, "config", "user.email", "t@example.invalid")
        Repo.run(root, "config", "user.name", "T")
        git = shutil.which("git")
        blob = subprocess.run(
            [git, "hash-object", "-w", "--stdin"],
            cwd=root,
            input=body,
            check=True,
            capture_output=True,
        ).stdout.strip()
        entry = b"100644 " + blob + b"\t" + name.encode() + b"\0"
        subprocess.run(
            [git, "update-index", "-z", "--add", "--index-info"],
            cwd=root,
            input=entry,
            check=True,
            capture_output=True,
        )
        return root

    @staticmethod
    def committed(tmp_path: Path, files: dict[str, bytes]) -> Path:
        root = Repo.make(tmp_path, files)
        Repo.run(root, "commit", "-q", "-m", "one")
        return root


class FakeBatch:
    """A stand-in for the `cat-file --batch` process whose answers are chosen."""

    def __init__(self, reply: bytes) -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(reply)
        self.ended = False

    def terminate(self) -> None:
        self.ended = True

    def wait(self, timeout: float | None = None) -> int:
        return 0


class FailingSubprocess:
    """The `subprocess` module as git.py sees it, with `run` and `Popen` replaced."""

    @staticmethod
    def of(*, run=None, popen=None) -> types.SimpleNamespace:
        names = (
            "PIPE",
            "DEVNULL",
            "TimeoutExpired",
            "CompletedProcess",
            "CalledProcessError",
        )
        module = types.SimpleNamespace(**{name: getattr(subprocess, name) for name in names})
        module.run = run or subprocess.run
        module.Popen = popen or subprocess.Popen
        return module


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def raising(error: BaseException):
        def fail(*_args, **_kwargs):
            raise error

        return fail


class TestRunningGit:
    def test_git_missing_from_the_path_is_one_clear_error_with_a_hint(self, monkeypatch) -> None:
        GitRepository.binary.cache_clear()
        monkeypatch.setattr(git_module.shutil, "which", lambda _name: None)
        try:
            with pytest.raises(SourceError, match="git is not installed") as caught:
                GitRepository.binary()
        finally:
            GitRepository.binary.cache_clear()
        assert "without --staged or --git-diff" in str(caught.value.hint)

    def test_a_binary_that_cannot_be_executed_is_the_scanner_s_error(
        self, monkeypatch, tmp_path
    ) -> None:
        monkeypatch.setattr(
            git_module,
            "subprocess",
            FailingSubprocess.of(run=Kit.raising(FileNotFoundError("git"))),
        )
        with pytest.raises(SourceError, match="git could not be executed"):
            GitRepository(tmp_path).run(["status"])

    def test_a_command_that_runs_past_its_time_is_named_and_refused(
        self, monkeypatch, tmp_path
    ) -> None:
        late = subprocess.TimeoutExpired(["git"], 1)
        monkeypatch.setattr(git_module, "subprocess", FailingSubprocess.of(run=Kit.raising(late)))
        with pytest.raises(SourceError, match=r"git status timed out after [0-9.]+s"):
            GitRepository(tmp_path).run(["status"])

    def test_no_repository_toplevel_means_no_repository(self, monkeypatch, tmp_path) -> None:
        monkeypatch.setattr(GitRepository, "run", lambda self, args, **kwargs: "\n")
        assert GitRepository.discover(tmp_path) is None


class TestRefsThatLookLikeOptions:
    def test_a_diff_against_a_ref_with_a_leading_dash_is_refused_with_a_hint(
        self, tmp_path
    ) -> None:
        repo = GitRepository(Repo.committed(tmp_path, {"a.py": b"x = 1\n"}))
        with pytest.raises(
            SourceError, match="starts with a dash and would be read as an option"
        ) as caught:
            repo.changed_files("--output=/tmp/x")
        assert "refs/heads/my-branch" in str(caught.value.hint)

    def test_a_tree_read_at_a_revision_with_a_leading_dash_is_refused(self, tmp_path) -> None:
        repo = GitRepository(Repo.committed(tmp_path, {"a.py": b"x = 1\n"}))
        with pytest.raises(SourceError, match="revision '-p' starts with a dash"):
            repo.tree_files("-p")


class TestReadsWhenTheBatchCannotAnswer:
    """The single-shot `git show` is slower and always right: the staged bytes, never the disk's."""

    NAME = "odd\nname.js"

    def staged(self, tmp_path: Path) -> Path:
        root = Repo.indexed(tmp_path, self.NAME, b"const staged = 1;\n")
        if (
            os.name != "nt"
        ):  # where the file system allows the name, the disk holds other bytes: the staged ones win
            (root / self.NAME).write_bytes(b"const working = 2;\n")
        return root

    def test_a_staged_path_the_protocol_cannot_name_is_read_from_the_index(self, tmp_path) -> None:
        git = GitRepository(self.staged(tmp_path))
        assert git.staged_content(self.NAME) == b"const staged = 1;\n"

    def test_a_path_that_is_not_staged_reads_as_absent(self, tmp_path) -> None:
        git = GitRepository(self.staged(tmp_path))
        assert git.staged_content("not\nstaged.js") is None

    def test_a_committed_path_the_protocol_cannot_name_is_read_from_the_commit(
        self, tmp_path
    ) -> None:
        root = self.staged(tmp_path)
        Repo.run(root, "commit", "-q", "-m", "one")
        git = GitRepository(root)
        assert git.blob_at("HEAD", self.NAME) == b"const staged = 1;\n"
        assert git.blob_at("HEAD", "not\nthere.js") is None

    def test_a_single_shot_read_that_cannot_run_reads_as_absent(
        self, monkeypatch, tmp_path
    ) -> None:
        git = GitRepository(self.staged(tmp_path))
        for error in (subprocess.TimeoutExpired(["git"], 1), FileNotFoundError("git")):
            monkeypatch.setattr(
                git_module, "subprocess", FailingSubprocess.of(run=Kit.raising(error))
            )
            assert git.staged_content(self.NAME) is None
            assert git.blob_at("HEAD", self.NAME) is None

    def test_a_batch_that_cannot_start_leaves_the_single_shot_read(
        self, monkeypatch, tmp_path
    ) -> None:
        root = Repo.make(tmp_path, {"a.js": b"const staged = 1;\n"})
        (root / "a.js").write_bytes(b"const working = 2;\n")
        git = GitRepository(root)
        monkeypatch.setattr(
            git_module,
            "subprocess",
            FailingSubprocess.of(popen=Kit.raising(OSError("no process"))),
        )
        assert git.staged_content("a.js") == b"const staged = 1;\n"
        assert git._batch_failed is True
        assert git._batch_read("a.js") == (False, None)

    def test_a_batch_whose_reply_stops_short_is_dropped_not_believed(self, tmp_path) -> None:
        git = GitRepository(Repo.make(tmp_path, {"a.js": b"x\n"}))
        git._batch_process = FakeBatch(b"abc blob 10\nshort")
        assert git._batch_read("a.js") == (False, None)
        assert git._batch_process is None and git._batch_failed is True

    def test_a_batch_that_closes_its_output_is_dropped_not_believed(self, tmp_path) -> None:
        git = GitRepository(Repo.make(tmp_path, {"a.js": b"x\n"}))
        process = FakeBatch(b"")
        git._batch_process = process
        assert git._batch_read("a.js") == (False, None)
        assert process.ended and git._batch_process is None


class TestIndexSource:
    FILES: ClassVar[dict[str, bytes]] = {
        "top.py": b"a = 1\n",
        "sub/inner.py": b"b = 2\n",
        "sub/noise.log": b"n\n",
        "other/x.py": b"c = 3\n",
    }

    def source(self, tmp_path: Path, paths=None) -> tuple[GitIndexSource, Path]:
        root = Repo.make(tmp_path, self.FILES)
        return (
            GitIndexSource(GitRepository(root), self.FILES if paths is None else paths),
            root,
        )

    def test_a_scan_of_a_folder_lists_only_the_staged_paths_inside_it(self, tmp_path) -> None:
        source, root = self.source(tmp_path)
        names = [e.rel_path for e in source.entries(root / "sub", Walker())]
        assert names == ["inner.py", "noise.log"]

    def test_the_operator_s_exclusions_still_apply_to_what_is_staged(self, tmp_path) -> None:
        source, root = self.source(tmp_path)
        names = [e.rel_path for e in source.entries(root / "sub", Walker(exclude=["*.log"]))]
        assert names == ["inner.py"]

    def test_a_path_that_is_the_folder_itself_names_no_file(self, tmp_path) -> None:
        source, root = self.source(tmp_path, paths=["sub/"])
        assert list(source.entries(root / "sub", Walker())) == []

    def test_a_staged_file_whose_size_cannot_be_read_is_still_listed(
        self, monkeypatch, tmp_path
    ) -> None:
        source, root = self.source(tmp_path, paths=["gone.py"])
        with monkeypatch.context() as patched:
            patched.setattr(
                Path, "is_file", lambda self: True
            )  # it vanished between the check and the read
            entries = list(source.entries(root, Walker()))
        assert [(e.rel_path, e.size) for e in entries] == [("gone.py", 0)]


class TestTreeSource:
    def make(self, tmp_path: Path) -> GitTreeSource:
        root = Repo.committed(tmp_path, {"a.py": b"x = 1\n", "b.py": b"y = 2\n"})
        return GitTreeSource(GitRepository(root), "HEAD")

    def test_a_blob_that_cannot_be_read_is_unreadable_never_a_pass(
        self, monkeypatch, tmp_path
    ) -> None:
        source = self.make(tmp_path)
        monkeypatch.setattr(GitRepository, "blob_at", lambda self, rev, path: None)
        entry = types.SimpleNamespace(rel_path="a.py")
        loaded = source.load(entry, limits=None)
        assert isinstance(loaded, Skipped) and loaded.reason == SkipReason.UNREADABLE

    def test_an_empty_commit_is_not_a_normal_empty_selection(self, tmp_path) -> None:
        assert self.make(tmp_path).empty_selection_is_normal is False

    def test_it_describes_the_commit_by_its_first_twelve_characters_and_its_files(
        self, tmp_path
    ) -> None:
        source = self.make(tmp_path)
        assert source.describe() == "git commit HEAD (2 files)"
        long = GitTreeSource(source._repository, "0123456789abcdef0123", paths=["a.py"])
        assert long.describe() == "git commit 0123456789ab (1 files)"
