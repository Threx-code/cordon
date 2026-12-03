"""Code arriving from elsewhere, at the edges `test_incoming_code.py` does not reach: a branch asked for, a clone that fails or is empty,
a pull that names its remote, one that cannot merge, and the hooks' clean-up of a clone the scan blocked. Every repository is a real
git repository in a temporary directory."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine import incoming as incoming_module
from cordon_scanner.engine.incoming import Incoming
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.errors import ConfigError, SourceError
from cordon_scanner.sources import registry as registry_module
from cordon_scanner.sources.registry import GitRepository


class Git:
    """Real git repositories in a temporary directory, and the configuration a check runs on."""

    @staticmethod
    def run(cwd: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-c", "init.defaultBranch=main", *args],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    @staticmethod
    def commit(repo: Path, files: dict[str, str], message: str = "change") -> str:
        for name, text in files.items():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text(text, encoding="utf-8")
        Git.run(repo, "add", "-A")
        Git.run(repo, "commit", "-q", "-m", message)
        return Git.run(repo, "rev-parse", "HEAD")

    @staticmethod
    def npm_project(dependency: str, version: str) -> dict[str, str]:
        lock = {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "dependencies": {dependency: version}},
                f"node_modules/{dependency}": {
                    "version": version,
                    "resolved": f"https://registry.npmjs.org/{dependency}/-/{dependency}-{version}.tgz",
                },
            },
        }
        return {
            "package.json": json.dumps({"name": "app", "dependencies": {dependency: version}}),
            "package-lock.json": json.dumps(lock),
        }

    @staticmethod
    def config() -> Config:
        return Incoming.config(Config.default().with_overrides(use_cache=False))


CLEAN = Git.npm_project("ms", "2.1.3")
COMPROMISED = Git.npm_project("flatmap-stream", "0.1.1")


class World:
    """A home of its own for git, so no developer's configuration or hooks reach a test."""

    @pytest.fixture(autouse=True)
    def _git_identity(
        self, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        home = tmp_path_factory.mktemp("home")
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        for key in ("AUTHOR", "COMMITTER"):
            monkeypatch.setenv(f"GIT_{key}_NAME", "Test")
            monkeypatch.setenv(f"GIT_{key}_EMAIL", "test@example.invalid")
        monkeypatch.delenv("CORDON_INCOMING", raising=False)

    @pytest.fixture
    def upstream(self, tmp_path: Path) -> Path:
        repo = tmp_path / "upstream"
        repo.mkdir()
        Git.run(repo, "init", "-q")
        Git.commit(repo, {"README.md": "app\n", **CLEAN}, "initial")
        return repo

    @pytest.fixture
    def mine(self, upstream: Path, tmp_path: Path) -> Path:
        target = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(target))
        return target


class TestTheDirectoryACloneIsGiven(World):
    @pytest.mark.parametrize("url", ["https://h.example/..", "https://h.example/-evil"])
    def test_a_url_that_would_name_an_option_or_a_parent_is_refused(self, url: str) -> None:
        with pytest.raises(ConfigError, match="cannot name a directory after"):
            Incoming.default_directory(url)

    @pytest.mark.parametrize(
        ("url", "name"),
        [
            ("https://h.example/org/app/", "app"),
            ("https://h.example/.git", "repository"),
            ("host:org/tool.git", "tool"),
        ],
    )
    def test_the_last_part_of_the_url_less_dot_git_names_it(self, url: str, name: str) -> None:
        assert Incoming.default_directory(url) == name


class TestCloneEdges(World):
    def test_the_branch_asked_for_is_the_one_scanned_and_checked_out(
        self, upstream: Path, tmp_path: Path
    ) -> None:
        Git.run(upstream, "checkout", "-q", "-b", "teammate")
        pushed = Git.commit(upstream, {"docs.md": "from the branch\n"}, "branch work")
        Git.run(upstream, "checkout", "-q", "main")
        target = tmp_path / "clone"
        check = Incoming.clone(str(upstream), target, Git.config(), branch="teammate")
        assert check is not None and check.ok and check.rev == pushed
        assert check.inherited == 0
        assert (target / "docs.md").read_text(encoding="utf-8") == "from the branch\n"

    def test_a_branch_that_would_be_read_as_an_option_is_refused(
        self, upstream: Path, tmp_path: Path
    ) -> None:
        with pytest.raises(ConfigError, match=r"the branch '-x' starts with a dash"):
            Incoming.clone(str(upstream), tmp_path / "clone", Git.config(), branch="-x")
        assert not (tmp_path / "clone").exists()

    def test_a_clone_git_cannot_make_is_a_source_error(self, tmp_path: Path) -> None:
        with pytest.raises(SourceError, match=r"git clone failed \(exit \d+\)"):
            Incoming.clone(str(tmp_path / "nowhere"), tmp_path / "clone", Git.config())

    def test_a_repository_with_no_commits_has_nothing_to_check(self, tmp_path: Path) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        Git.run(empty, "init", "-q")
        assert Incoming.clone(str(empty), tmp_path / "clone", Git.config()) is None

    def test_a_scan_that_fails_removes_the_clone_and_raises(
        self, upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(cls: Any, *args: Any, **keywords: Any) -> Any:
            raise RuntimeError("the scan broke")

        monkeypatch.setattr(Incoming, "check", classmethod(broken))
        with pytest.raises(RuntimeError, match="the scan broke"):
            Incoming.clone(str(upstream), tmp_path / "clone", Git.config())
        assert not (tmp_path / "clone").exists()

    def test_an_empty_directory_given_for_a_failed_clone_is_left_in_place_empty(
        self, upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(cls: Any, *args: Any, **keywords: Any) -> Any:
            raise KeyError("x")

        monkeypatch.setattr(Incoming, "check", classmethod(broken))
        target = tmp_path / "given"
        target.mkdir()
        with pytest.raises(KeyError):
            Incoming.clone(str(upstream), target, Git.config())
        assert target.is_dir() and list(target.iterdir()) == []

    def test_a_checkout_that_fails_after_a_clean_scan_is_a_source_error(
        self, upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real = Incoming.own_git

        def own_git(args: Any, cwd: Any, *, capture: bool = False) -> Any:
            if args[0] == "reset":
                return subprocess.CompletedProcess(args, 1)
            return real(args, cwd, capture=capture)

        monkeypatch.setattr(Incoming, "own_git", staticmethod(own_git))
        with pytest.raises(SourceError, match=r"checking out [0-9a-f]{12} failed \(exit 1\)"):
            Incoming.clone(str(upstream), tmp_path / "clone", Git.config())


class TestRemovingAClone(World):
    @staticmethod
    def rmtree_calling(monkeypatch: pytest.MonkeyPatch, failure: BaseException) -> None:
        def rmtree(root: Any, onexc: Any = None, onerror: Any = None, **keywords: Any) -> None:
            def removal(path: str) -> None:
                raise failure

            # Python 3.12 calls `onexc` with the exception; 3.11 calls `onerror` with its exc_info.
            if onexc is not None:
                onexc(removal, str(root), failure)
            else:
                onerror(removal, str(root), (type(failure), failure, failure.__traceback__))

        monkeypatch.setattr(incoming_module.shutil, "rmtree", rmtree)

    def test_a_file_already_gone_is_not_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.rmtree_calling(monkeypatch, FileNotFoundError("gone"))
        Incoming._remove(tmp_path, False)

    def test_a_file_that_stays_held_is_given_up_after_the_attempts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.rmtree_calling(monkeypatch, PermissionError("held"))
        monkeypatch.setattr(incoming_module, "_REMOVE_ATTEMPTS", 3)
        slept: list[float] = []
        monkeypatch.setattr(incoming_module.time, "sleep", slept.append)
        with pytest.raises(PermissionError, match="held"):
            Incoming._remove(tmp_path, False)
        assert slept == [0.05, 0.1]

    def test_a_held_file_is_tried_for_about_ten_seconds_before_it_is_given_up(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        slept: list[float] = []
        monkeypatch.setattr(incoming_module.time, "sleep", slept.append)
        self.rmtree_calling(monkeypatch, PermissionError("held"))
        with pytest.raises(PermissionError):
            Incoming._remove(tmp_path, False)
        assert len(slept) == 19
        assert 9 < sum(slept) < 10

    def test_the_directory_the_person_gave_is_kept_empty(self, tmp_path: Path) -> None:
        target = tmp_path / "given"
        (target / "objects").mkdir(parents=True)
        (target / "objects" / "pack").write_text("x", encoding="utf-8")
        Incoming._remove(target, True)
        assert target.is_dir() and list(target.iterdir()) == []

    def test_a_directory_made_for_the_clone_goes_with_it(self, tmp_path: Path) -> None:
        target = tmp_path / "made"
        target.mkdir()
        Incoming._remove(target, False)
        assert not target.exists()


class TestPullEdges(World):
    @pytest.mark.parametrize(
        ("remote", "branch", "what"), [("-x", None, "remote"), ("origin", "-y", "branch")]
    )
    def test_a_name_that_would_be_read_as_an_option_is_refused(
        self, mine: Path, remote: str, branch: str | None, what: str
    ) -> None:
        with pytest.raises(ConfigError, match=rf"the {what} '-[xy]' starts with a dash"):
            Incoming.pull(mine, Git.config(), remote=remote, branch=branch)

    def test_a_repository_with_no_commits_has_nothing_to_pull_into(self, tmp_path: Path) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        Git.run(empty, "init", "-q")
        with pytest.raises(ConfigError, match="no commits to pull into"):
            Incoming.pull(empty, Git.config())

    def test_a_branch_with_no_upstream_must_be_told_where_to_pull_from(
        self, upstream: Path
    ) -> None:
        with pytest.raises(ConfigError, match="has no upstream to pull from") as refused:
            Incoming.pull(upstream, Git.config())
        assert "cordon-scanner pull origin main" in str(refused.value.hint)

    def test_a_named_remote_and_branch_are_fetched_and_merged(
        self, upstream: Path, mine: Path
    ) -> None:
        pushed = Git.commit(upstream, {"docs.md": "more\n"}, "docs")
        check, outcome = Incoming.pull(mine, Git.config(), remote="origin", branch="main")
        assert check is not None and check.ok and outcome == f"merged {pushed[:12]}"
        assert Git.run(mine, "rev-parse", "HEAD") == pushed

    def test_a_remote_alone_is_fetched_whole(self, upstream: Path, mine: Path) -> None:
        pushed = Git.commit(upstream, {"docs.md": "more\n"}, "docs")
        check, outcome = Incoming.pull(mine, Git.config(), remote="origin")
        assert check is not None and check.ok and outcome == f"merged {pushed[:12]}"

    def test_a_fetch_that_fails_is_a_source_error(self, mine: Path) -> None:
        with pytest.raises(SourceError, match=r"git fetch failed \(exit \d+\)"):
            Incoming.pull(mine, Git.config(), remote="nowhere", branch="main")

    def test_what_the_checkout_already_holds_is_not_pulled_again(
        self, upstream: Path, mine: Path
    ) -> None:
        Git.commit(mine, {"mine.md": "local\n"}, "local work")
        assert Incoming.pull(mine, Git.config()) == (None, "already up to date")

    def test_a_clean_commit_git_cannot_fast_forward_is_scanned_and_not_merged(
        self, upstream: Path, mine: Path
    ) -> None:
        Git.commit(upstream, {"theirs.md": "theirs\n"}, "theirs")
        before = Git.commit(mine, {"mine.md": "mine\n"}, "mine")
        check, outcome = Incoming.pull(mine, Git.config())
        assert check is not None and check.ok
        assert outcome == (
            "scanned and passed, but git could not merge it as a fast-forward "
            "(pass --merge to allow a merge commit)"
        )
        assert Git.run(mine, "rev-parse", "HEAD") == before

    def test_a_merge_that_conflicts_is_reported_without_the_hint_to_allow_one(
        self, upstream: Path, mine: Path
    ) -> None:
        Git.commit(upstream, {"README.md": "theirs\n"}, "theirs")
        Git.commit(mine, {"README.md": "mine\n"}, "mine")
        check, outcome = Incoming.pull(mine, Git.config(), merge=True)
        assert check is not None and check.ok
        assert outcome == "scanned and passed, but git could not merge it"


class TestTheHooksEdges(World):
    def test_a_blocked_switch_that_cannot_go_back_goes_to_the_commit_it_came_from(
        self, upstream: Path, tmp_path: Path
    ) -> None:
        Git.run(upstream, "checkout", "-q", "-b", "teammate")
        Git.commit(upstream, COMPROMISED, "compromised")
        Git.run(upstream, "checkout", "-q", "main")
        mine = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(mine))
        main = Git.run(mine, "rev-parse", "HEAD")
        teammate = Git.run(mine, "rev-parse", "origin/teammate")
        check = Incoming.after_checkout(mine, main, teammate, "1", Git.config())
        assert check is not None and not check.ok
        assert Git.run(mine, "rev-parse", "HEAD") == main

    def test_a_clean_clone_keeps_its_files(self, mine: Path) -> None:
        head = Git.run(mine, "rev-parse", "HEAD")
        check = Incoming.after_checkout(mine, "0" * 40, head, "1", Git.config())
        assert check is not None and check.ok
        assert (mine / "README.md").is_file()
        assert not (mine / ".git" / "CORDON_BLOCKED").exists()

    def test_a_clean_switch_stays_where_it_went(self, upstream: Path, tmp_path: Path) -> None:
        Git.run(upstream, "checkout", "-q", "-b", "teammate")
        pushed = Git.commit(upstream, {"docs.md": "clean\n"}, "clean work")
        Git.run(upstream, "checkout", "-q", "main")
        mine = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(mine))
        main = Git.run(mine, "rev-parse", "HEAD")
        Git.run(mine, "checkout", "-q", "teammate")
        check = Incoming.after_checkout(mine, main, pushed, "1", Git.config())
        assert check is not None and check.ok
        assert Git.run(mine, "rev-parse", "HEAD") == pushed

    def test_a_merge_that_changed_nothing_is_not_scanned(self, mine: Path) -> None:
        assert Incoming.after_merge(mine, Git.config()) is None
        Git.run(mine, "update-ref", "ORIG_HEAD", "HEAD")
        assert Incoming.after_merge(mine, Git.config()) is None

    def test_a_clean_merge_is_kept(self, upstream: Path, mine: Path) -> None:
        pushed = Git.commit(upstream, {"docs.md": "more\n"}, "docs")
        Git.run(mine, "pull", "-q", "--ff-only")
        check = Incoming.after_merge(mine, Git.config())
        assert check is not None and check.ok
        assert Git.run(mine, "rev-parse", "HEAD") == pushed


class TestEmptyingABlockedClone(World):
    @pytest.fixture
    def blocked(self, upstream: Path, tmp_path: Path) -> Path:
        Git.commit(upstream, {**COMPROMISED, "docs/deep/a.md": "a\n", "docs/b.md": "b\n"}, "bad")
        mine = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(mine))
        return mine

    def blocked_hook(self, mine: Path) -> Any:
        head = Git.run(mine, "rev-parse", "HEAD")
        return Incoming.after_checkout(mine, "0" * 40, head, "1", Git.config())

    def test_every_tracked_file_and_the_folders_left_empty_are_removed(self, blocked: Path) -> None:
        check = self.blocked_hook(blocked)
        assert check is not None and not check.ok
        assert not (blocked / "docs").exists()
        assert not (blocked / "package.json").exists()
        assert (blocked / ".git" / "CORDON_BLOCKED").is_file()

    def test_a_tracked_file_already_gone_from_the_disk_is_skipped(self, blocked: Path) -> None:
        (blocked / "README.md").unlink()
        check = self.blocked_hook(blocked)
        assert check is not None and not check.ok
        assert not (blocked / "package-lock.json").exists()

    def test_a_file_that_cannot_be_removed_is_left_and_the_rest_still_go(
        self, blocked: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real = Path.unlink

        def unlink(self: Path, missing_ok: bool = False) -> None:
            if self.name == "package.json":
                raise PermissionError("held")
            real(self, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", unlink)
        self.blocked_hook(blocked)
        assert (blocked / "package.json").is_file()
        assert not (blocked / "package-lock.json").exists()

    def test_a_folder_holding_a_file_git_does_not_track_is_left(self, blocked: Path) -> None:
        (blocked / "docs" / "mine.txt").write_text("not tracked", encoding="utf-8")
        self.blocked_hook(blocked)
        assert (blocked / "docs" / "mine.txt").read_text(encoding="utf-8") == "not tracked"
        assert not (blocked / "docs" / "b.md").exists()
        assert not (blocked / "docs" / "deep").exists()

    def test_a_link_among_the_tracked_files_is_removed_and_not_followed(
        self, upstream: Path, tmp_path: Path
    ) -> None:
        outside = tmp_path / "outside.txt"
        outside.write_text("keep", encoding="utf-8")
        Git.commit(upstream, COMPROMISED, "bad")
        (upstream / "link").symlink_to(outside)
        Git.commit(upstream, {}, "link")
        mine = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(mine))
        check = self.blocked_hook(mine)
        assert check is not None and not check.ok
        assert not (mine / "link").is_symlink()
        assert outside.read_text(encoding="utf-8") == "keep"


class Watched:
    """Every handle on the repository at `root` the code under test opens, and which of them it closed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
        self.opened: list[GitRepository] = []
        self.closed: list[GitRepository] = []
        watcher = self

        class Recorded(GitRepository):
            def __init__(this, path: Any, *args: Any, **keywords: Any) -> None:
                if Path(path).resolve() == root.resolve():
                    watcher.opened.append(this)
                super().__init__(path, *args, **keywords)

            def close(this) -> None:
                watcher.closed.append(this)
                super().close()

        monkeypatch.setattr(registry_module, "GitRepository", Recorded)

    def all_closed(self) -> bool:
        kept = [r for r in self.opened if not any(r is c for c in self.closed)]
        assert self.opened, "no repository handle was opened"
        assert not kept, f"{len(kept)} of {len(self.opened)} handles were never closed"
        return True


class TestEveryRepositoryHandleIsClosed(World):
    """Its `git cat-file --batch` child runs in the repository; one left open outlives the command."""

    def test_a_pull_that_merges(
        self, upstream: Path, mine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Git.commit(upstream, {"docs.md": "more\n"}, "docs")
        watched = Watched(monkeypatch, mine)
        check, _ = Incoming.pull(mine, Git.config())
        assert check is not None and check.ok
        assert watched.all_closed()

    def test_a_pull_that_is_blocked(
        self, upstream: Path, mine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Git.commit(upstream, COMPROMISED, "compromised")
        watched = Watched(monkeypatch, mine)
        check, _ = Incoming.pull(mine, Git.config())
        assert check is not None and not check.ok
        assert watched.all_closed()

    def test_a_clone_hook_that_empties_the_tree(
        self, upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Git.commit(upstream, COMPROMISED, "compromised")
        mine = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(mine))
        watched = Watched(monkeypatch, mine)
        head = Git.run(mine, "rev-parse", "HEAD")
        Incoming.after_checkout(mine, "0" * 40, head, "1", Git.config())
        assert watched.all_closed()

    def test_a_switch_hook_that_goes_back(
        self, upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Git.run(upstream, "checkout", "-q", "-b", "teammate")
        Git.commit(upstream, COMPROMISED, "compromised")
        Git.run(upstream, "checkout", "-q", "main")
        mine = tmp_path / "mine"
        Git.run(tmp_path, "clone", "-q", str(upstream), str(mine))
        main = Git.run(mine, "rev-parse", "HEAD")
        teammate = Git.run(mine, "rev-parse", "origin/teammate")
        watched = Watched(monkeypatch, mine)
        Incoming.after_checkout(mine, main, teammate, "1", Git.config())
        assert watched.all_closed()

    def test_a_merge_hook_that_undoes_the_merge(
        self, upstream: Path, mine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Git.commit(upstream, COMPROMISED, "compromised")
        Git.run(mine, "pull", "-q", "--ff-only")
        watched = Watched(monkeypatch, mine)
        check = Incoming.after_merge(mine, Git.config())
        assert check is not None and not check.ok
        assert watched.all_closed()
