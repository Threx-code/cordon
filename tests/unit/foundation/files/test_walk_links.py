"""The walk never goes through a link it meets: a symbolic link, or on Windows a directory junction.

Each platform makes its own real link: a junction on Windows (`_winapi.CreateJunction`, no privilege needed), a
directory symlink elsewhere. A test that made only one kind would skip on the other platform, and the walk on that
platform would go unproven.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from cordon_scanner.foundation.files.walk import Links, Walker


class DirLink:
    @staticmethod
    def make(link: Path, target: Path) -> None:
        if sys.platform == "win32":
            import _winapi  # type: ignore[import-not-found]

            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)


class Tree:
    @staticmethod
    def with_outside(tmp_path: Path) -> tuple[Path, Path]:
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("outside the root", encoding="utf-8")
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "app.py").write_text("print(1)\n", encoding="utf-8")
        return repo, outside

    @staticmethod
    def names(walker: Walker, root: Path) -> set[str]:
        return {entry.rel_path for entry in walker.walk(root) if not entry.is_symlink}


class TestALinkInsideTheRoot:
    def test_a_link_to_a_directory_outside_is_never_entered(self, tmp_path: Path) -> None:
        repo, outside = Tree.with_outside(tmp_path)
        DirLink.make(repo / "keys", outside)
        walker = Walker()
        assert Tree.names(walker, repo) == {"src/app.py"}
        assert walker.stats.symlinks_skipped == 1

    def test_a_link_to_the_root_itself_is_not_a_loop(self, tmp_path: Path) -> None:
        repo, _ = Tree.with_outside(tmp_path)
        DirLink.make(repo / "src" / "up", repo)
        walker = Walker()
        assert Tree.names(walker, repo) == {"src/app.py"}
        assert walker.stats.symlinks_skipped == 1

    def test_a_link_to_a_directory_inside_is_not_read_twice(self, tmp_path: Path) -> None:
        repo, _ = Tree.with_outside(tmp_path)
        DirLink.make(repo / "again", repo / "src")
        walker = Walker()
        assert Tree.names(walker, repo) == {"src/app.py"}

    def test_a_reparse_point_is_a_link_whatever_its_mode(self) -> None:
        """A junction's mode says directory; its attributes say reparse point (Windows only sets them)."""
        directory = SimpleNamespace(st_mode=0o040755, st_file_attributes=0x10)
        junction = SimpleNamespace(st_mode=0o040755, st_file_attributes=0x10 | Links.REPARSE_POINT)
        posix_dir = SimpleNamespace(st_mode=0o040755)
        symlink = SimpleNamespace(st_mode=0o120777)
        assert [Links.is_link(s) for s in (directory, junction, posix_dir, symlink)] == [  # type: ignore[arg-type]
            False,
            True,
            False,
            True,
        ]

    def test_a_directory_that_cannot_be_examined_is_said_and_not_entered(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        repo, _ = Tree.with_outside(tmp_path)
        real = Path.lstat

        def failing(self: Path):
            if self.name == "src":
                raise PermissionError(13, "denied", str(self))
            return real(self)

        monkeypatch.setattr(Path, "lstat", failing)
        walker = Walker()
        assert Tree.names(walker, repo) == set()
        assert [e.path for e in walker.stats.errors] == ["src"]


class TestALinkNamedAsTheRoot:
    def test_it_is_walked_and_recorded_as_a_link(self, tmp_path: Path) -> None:
        _repo, outside = Tree.with_outside(tmp_path)
        link = tmp_path / "named"
        DirLink.make(link, outside)
        walker = Walker()
        assert Tree.names(walker, link) == {"secret.txt"}
        assert walker.stats.root_was_link is True and Links.named(link) is True

    def test_an_ordinary_root_is_not(self, tmp_path: Path) -> None:
        repo, _ = Tree.with_outside(tmp_path)
        walker = Walker()
        Tree.names(walker, repo)
        assert walker.stats.root_was_link is False and Links.named(repo) is False

    def test_a_root_that_cannot_be_read_is_not_a_link(self, tmp_path: Path) -> None:
        assert Links.named(tmp_path / "absent") is False
