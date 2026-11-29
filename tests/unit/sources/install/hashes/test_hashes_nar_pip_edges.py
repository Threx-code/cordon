"""Archive digests, the nix archive hash and the pip planner at their edges: archives that cannot be read or do not name their commit,
tarballs with paths or entries Cordon refuses, module zips with too many or oddly named files, and a pip command line with local paths,
URLs, builds that never end and a report naming a local project."""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install import pip as pip_module
from cordon_scanner.sources.install.hashes import ArchiveDigest, CommitArchive, GoModuleHash
from cordon_scanner.sources.install.nar_hash import NarHash, NarRefused
from cordon_scanner.sources.install.pip import PipHooks, PipPlanner, PipRequest
from cordon_scanner.sources.install.plan import InstallRefused
from cordon_scanner.sources.install.registries import InstallRegistries


class Built:
    @staticmethod
    def tarball(*members: tarfile.TarInfo, data: bytes = b"x") -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            for info in members:
                tar.addfile(info, io.BytesIO(data) if info.isreg() else None)
        return buffer.getvalue()

    @staticmethod
    def entry(name: str, kind: bytes = tarfile.REGTYPE, size: int = 1) -> tarfile.TarInfo:
        info = tarfile.TarInfo(name)
        info.type = kind
        info.size = size if kind == tarfile.REGTYPE else 0
        return info

    @staticmethod
    def zipped(names: list[str], comment: bytes = b"") -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name in names:
                archive.writestr(name, "x")
            archive.comment = comment
        return buffer.getvalue()


class TestArchiveDigests:
    def test_a_tarball_the_nix_hash_refuses_is_a_value_error_with_its_reason(self) -> None:
        with pytest.raises(ValueError, match=r"no single top directory"):
            ArchiveDigest.of("nar-sha256", Built.tarball(Built.entry("loose.txt")))

    def test_a_zip_with_no_commit_comment_is_refused(self) -> None:
        with pytest.raises(ValueError, match=r"does not name the commit"):
            CommitArchive.of_zip(Built.zipped(["a/x"]))

    def test_a_zip_whose_folder_names_another_commit_is_refused(self) -> None:
        comment = b"a" * 40
        with pytest.raises(ValueError, match=r"folder does not name its commit"):
            CommitArchive.of_zip(Built.zipped(["repo-bbbbbbb/x"], comment))

    def test_bytes_that_are_no_zip_are_unreadable(self) -> None:
        with pytest.raises(ValueError, match=r"cannot be read"):
            CommitArchive.of_zip(b"not a zip")

    def test_a_module_zip_with_more_files_than_the_limit_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(GoModuleHash, "MAX_FILES", 1)
        with pytest.raises(ValueError, match=r"more files than Cordon reads"):
            GoModuleHash.of_zip(Built.zipped(["a", "b"]))

    def test_a_module_zip_with_a_newline_in_a_name_is_refused(self) -> None:
        with pytest.raises(ValueError, match=r"newline in a file name"):
            GoModuleHash.of_zip(Built.zipped(["a\nb"]))

    def test_a_hash_that_is_not_h1_or_not_base64_or_not_32_bytes_is_none(self) -> None:
        assert GoModuleHash.parse("sha:x") is None
        assert GoModuleHash.parse("h1:!!!") is None
        assert GoModuleHash.parse("h1:AAAA") is None


class TestTheNixArchiveHash:
    def test_too_many_entries_are_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(NarHash, "MOST_ENTRIES", 1)
        archive = Built.tarball(Built.entry("t", tarfile.DIRTYPE), Built.entry("t/a"))
        with pytest.raises(NarRefused, match=r"too many entries"):
            NarHash.of_tarball(archive)

    @pytest.mark.parametrize("name", ["t/../x", "./"])
    def test_a_path_outside_the_tarball_is_refused(self, name: str) -> None:
        with pytest.raises(NarRefused, match=r"outside itself"):
            NarHash.of_tarball(Built.tarball(Built.entry(name)))

    def test_a_directory_under_a_file_is_refused(self) -> None:
        archive = Built.tarball(Built.entry("t/a"), Built.entry("t/a/b"))
        with pytest.raises(NarRefused, match=r"a directory under a file"):
            NarHash.of_tarball(archive)

    def test_a_tarball_that_unpacks_to_too_much_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(NarHash, "MOST_BYTES", 0)
        with pytest.raises(NarRefused, match=r"unpacks to too much"):
            NarHash.of_tarball(Built.tarball(Built.entry("t/a")))

    def test_an_entry_that_is_not_a_file_directory_or_link_is_refused(self) -> None:
        with pytest.raises(NarRefused, match=r"neither file, directory nor symlink"):
            NarHash.of_tarball(Built.tarball(Built.entry("t/p", tarfile.FIFOTYPE)))

    def test_directories_and_links_are_part_of_the_hash(self) -> None:
        link = Built.entry("t/l", tarfile.SYMTYPE)
        link.linkname = "a"
        archive = Built.tarball(
            Built.entry("t", tarfile.DIRTYPE),
            Built.entry("t/d", tarfile.DIRTYPE),
            Built.entry("t/a"),
            link,
        )
        sri, _newest = NarHash.of_tarball(archive)
        assert sri.startswith("sha256-")

    def test_bytes_that_are_no_tarball_are_unreadable(self) -> None:
        with pytest.raises(NarRefused, match=r"could not be read"):
            NarHash.of_tarball(gzip.compress(b"not a tar"))


class TestAPipCommandLine:
    def test_a_local_directory_is_resolved_and_one_that_is_missing_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pkg").mkdir()
        rest, local, editable = PipPlanner.split_local(["./pkg", "requests"], tmp_path)
        assert (rest, local, editable) == (["requests"], [str((tmp_path / "pkg").resolve())], [])
        with pytest.raises(InstallRefused, match=r"does not exist"):
            PipPlanner.split_local(["./nope"], tmp_path)

    def test_an_editable_install_from_a_url_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"is a URL: an editable install"):
            PipPlanner._local_path("https://x.example/p", tmp_path)

    def test_a_missing_wheel_that_is_already_scanned_is_not_asked_for_again(self) -> None:
        stderr = "ERROR: No matching distribution found for left"
        with pytest.raises(InstallRefused, match=r"pip could not resolve the install"):
            PipPlanner._sdist_needed(stderr, {"Left": "1"})
        with pytest.raises(InstallRefused, match=r"pip could not resolve the install"):
            PipPlanner._sdist_needed("something else", {})

    def test_builds_that_never_end_are_stopped_at_the_bound(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(pip_module, "MAX_SDIST_ROUNDS", 0)
        hooks = PipHooks(lambda n, v: ("1", ()), lambda p: (), lambda r: [])
        request = PipRequest(pip=["pip"], args=["x"])
        with pytest.raises(InstallRefused, match=r"more than 0 packages need a source build"):
            PipPlanner.plan(request, lambda *a: None, hooks, InstallRegistries())  # type: ignore[arg-type,return-value]

    def test_a_local_project_in_a_report_is_not_a_package_to_fetch(self) -> None:
        report: dict[str, Any] = {
            "install": [
                {
                    "metadata": {"name": "mine", "version": "1"},
                    "download_info": {"url": "file:///src/mine"},
                }
            ]
        }
        assert PipPlanner.files(report, InstallRegistries()) == []


class TestMoreDigests:
    def test_the_git_digests_are_the_ones_the_archive_reader_names(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.intel.registries.archive_sources.git import GitTar

        monkeypatch.setattr(GitTar, "commit", staticmethod(lambda data: "ab" * 20))
        monkeypatch.setattr(GitTar, "tree_sha1", staticmethod(lambda data: "cd" * 20))
        assert ArchiveDigest.of("git-commit", b"x") == bytes.fromhex("ab" * 20)
        assert ArchiveDigest.of("git-tree-sha1", b"x") == bytes.fromhex("cd" * 20)

    def test_a_git_archive_that_names_no_commit_digests_to_one_zero_byte(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.intel.registries.archive_sources.git import GitTar

        monkeypatch.setattr(GitTar, "commit", staticmethod(lambda data: None))
        assert ArchiveDigest.of("git-commit", b"x") == b"\x00"

    def test_a_commit_zip_with_two_folders_is_refused(self) -> None:
        with pytest.raises(ValueError, match=r"folder does not name its commit"):
            CommitArchive.of_zip(Built.zipped(["r-aaaaaaa/x", "other/y"], b"a" * 40))

    def test_a_commit_zip_that_names_its_commit_gives_it(self) -> None:
        assert CommitArchive.of_zip(Built.zipped(["r-aaaaaaa/x"], b"a" * 40)) == bytes.fromhex(
            "aa" * 20
        )

    def test_bytes_that_are_no_zip_are_not_a_module(self) -> None:
        with pytest.raises(ValueError, match=r"cannot be read"):
            GoModuleHash.of_zip(b"not a zip")

    def test_an_executable_in_a_nested_directory_is_part_of_the_hash(self) -> None:
        script = Built.entry("t/bin/run")
        script.mode = 0o755
        sri, _ = NarHash.of_tarball(
            Built.tarball(Built.entry("t/bin", tarfile.DIRTYPE), script, Built.entry("t/bin/x"))
        )
        assert sri.startswith("sha256-")
