"""Installed editor extensions at their edges: a file that cannot be read, folders with links, special files or too many files,
a signed package that names nothing of what was added or cannot be opened, and an extension whose folder or release cannot be
checked."""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.extensions.extension_integrity import InstalledExtensions
from cordon_scanner.intel.provenance.bazel_provenance import ModuleCheck
from cordon_scanner.intel.registry import OpenVsxSignature


class Built:
    @staticmethod
    def package(files: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        return buffer.getvalue()


class TestHashingAFile:
    def test_a_file_that_cannot_be_read_has_no_digest(self, tmp_path: Path) -> None:
        assert InstalledExtensions.digest(tmp_path / "missing") is None


class TestListingAFolder:
    def test_links_and_special_files_are_not_members_and_the_rest_are(self, tmp_path: Path) -> None:
        (tmp_path / "real.js").write_text("x", encoding="utf-8")
        (tmp_path / "link.js").symlink_to(tmp_path / "real.js")
        if hasattr(os, "mkfifo"):  # Windows has no named pipes in the file system
            os.mkfifo(tmp_path / "pipe")
        assert set(InstalledExtensions.members(tmp_path) or {}) == {"extension/real.js"}

    def test_a_folder_that_cannot_be_listed_is_skipped(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "sub").mkdir()
        (tmp_path / "a.js").write_text("x", encoding="utf-8")
        real = Path.iterdir

        def iterdir(self: Path) -> Any:
            if self.name == "sub":
                raise OSError("denied")
            return real(self)

        monkeypatch.setattr(Path, "iterdir", iterdir)
        assert set(InstalledExtensions.members(tmp_path) or {}) == {"extension/a.js"}

    def test_more_files_than_the_limit_are_not_listed_at_all(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(InstalledExtensions, "MAX_FILES", 1)
        for name in ("a.js", "b.js"):
            (tmp_path / name).write_text("x", encoding="utf-8")
        assert InstalledExtensions.members(tmp_path) is None


class TestWhichAddedFilesASignedFileNames:
    def test_nothing_added_is_named_by_nothing(self) -> None:
        assert InstalledExtensions.mentioned([], b"") == set()

    def test_a_signed_file_past_the_size_limit_is_not_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(InstalledExtensions, "MENTION_FILE_BYTES", 4)
        package = Built.package({"extension/main.js": b"require('./helper.js')"})
        assert InstalledExtensions.mentioned(["helper.js"], package) == set()

    def test_the_signed_files_read_stop_at_the_total(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(InstalledExtensions, "MENTION_TOTAL_BYTES", 3)
        package = Built.package({"extension/main.js": b"require('./helper.js')"})
        assert InstalledExtensions.mentioned(["helper.js"], package) == set()

    def test_a_package_that_is_no_zip_names_nothing(self) -> None:
        assert InstalledExtensions.mentioned(["helper.js"], b"not a zip") == set()


class TestInstalledExtensions:
    ENTRY: ClassVar[dict[str, str]] = {"editor": "vscodium", "id": "pub.ext", "version": "1.0.0"}

    def test_a_folder_that_cannot_be_checked_is_not_judged(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(InstalledExtensions, "members", classmethod(lambda cls, folder: None))
        assert InstalledExtensions.findings([(self.ENTRY, tmp_path)]) == []

    def test_a_release_open_vsx_cannot_verify_is_not_judged(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(InstalledExtensions, "members", classmethod(lambda cls, folder: {}))
        monkeypatch.setattr(
            OpenVsxSignature,
            "signed_package",
            staticmethod(lambda identifier, version: ModuleCheck("unverified", "no signature")),
        )
        assert InstalledExtensions.findings([(self.ENTRY, tmp_path)]) == []
