"""A bundled copy of a known package is identical, modified or unknown by its bytes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner.cloud.results import SignedResults
from cordon_scanner.ecosystems.vendored.vendored_copies import VendoredCopies

PURL = "pkg:npm/left-pad@1.3.0"


class Files:
    @staticmethod
    def tree(index_js: str) -> dict[str, bytes]:
        manifest = json.dumps({"name": "left-pad", "version": "1.3.0"}).encode()
        return {
            "package.json": json.dumps({"name": "host", "version": "2.0.0"}).encode(),
            "src/main.js": b"require('../vendor/left-pad');\n",
            "vendor/left-pad/package.json": manifest,
            "vendor/left-pad/index.js": index_js.encode(),
        }


class TestVendoredCopies:
    def original(self) -> str:
        return VendoredCopies.digest(Files.tree("module.exports = pad;\n"), "vendor/left-pad")

    def test_a_byte_identical_copy_is_identical(self) -> None:
        (copy,) = VendoredCopies.of(Files.tree("module.exports = pad;\n"), {PURL: self.original()})
        assert (copy.path, copy.purl, copy.state) == ("vendor/left-pad", PURL, "identical")

    def test_a_changed_copy_is_modified(self) -> None:
        (copy,) = VendoredCopies.of(Files.tree("module.exports = evil;\n"), {PURL: self.original()})
        assert copy.state == "modified" and copy.digest != self.original()

    def test_a_package_the_caller_has_no_digest_for_is_unknown_never_identical(self) -> None:
        (copy,) = VendoredCopies.of(Files.tree("module.exports = pad;\n"), {})
        assert copy.state == "unknown"

    def test_the_hosts_own_manifest_and_an_install_are_not_copies(self) -> None:
        files = {
            **Files.tree("x"),
            "node_modules/dep/package.json": b'{"name":"dep","version":"1.0.0"}',
        }
        assert [c.path for c in VendoredCopies.of(files)] == ["vendor/left-pad"]

    def test_a_manifest_that_names_no_package_is_not_a_copy(self) -> None:
        assert VendoredCopies.of({"a/package.json": b"{not json", "b/package.json": b"{}"}) == ()

    def test_a_scoped_name_is_written_as_a_package_url(self) -> None:
        files = {"v/s/package.json": b'{"name":"@acme/util","version":"1.0.0"}'}
        assert VendoredCopies.of(files)[0].purl == "pkg:npm/%40acme%2Futil@1.0.0"


class TestADirectoryReadPastItsBounds:
    def write(self, root: Path) -> str:
        base = root / "vendor" / "left-pad"
        base.mkdir(parents=True)
        (base / "package.json").write_text(
            '{"name":"left-pad","version":"1.3.0"}', encoding="utf-8"
        )
        (base / "index.js").write_text("module.exports = pad;\n" + "// " * 100, encoding="utf-8")
        return "pkg:npm/left-pad@1.3.0"

    def whole(self, root: Path) -> str:
        return VendoredCopies.of_directory(root)[0].digest

    def test_a_copy_read_whole_is_compared(self, tmp_path: Path) -> None:
        purl = self.write(tmp_path)
        known = {purl: self.whole(tmp_path)}
        assert VendoredCopies.of_directory(tmp_path, known)[0].state == "identical"

    def test_the_file_count_bound_makes_the_copy_partial_not_identical(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        purl = self.write(tmp_path)
        known = {purl: self.whole(tmp_path)}
        monkeypatch.setattr(VendoredCopies, "MAX_FILES", 1)
        assert VendoredCopies.of_directory(tmp_path, known)[0].state == "partial"

    def test_a_file_past_the_size_bound_makes_the_copy_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.write(tmp_path)
        monkeypatch.setattr(VendoredCopies, "MAX_BYTES", 100)
        assert VendoredCopies.of_directory(tmp_path)[0].state == "partial"

    def test_a_link_inside_the_copy_makes_it_partial(self, tmp_path: Path) -> None:
        self.write(tmp_path)
        (tmp_path / "vendor" / "left-pad" / "link.js").symlink_to(
            tmp_path / "vendor" / "left-pad" / "index.js"
        )
        assert VendoredCopies.of_directory(tmp_path)[0].state == "partial"


class TestTheDigestAndThePackageUrl:
    def digest_of(self, files: dict[str, bytes]) -> str:
        return VendoredCopies.of({"v/package.json": b'{"name":"p","version":"1.0.0"}', **files})[
            0
        ].digest

    def test_a_file_name_with_a_newline_cannot_pass_for_two_files(self) -> None:
        two = self.digest_of({"v/a": b"1", "v/b": b"2"})
        forged = self.digest_of({f"v/a\0{hashlib.sha256(b'1').hexdigest()}\nb": b"2"})
        assert forged != two

    def test_a_version_is_quoted_and_a_long_name_or_version_names_no_package(self) -> None:
        odd = {"v/package.json": b'{"name":"p","version":"1.0.0+a b/c"}'}
        assert VendoredCopies.of(odd)[0].purl == "pkg:npm/p@1.0.0%2Ba%20b%2Fc"
        long_name = {"v/package.json": json.dumps({"name": "n" * 300, "version": "1"}).encode()}
        long_version = {"v/package.json": json.dumps({"name": "n", "version": "1" * 100}).encode()}
        assert VendoredCopies.of(long_name) == () and VendoredCopies.of(long_version) == ()

    def test_the_upload_form_carries_no_state_but_marks_a_partial_copy(self) -> None:
        files = {"v/package.json": b'{"name":"p","version":"1.0.0"}'}
        whole = VendoredCopies.of(files)[0].to_dict()
        cut = VendoredCopies.of(files, partial=frozenset({"v"}))[0].to_dict()
        assert "state" not in whole and "partial" not in whole and cut["partial"] is True


class TestTheTreeDigestOfARelease:
    FILES: ClassVar[dict[str, bytes]] = {
        "package.json": b'{"name":"left-pad","version":"1.3.0"}',
        "index.js": b"module.exports = pad;\n",
        "lib/util.js": b"exports.x = 1;\n",
    }

    def test_it_equals_the_digest_of_a_copy_at_any_depth(self) -> None:
        copy = {f"vendor/deep/left-pad/{path}": data for path, data in self.FILES.items()}
        assert VendoredCopies.tree_digest(self.FILES) == VendoredCopies.digest(
            copy, "vendor/deep/left-pad"
        )
        (found,) = VendoredCopies.of(
            copy, {"pkg:npm/left-pad@1.3.0": VendoredCopies.tree_digest(self.FILES)}
        )
        assert found.state == "identical"

    def test_the_vector_for_the_backend(self) -> None:
        """Invented files and their digest: the analyser's implementation must give exactly this."""
        assert VendoredCopies.tree_digest(self.FILES) == self.EXPECTED

    EXPECTED = "sha256:bd9f78f159c401070d661556e649a8fae099c7c89132d25cd1b71a4dfbbd115a"

    def test_it_is_the_reference_digest_every_registry_release_carries(self) -> None:
        from cordon_scanner.contracts.digests import ArtifactDigests

        modes = {"index.js": "755"}
        entries = [(p, modes.get(p, "644"), d) for p, d in self.FILES.items()]
        assert VendoredCopies.tree_digest(self.FILES, modes) == ArtifactDigests.of_tree(entries)
        assert VendoredCopies.tree_digest(self.FILES, modes) != VendoredCopies.tree_digest(
            self.FILES
        )

    def test_an_executable_file_on_disk_is_recorded_with_the_execute_mode(
        self, tmp_path: Path
    ) -> None:
        """On every platform: POSIX reads the execute bit, Windows reads git's record of it (it keeps no bit of its own),
        so one checkout gives one digest wherever it is scanned."""
        import subprocess

        base = tmp_path / "vendor" / "left-pad"
        base.mkdir(parents=True)
        (base / "package.json").write_text(self.FILES["package.json"].decode(), encoding="utf-8")
        run = base / "run.sh"
        run.write_text("#!/bin/sh\n", encoding="utf-8")
        run.chmod(0o755)
        git = ["git", "-C", str(tmp_path), "-c", "core.fileMode=true", "-c", "safe.directory=*"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "--chmod=+x", "vendor/left-pad/run.sh"], check=True)
        subprocess.run([*git, "add", "vendor/left-pad/package.json"], check=True)
        (found,) = SignedResults.vendored(tmp_path)
        files = {"package.json": self.FILES["package.json"], "run.sh": b"#!/bin/sh\n"}
        assert found["digest"] == VendoredCopies.tree_digest(files, {"run.sh": "755"})

    def test_where_no_execute_bit_is_kept_git_record_gives_the_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """As Windows sees it, on any platform: the bit on disk is not read, git's record is, so the digest is the same as on
        POSIX; and a file git does not record makes the copy `partial`, never a guessed 644."""
        import subprocess

        monkeypatch.setattr(VendoredCopies, "NO_EXEC_BIT", True)
        base = tmp_path / "vendor" / "left-pad"
        base.mkdir(parents=True)
        (base / "package.json").write_text(self.FILES["package.json"].decode(), encoding="utf-8")
        run = base / "run.sh"
        run.write_text("#!/bin/sh\n", encoding="utf-8")
        run.chmod(0o644)  # nothing on disk says executable: only git's record does
        git = ["git", "-C", str(tmp_path), "-c", "core.fileMode=false", "-c", "safe.directory=*"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "--chmod=+x", "vendor/left-pad/run.sh"], check=True)
        subprocess.run([*git, "add", "vendor/left-pad/package.json"], check=True)
        (found,) = SignedResults.vendored(tmp_path)
        files = {"package.json": self.FILES["package.json"], "run.sh": b"#!/bin/sh\n"}
        assert found["digest"] == VendoredCopies.tree_digest(files, {"run.sh": "755"})
        (unrecorded,) = VendoredCopies.of_directory(tmp_path)
        assert unrecorded.state == "partial"


class TestWhatCannotBeReadIsSaid:
    """A file the copy cannot read whole makes the copy `partial`, never `identical` or `modified`, and never an error that
    loses the scan's upload."""

    MANIFEST = b'{"name": "left-pad", "version": "1.3.0"}'

    @staticmethod
    def tree(tmp_path: Path, files: dict[str, bytes]) -> Path:
        base = tmp_path / "vendor" / "left-pad"
        base.mkdir(parents=True)
        (base / "package.json").write_bytes(TestWhatCannotBeReadIsSaid.MANIFEST)
        for name, data in files.items():
            (base / name).write_bytes(data)
        return base

    def test_a_file_that_cannot_be_opened_makes_its_copy_partial(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        self.tree(tmp_path, {"index.js": b"x", "locked.js": b"y"})
        real = Path.open

        def denied(self: Path, *args, **kwargs):  # type: ignore[no-untyped-def]
            if self.name == "locked.js":
                raise PermissionError(13, "locked by another process", str(self))
            return real(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", denied)
        (found,) = VendoredCopies.of_directory(tmp_path, {})
        assert found.state == "partial"

    def test_a_file_replaced_between_its_stat_and_its_read_is_not_read(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import os as os_module

        base = self.tree(tmp_path, {"index.js": b"x"})
        other = (base / "package.json").stat()
        real = os_module.fstat

        def swapped(fd: int):  # type: ignore[no-untyped-def]
            return other if real(fd).st_size == 1 else real(fd)

        monkeypatch.setattr("cordon_scanner.ecosystems.vendored.vendored_copies.os.fstat", swapped)
        (found,) = VendoredCopies.of_directory(tmp_path, {})
        assert found.state == "partial"

    def test_past_the_bytes_in_all_the_rest_is_said(self, tmp_path: Path, monkeypatch) -> None:
        self.tree(tmp_path, {"a.js": b"a" * 64, "b.js": b"b" * 64})
        monkeypatch.setattr(VendoredCopies, "MAX_TOTAL_BYTES", len(self.MANIFEST) + 64)
        (found,) = VendoredCopies.of_directory(tmp_path, {})
        assert found.state == "partial"

    def test_past_the_candidate_bound_the_rest_is_not_walked(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        for i in range(3):
            base = tmp_path / "vendor" / f"p{i}"
            base.mkdir(parents=True)
            (base / "package.json").write_bytes(b'{"name": "p%d", "version": "1.0.0"}' % i)
        monkeypatch.setattr(VendoredCopies, "MAX_CANDIDATES", 2)
        assert [c.path for c in VendoredCopies.of_directory(tmp_path, {})] == [
            "vendor/p0",
            "vendor/p1",
        ]

    def test_a_linked_directory_inside_a_copy_is_not_followed_and_is_said(
        self, tmp_path: Path
    ) -> None:
        from unit.foundation.files.test_walk_links import DirLink

        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"not the package's")
        base = self.tree(tmp_path / "repo", {"index.js": b"x"})
        DirLink.make(base / "lib", outside)
        (found,) = VendoredCopies.of_directory(tmp_path / "repo", {})
        assert found.state == "partial"

    def test_a_copy_read_whole_is_compared(self, tmp_path: Path) -> None:
        self.tree(tmp_path, {"index.js": b"x"})
        (found,) = VendoredCopies.of_directory(tmp_path, {})
        assert found.state == "unknown"  # read whole, no reference given
