"""Bundles at their edges: a failed report that names nothing, members with unsafe names or that are not files, manifests that are
malformed, signatures that are not hex, bundles and members past their size limits, files that are no bundle, and a member that would
be written outside the directory it is installed into."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from cordon_scanner.engine import bundle as bundle_module
from cordon_scanner.engine.bundle import MANIFEST_NAME, Bundle, BundleReport
from cordon_scanner.foundation.errors import ArchiveError, ConfigError
from cordon_scanner.intel.registry import AdvisoryBundle


class Built:
    @staticmethod
    def archive(path: Path, members: dict[str, bytes], manifest: bytes | None = None) -> Path:
        listed = Bundle.render_manifest(
            (Bundle.digest(data), name) for name, data in members.items()
        )
        with tarfile.open(path, "w:gz") as tar:
            for name, data in {**members, MANIFEST_NAME: manifest or listed}.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return path


class TestWhatAReportSays:
    def test_a_failed_report_with_no_problem_still_says_it_failed(self) -> None:
        assert BundleReport(ok=False).summary() == "bundle failed verification"

    def test_a_failed_report_names_its_problems(self) -> None:
        assert BundleReport(ok=False, problems=["a", "b"]).summary() == "a; b"


class TestMakingABundle:
    def test_a_name_that_climbs_out_is_refused(self, tmp_path: Path) -> None:
        source = tmp_path / "f"
        source.write_text("x", encoding="utf-8")
        with pytest.raises(ConfigError, match=r"unsafe name for a bundle member"):
            Bundle.create(tmp_path / "b.tgz", files=[("../f", source)])

    def test_a_path_that_is_not_a_file_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match=r"not a file"):
            Bundle.create(tmp_path / "b.tgz", files=[("f", tmp_path)])


class TestTheManifest:
    def test_a_line_with_no_digest_is_malformed(self) -> None:
        with pytest.raises(ArchiveError, match=r"malformed manifest line"):
            Bundle.parse_manifest("not-a-digest  file\n")

    def test_a_signature_that_is_not_hex_does_not_authenticate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AdvisoryBundle, "pinned_key_hex", staticmethod(lambda: "00" * 32))
        assert Bundle.manifest_authenticated(b"manifest", b"not hex") is False


class TestVerifyingABundle:
    def test_a_bundle_past_the_size_limit_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        path = Built.archive(tmp_path / "b.tgz", {"a.txt": b"x"})
        monkeypatch.setattr(bundle_module, "MAX_BUNDLE_BYTES", 10)
        report = Bundle.verify(path)
        assert report.ok is False and "exceeds 10 bytes" in report.summary()

    def test_a_member_past_the_member_limit_is_named(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        path = Built.archive(tmp_path / "b.tgz", {"a.txt": b"x" * 100})
        monkeypatch.setattr(bundle_module, "MAX_MEMBER_BYTES", 5)
        report = Bundle.verify(path)
        assert report.ok is False and "member too large: a.txt" in report.summary()

    def test_a_file_that_is_no_bundle_is_not_a_readable_one(self, tmp_path: Path) -> None:
        path = tmp_path / "b.tgz"
        path.write_bytes(b"not a tarball")
        assert "is not a readable bundle" in Bundle.verify(path).summary()

    def test_a_manifest_that_does_not_parse_is_the_problem_reported(self, tmp_path: Path) -> None:
        path = Built.archive(tmp_path / "b.tgz", {"a.txt": b"x"}, manifest=b"garbage line\n")
        assert "malformed manifest line" in Bundle.verify(path).summary()


class TestInstallingABundle:
    def test_a_member_that_would_land_outside_the_directory_is_refused(
        self, tmp_path: Path
    ) -> None:
        path = Built.archive(tmp_path / "b.tgz", {"sub/x.txt": b"x"})
        into, outside = tmp_path / "into", tmp_path / "outside"
        into.mkdir()
        outside.mkdir()
        (into / "sub").symlink_to(outside)
        report = Bundle.verify(path)
        assert report.ok, report.summary()
        with pytest.raises(ArchiveError, match=r"would extract outside the target"):
            Bundle.install(path, into)
        assert list(outside.iterdir()) == []
