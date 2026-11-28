"""OSV's bulk export at its edges: the download refuses another scheme or host and stops past its size limit,
an unreachable host is an import error, a record names a reference only where one has a URL, an empty repository
URL keys nothing, an unreadable ecosystem file is left out of the installed totals, and an ecosystem whose sync
found nothing has its file removed rather than written empty."""

from __future__ import annotations

import gzip
import io
import urllib.error

import pytest

from cordon_scanner.intel.advisories import osv_import
from cordon_scanner.intel.advisories.osv_import import OSV_HOST, OsvImport, OsvImportError

URL = f"https://{OSV_HOST}/npm/all.zip"


class Export:
    """Helpers for test_osv_import_edges.py: OSV's host, answering from memory."""

    @staticmethod
    def serve(monkeypatch: pytest.MonkeyPatch, answer: object) -> None:
        class Opener:
            def open(self, request, timeout: float = 0) -> io.BytesIO:
                if isinstance(answer, BaseException):
                    raise answer
                return io.BytesIO(answer)  # type: ignore[arg-type]

        monkeypatch.setattr(osv_import.urllib.request, "build_opener", lambda *handlers: Opener())


class TestTheDownload:
    def test_another_scheme_or_host_is_refused(self, tmp_path) -> None:
        with pytest.raises(OsvImportError, match="non-HTTPS"):
            OsvImport._download(URL.replace("https", "http"), tmp_path / "x")
        with pytest.raises(OsvImportError, match="allowlist"):
            OsvImport._download("https://example.com/all.zip", tmp_path / "x")

    def test_a_body_within_the_limit_is_written(self, monkeypatch, tmp_path) -> None:
        Export.serve(monkeypatch, b"zip")
        OsvImport._download(URL, tmp_path / "all.zip", limit=3)
        assert (tmp_path / "all.zip").read_bytes() == b"zip"

    def test_a_body_past_the_limit_is_aborted(self, monkeypatch, tmp_path) -> None:
        Export.serve(monkeypatch, b"zips")
        with pytest.raises(OsvImportError, match="exceeded 3 bytes"):
            OsvImport._download(URL, tmp_path / "all.zip", limit=3)

    def test_an_unreachable_host_is_an_import_error(self, monkeypatch, tmp_path) -> None:
        Export.serve(monkeypatch, urllib.error.URLError("no route"))
        with pytest.raises(OsvImportError, match="fetching"):
            OsvImport._download(URL, tmp_path / "all.zip")


class TestARecord:
    def test_a_reference_is_named_only_where_one_has_a_url(self) -> None:
        assert OsvImport._reference_of({"references": ["x", {"url": ""}, {"type": "WEB"}]}) == ""

    def test_an_ecosystem_with_no_osv_name_matches_nothing(self) -> None:
        assert OsvImport._same_osv_ecosystem("npm", None) is False

    def test_an_empty_repository_url_keys_nothing(self) -> None:
        assert OsvImport.repository_key("   ") is None


class Meta:
    """A sync's metadata, as much as writing the files reads."""

    built_at, sources, filtered = "2026-11-28T00:00:00Z", ("osv:npm",), 0


class TestTheWrittenFiles:
    def test_an_ecosystem_that_found_nothing_has_its_files_removed(self, tmp_path) -> None:
        (tmp_path / "advisories-npm.json.gz").write_bytes(b"old")
        (tmp_path / "advisories-npm.json").write_text("[]", encoding="utf-8")
        OsvImport.write_output(osv_import.SyncResult({"npm": ()}, Meta()), tmp_path, seal=False)  # type: ignore[arg-type]
        assert not (tmp_path / "advisories-npm.json.gz").exists()
        assert not (tmp_path / "advisories-npm.json").exists()

    def test_an_unreadable_ecosystem_file_is_left_out_of_the_totals(self, tmp_path) -> None:
        (tmp_path / "advisories-npm.json.gz").write_bytes(b"not gzip")
        with gzip.open(tmp_path / "advisories-pypi.json.gz", "wt", encoding="utf-8") as handle:
            handle.write("[1, 2]")
        result = osv_import.SyncResult({}, Meta())  # type: ignore[arg-type]
        total, installed = OsvImport._installed_totals(tmp_path, tmp_path / "meta.json", result)
        assert total == 2 and installed == ["osv:npm"]

    def test_a_file_that_cannot_be_opened_for_writing_is_closed_and_raised(
        self, monkeypatch, tmp_path
    ) -> None:
        def refuse(fd: int, mode: str) -> None:
            raise OSError("no")

        monkeypatch.setattr(osv_import.os, "fdopen", refuse)
        with pytest.raises(OSError, match="no"):
            OsvImport._write_gzip_0600(tmp_path / "x.json.gz", "[]")
