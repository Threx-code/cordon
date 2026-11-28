"""The CVE List baseline as it is fetched and read: only a release naming its baseline with a digest is
downloaded, the download is held to that SHA-256 and to a size ceiling, a baseline holding no record archive is
refused, and records give their severity, description and products in each form the schema allows."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from cordon_scanner.intel.advisories import cve_list
from cordon_scanner.intel.advisories.cve_list import CveList, CveListError

ASSET = "https://github.com/CVEProject/cvelistV5/releases/download/x/2026-11-28_all_CVEs_at_midnight.zip.zip"


class Release:
    """Helpers for test_cve_list_sources.py: GitHub's release record and the asset, served in memory."""

    @staticmethod
    def serve(monkeypatch: pytest.MonkeyPatch, release: object, body: bytes = b"") -> None:
        def urlopen(request, timeout: float = 0) -> io.BytesIO:
            if request.full_url == cve_list.LATEST:
                return io.BytesIO(json.dumps(release).encode())
            return io.BytesIO(body)

        monkeypatch.setattr(cve_list.urllib.request, "urlopen", urlopen)

    @staticmethod
    def asset(body: bytes, digest: str | None = None) -> dict[str, object]:
        return {
            "assets": [
                {"name": "other.zip"},
                {
                    "name": ASSET.rsplit("/", 1)[1],
                    "digest": digest or "sha256:" + hashlib.sha256(body).hexdigest(),
                    "browser_download_url": ASSET,
                },
            ]
        }


class TestTheBaselineDownload:
    def test_a_baseline_matching_its_digest_is_kept(self, monkeypatch, tmp_path) -> None:
        Release.serve(monkeypatch, Release.asset(b"zip bytes"), b"zip bytes")
        assert CveList.fetch(tmp_path).read_bytes() == b"zip bytes"

    def test_a_release_naming_no_baseline_with_a_digest_is_refused(
        self, monkeypatch, tmp_path
    ) -> None:
        Release.serve(monkeypatch, {"assets": [{"name": "x_all_CVEs_at_midnight.zip.zip"}]})
        with pytest.raises(CveListError, match="no baseline with a digest"):
            CveList.fetch(tmp_path)

    def test_a_baseline_that_does_not_match_its_digest_is_removed(
        self, monkeypatch, tmp_path
    ) -> None:
        Release.serve(monkeypatch, Release.asset(b"x", "sha256:" + "0" * 64), b"other bytes")
        with pytest.raises(CveListError, match="does not match"):
            CveList.fetch(tmp_path)
        assert not (tmp_path / "cve-list-baseline.zip").exists()

    def test_a_baseline_past_the_ceiling_is_refused(self, monkeypatch, tmp_path) -> None:
        Release.serve(monkeypatch, Release.asset(b"x" * 64), b"x" * 64)
        monkeypatch.setattr(cve_list, "MAX_BASELINE_BYTES", 8)
        with pytest.raises(CveListError, match="larger than expected"):
            CveList.fetch(tmp_path)


class TestTheBaselinesRecords:
    def test_a_baseline_without_a_record_archive_is_refused(self, tmp_path) -> None:
        baseline = tmp_path / "baseline.zip"
        with zipfile.ZipFile(baseline, "w") as outer:
            outer.writestr("README.md", b"no records")
        with pytest.raises(CveListError, match="no record archive"):
            list(CveList.records(baseline))


class TestARecord:
    def test_a_record_rated_by_no_one_has_no_severity_and_no_english_description(self) -> None:
        record = {
            "containers": {"cna": {"metrics": [{}], "descriptions": [{"lang": "fr", "value": "x"}]}}
        }
        assert CveList.severity(record) == "" and CveList.description(record) == ""

    def test_an_adps_rating_is_used_when_the_cna_gives_none(self) -> None:
        record = {
            "containers": {
                "cna": {},
                "adp": [{"metrics": [{"cvssV3_1": {"baseSeverity": "HIGH"}}]}],
            }
        }
        assert CveList.severity(record) == "high"

    @pytest.mark.parametrize(
        ("cpe", "product"),
        [
            ("cpe:2.3:o:linux:kernel:6.1", None),
            ("cpe:2.3:a:x", None),
            ("cpe:/a:acme:tool:1.2", ("acme:tool", "1.2")),
            ("cpe:/a:acme:tool", ("acme:tool", "*")),
            ("cpe:/a:acme", None),
            ("purl:x", None),
        ],
    )
    def test_each_cpe_form_reads_as_its_product(
        self, cpe: str, product: tuple[str, str] | None
    ) -> None:
        assert CveList.product(cpe) == product

    def test_an_entry_with_no_application_cpe_states_no_range(self) -> None:
        record = {
            "containers": {
                "cna": {"affected": [{"cpes": ["cpe:2.3:o:linux:kernel:6.1:*"], "versions": []}]}
            }
        }
        assert list(CveList.ranges(record)) == []

    def test_an_inclusive_upper_bound_is_kept_and_a_wildcard_one_dropped(self) -> None:
        affected = {
            "cpes": ["cpe:2.3:a:acme:tool:*"],
            "versions": [
                {"status": "affected", "version": "1.0", "lessThanOrEqual": "1.4"},
                {"status": "affected", "version": "0", "lessThanOrEqual": "*"},
                {"status": "affected", "version": "2.0"},
                {"status": "affected", "version": "n/a"},
            ],
        }
        record = {"containers": {"cna": {"affected": [affected]}}}
        assert list(CveList.ranges(record)) == [
            ("acme:tool", {"versionStartIncluding": "1.0", "versionEndIncluding": "1.4"}),
            ("acme:tool", {}),
            ("acme:tool", {"v": "2.0"}),
        ]
