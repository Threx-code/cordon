"""An image's operating-system packages matched against their distribution's advisories: CVSS scores banded into
severities (no score is HIGH), the synced advisories used before OSV and refused advisories reported, Amazon
Linux read from its own advisories, one finding per package and advisory however often either is listed, and a
failed lookup reported as unmatched rather than as a clean image."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.base import GraphUnit, ScanContext
from cordon_scanner.detect.supply.ospackages import CvssBands, OsPackageDetector
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.models import Severity
from cordon_scanner.images import alas, osv
from cordon_scanner.images.distrodb import DistroDatabase
from cordon_scanner.images.identity import ImageInventory
from cordon_scanner.images.packages import OsPackage, OsRelease
from cordon_scanner.rules.loader import RuleLoader, RuleSet

CURL = OsPackage("dpkg", "curl", "7.88.1-10")


class Images:
    """Helpers for test_os_package_findings.py: an image's inventory, and the context it is scanned in."""

    @staticmethod
    def context(inventory: ImageInventory, *, offline: bool = False) -> ScanContext:
        return ScanContext(
            config=Config.default(),
            rules=RuleSet(RuleLoader.load_builtin()),
            offline=offline,
            image=inventory,
        )

    @staticmethod
    def scan(inventory: ImageInventory, *, offline: bool = False) -> list:
        return list(
            OsPackageDetector().inspect(
                GraphUnit(dependencies=()), Images.context(inventory, offline=offline)
            )
        )

    @staticmethod
    def vulnerability(vid: str = "DEBIAN-CVE-2024-1") -> osv.Vulnerability:
        return osv.Vulnerability(
            id=vid, summary="a flaw", score=8.1, cves=frozenset({"CVE-2024-1"}), fixed="7.88.1-11"
        )


class TestTheBands:
    @pytest.mark.parametrize(
        ("score", "severity"),
        [(None, Severity.HIGH), (9.8, Severity.CRITICAL), (7.0, Severity.HIGH), (5.0, Severity.MEDIUM),
         (2.0, Severity.LOW), (0.0, Severity.INFO)],
    )  # fmt: skip
    def test_each_score_falls_in_its_band(self, score: float | None, severity: Severity) -> None:
        assert CvssBands.severity_of(score) is severity


class TestDebianLikeImages:
    DEBIAN = ImageInventory(release=OsRelease("debian", "12"), packages=[CURL, CURL])

    def test_synced_advisories_are_used_and_each_pair_reported_once(self, monkeypatch) -> None:
        def match(ecosystem: str, queries: list) -> osv.Matches:
            return osv.Matches(
                by_query={q: [Images.vulnerability(), Images.vulnerability()] for q in queries},
                problems=["one source was slow"],
            )

        monkeypatch.setattr(DistroDatabase, "match", staticmethod(match))
        findings = Images.scan(self.DEBIAN)
        assert len(findings) == 2
        assert any("one source was slow" in f.message for f in findings)

    def test_refused_synced_advisories_are_reported(self, monkeypatch) -> None:
        def refused(ecosystem: str, queries: list) -> None:
            raise ValueError("its digest does not match")

        monkeypatch.setattr(DistroDatabase, "match", staticmethod(refused))
        (finding,) = Images.scan(self.DEBIAN)
        assert "were refused" in finding.message

    def test_an_unsynced_distribution_is_not_asked_online_when_offline(self, monkeypatch) -> None:
        monkeypatch.setattr(DistroDatabase, "match", staticmethod(lambda e, q: None))
        assert Images.scan(self.DEBIAN, offline=True) == []

    def test_a_failed_online_lookup_is_reported_unmatched(self, monkeypatch) -> None:
        def failed(queries: list) -> osv.Matches:
            raise osv.OsvError("OSV did not answer")

        monkeypatch.setattr(DistroDatabase, "match", staticmethod(lambda e, q: None))
        monkeypatch.setattr(osv.OsvClient, "match", staticmethod(failed))
        (finding,) = Images.scan(self.DEBIAN)
        assert "OSV did not answer" in finding.message

    def test_an_image_with_no_advisory_source_or_packages_has_no_findings(self) -> None:
        assert Images.scan(ImageInventory(release=OsRelease("plan9", "4"), packages=[CURL])) == []
        assert Images.scan(ImageInventory(release=OsRelease("debian", "12"), packages=[])) == []


class TestAmazonLinux:
    AMAZON = ImageInventory(
        release=OsRelease("amzn", "2"),
        packages=[OsPackage("rpm", "curl", "8.3.0-1.amzn2.0.12", "x86_64")],
    )

    def test_amazons_own_advisories_are_read_with_their_pages(self, monkeypatch) -> None:
        package = self.AMAZON.packages[0]
        advisories = [alas.Advisory("ALAS2-2024-1", "important", ("CVE-2024-1",), "curl"),
                      alas.Advisory("ALAS2023-2024-2", "low", (), "curl"),
                      alas.Advisory("ALAS-2024-3", "low", (), "curl")]  # fmt: skip
        monkeypatch.setattr(
            alas.AmazonLinuxAdvisories, "fetch", staticmethod(lambda release, arch: advisories)
        )
        monkeypatch.setattr(
            alas.AmazonLinuxAdvisories,
            "affected",
            staticmethod(
                lambda packages, found: [
                    alas.Match(package, a, "8.3.0-1.amzn2.0.13") for a in found
                ]
            ),
        )
        findings = Images.scan(self.AMAZON)
        assert len(findings) == 3
        pages = sorted(ref for f in findings for ref in f.references)
        assert pages == [
            "https://alas.aws.amazon.com/AL2/ALAS2-2024-1.html",
            "https://alas.aws.amazon.com/AL2023/ALAS2023-2024-2.html",
            "https://alas.aws.amazon.com/ALAS-2024-3.html",
        ]

    def test_advisories_that_cannot_be_fetched_are_reported_unmatched(self, monkeypatch) -> None:
        def failed(release: str, arch: str) -> list:
            raise alas.AlasError("Amazon's advisories could not be read")

        monkeypatch.setattr(alas.AmazonLinuxAdvisories, "fetch", staticmethod(failed))
        (finding,) = Images.scan(self.AMAZON)
        assert "could not be read" in finding.message
