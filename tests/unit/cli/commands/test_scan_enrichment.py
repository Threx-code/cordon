"""What `scan` adds after the engine when a flag asks: a model that scores more packages than one scan
sends leaves the scan incomplete and says so; a release comparison names a new publisher, says when
there is no earlier release, and refuses an earlier artefact that does not exist; the registry's own
description of a tarball and the secret issuers add their findings; nothing asked adds nothing."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path

import pytest

from cordon_scanner import Scanner
from cordon_scanner.cli.commands.scan.enrichment import ScanEnrichment
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.errors import CordonError
from cordon_scanner.foundation.results import OperationalFinding
from cordon_scanner.sources import previous as previous_release


class Enrich:
    """Helpers for test_scan_enrichment.py: a tiny package, its scan, and the flags a scan was given."""

    @staticmethod
    def package(root: Path, body: str = "module.exports = 1;\n") -> Path:
        root.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text('{"name": "p", "version": "1.0.0"}', encoding="utf-8")
        (root / "index.js").write_text(body, encoding="utf-8")
        return root

    @staticmethod
    def scanned(root: Path):
        return Scanner(Config.default().with_overrides(use_cache=False)).scan(root)

    @staticmethod
    def flags(**given: object) -> argparse.Namespace:
        base: dict[str, object] = {
            "model": None, "offline": False, "online": False, "quiet": True, "compare_with": None,
            "cloud_url": None, "history": False, "verify_secrets": False,
        }  # fmt: skip
        return argparse.Namespace(**{**base, **given})


class TestTheModel:
    def test_more_packages_than_one_scan_sends_leave_it_incomplete(
        self, tmp_path, monkeypatch
    ) -> None:
        from cordon_scanner.model import client

        root = Enrich.package(tmp_path / "p")
        result = Enrich.scanned(root)
        monkeypatch.setattr(client.ModelTargets, "collect", staticmethod(lambda target: ([], True)))
        base = Config.default()
        config = replace(base, constraints=replace(base.constraints, allow_network=True))
        out = ScanEnrichment.add_model_findings(
            Enrich.flags(model="https://m.invalid"), root, result, config
        )
        assert out.complete is False
        assert any("were not scored" in f.message for f in out.findings)


class TestTheReleaseComparison:
    def test_an_earlier_artefact_that_does_not_exist_is_refused(self, tmp_path) -> None:
        root = Enrich.package(tmp_path / "p")
        with pytest.raises(CordonError, match="does not exist"):
            ScanEnrichment.add_release_diff(
                Enrich.flags(compare_with=str(tmp_path / "gone.tgz")),
                root,
                Enrich.scanned(root),
                Config.default(),
                None,
            )

    def test_no_earlier_release_is_said_and_the_result_kept(
        self, tmp_path, monkeypatch, capsys
    ) -> None:
        target = tmp_path / "p-1.0.0.tgz"
        target.write_bytes(b"x")
        result = Enrich.scanned(Enrich.package(tmp_path / "p"))
        identity = previous_release.Identity("npm", "p", "1.0.0")
        monkeypatch.setattr(
            previous_release.PreviousRelease, "identify", staticmethod(lambda t: identity)
        )
        monkeypatch.setattr(
            previous_release.PreviousRelease, "fetch_previous", staticmethod(lambda i, w: None)
        )
        out = ScanEnrichment.add_release_diff(
            Enrich.flags(online=True, quiet=False), target, result, Config.default(), None
        )
        assert out is result
        assert "no earlier release of p" in capsys.readouterr().err

    def test_an_artefact_with_no_identity_is_not_compared(self, tmp_path, monkeypatch) -> None:
        target = tmp_path / "p.tgz"
        target.write_bytes(b"x")
        result = Enrich.scanned(Enrich.package(tmp_path / "p"))
        monkeypatch.setattr(
            previous_release.PreviousRelease, "identify", staticmethod(lambda t: None)
        )
        out = ScanEnrichment.add_release_diff(
            Enrich.flags(online=True), target, result, Config.default(), None
        )
        assert out is result

    def test_an_earlier_release_that_cannot_be_read_is_said_and_the_result_kept(
        self, tmp_path, monkeypatch, capsys
    ) -> None:
        target = tmp_path / "p.tgz"
        target.write_bytes(b"x")
        result = Enrich.scanned(Enrich.package(tmp_path / "p"))

        def unreadable(t):
            raise OSError("the disk went away")

        monkeypatch.setattr(previous_release.PreviousRelease, "identify", staticmethod(unreadable))
        out = ScanEnrichment.add_release_diff(
            Enrich.flags(online=True), target, result, Config.default(), None
        )
        assert out is result
        assert "release comparison skipped: the disk went away" in capsys.readouterr().err

    def test_a_new_publisher_is_a_change_even_with_the_same_code(
        self, tmp_path, monkeypatch
    ) -> None:
        target = tmp_path / "p-1.0.1.tgz"
        target.write_bytes(b"x")
        result = Enrich.scanned(Enrich.package(tmp_path / "now"))
        earlier = Enrich.package(tmp_path / "before")
        found = previous_release.Previous(earlier, "p 1.0.0", "Published by b, not a.")
        identity = previous_release.Identity("npm", "p", "1.0.1")
        monkeypatch.setattr(
            previous_release.PreviousRelease, "identify", staticmethod(lambda t: identity)
        )
        monkeypatch.setattr(
            previous_release.PreviousRelease, "fetch_previous", staticmethod(lambda i, w: found)
        )
        out = ScanEnrichment.add_release_diff(
            Enrich.flags(online=True), target, result, Config.default(), None
        )
        assert any("new publishing account" in f.message for f in out.findings)

    def test_the_same_release_adds_nothing(self, tmp_path) -> None:
        root = Enrich.package(tmp_path / "now")
        result = Enrich.scanned(root)
        earlier = Enrich.package(tmp_path / "before")
        out = ScanEnrichment.add_release_diff(
            Enrich.flags(compare_with=str(earlier)), root, result, Config.default(), None
        )
        assert out is result

    def test_what_the_comparison_found_is_said_unless_quiet(self, tmp_path, capsys) -> None:
        root = Enrich.package(tmp_path / "now")
        result = Enrich.scanned(root)
        earlier = Enrich.package(tmp_path / "before")
        ScanEnrichment.add_release_diff(
            Enrich.flags(compare_with=str(earlier), quiet=False),
            root,
            result,
            Config.default(),
            None,
        )
        assert "compared with before: no new install hooks" in capsys.readouterr().err


class TestRegistryAndIssuers:
    def test_the_registrys_description_adds_its_findings(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.detect.supply.manifests.confusion import ManifestConfusion

        target = tmp_path / "p-1.0.0.tgz"
        target.write_bytes(b"x")
        result = Enrich.scanned(Enrich.package(tmp_path / "p"))
        finding = OperationalFinding.build(
            path=".", rule_id="SUSPECT.TEST.001", message="described otherwise", remediation="r"
        )
        monkeypatch.setattr(ManifestConfusion, "check", staticmethod(lambda t: [finding]))
        out = ScanEnrichment.add_manifest_confusion(
            Enrich.flags(online=True), target, result, Config.default()
        )
        assert any(f.message == "described otherwise" for f in out.findings)

    def test_verifying_secrets_asks_the_issuers_once(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.detect.secrets import history

        root = Enrich.package(tmp_path / "p")
        result = Enrich.scanned(root)
        asked: list[int] = []
        monkeypatch.setattr(
            history.SecretLiveness, "verify", lambda self, findings, values: asked.append(1) or []
        )
        out = ScanEnrichment.add_secret_history(
            Enrich.flags(verify_secrets=True), root, result, Config.default()
        )
        assert out is result and asked == [1]
