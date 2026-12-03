"""How `scan` hands its result on: an upload that fails while signing says so on stderr and never
changes the exit code, FORCE_COLOR colours output that is not a terminal, and what `verify` found
about this installation is said after the report, on stderr."""

from __future__ import annotations

import argparse

from cordon_scanner import Scanner
from cordon_scanner.cli.commands.scan.output import ScanOutput
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.report.base import ReportOptions


class Output:
    """Helpers for test_scan_output.py: a scan of a one-file folder."""

    @staticmethod
    def result(root):
        (root / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
        return Scanner(Config.default().with_overrides(use_cache=False)).scan(root)


class TestUpload:
    def test_a_failure_while_signing_is_said_and_nothing_more(
        self, monkeypatch, capsys, tmp_path
    ) -> None:
        from cordon_scanner.cloud import auth

        def broken(url: object) -> None:
            raise RuntimeError("no key")

        monkeypatch.setattr(auth.CloudAuth, "current", staticmethod(broken))
        args = argparse.Namespace(cloud_url=None, quiet=False)
        assert ScanOutput.upload(args, Output.result(tmp_path), object(), tmp_path) is None
        assert "upload failed while signing: RuntimeError" in capsys.readouterr().err


class TestColour:
    def test_force_color_colours_what_is_not_a_terminal(self, monkeypatch) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("FORCE_COLOR", "1")
        assert ScanOutput.use_color(disabled=False) is True
        assert ScanOutput.use_color(disabled=True) is False


class TestAfterTheReport:
    def test_what_verify_found_is_said_on_stderr(self, monkeypatch, capsys, tmp_path) -> None:
        from cordon_scanner.intel.provenance.install_verify import VerifiedRecord

        monkeypatch.setattr(VerifiedRecord, "line", staticmethod(lambda: "installation verified"))
        ScanOutput.emit(Output.result(tmp_path), ["json"], None, ReportOptions(), quiet=False)
        captured = capsys.readouterr()
        assert "installation verified" in captured.err
        assert "installation verified" not in captured.out
