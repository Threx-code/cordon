"""`scripts/checks/policy_engines.py`: the engines the export tests run are the ones whose SHA-256 is committed.

The `policy-engines` workflow downloads the Open Policy Agent and Cedar programs from their GitHub releases. A download that is not the
pinned file must stop the job before the program is unpacked or run, and the pins file must be one the script can read.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import pytest

from support import ROOT

_spec = importlib.util.spec_from_file_location(
    "policy_engines", ROOT / "scripts" / "checks" / "policy_engines.py"
)
assert _spec is not None and _spec.loader is not None
policy_engines = importlib.util.module_from_spec(_spec)
sys.modules["policy_engines"] = policy_engines
_spec.loader.exec_module(policy_engines)
Fetch = policy_engines.Fetch
Main = policy_engines.Main
Pins = policy_engines.Pins
PinMismatch = policy_engines.PinMismatch
Platform = policy_engines.Platform

PINS = ROOT / "ci" / "policy-engines.json"


class Served:
    """A stand-in for the release host: each URL answers with the bytes given for it."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def __call__(self, url: str, timeout: float = 0):
        return io.BytesIO(self.files[url])


class Release:
    @staticmethod
    def archive(member: str, body: bytes) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:xz") as bundle:
            info = tarfile.TarInfo(member)
            info.size = len(body)
            bundle.addfile(info, io.BytesIO(body))
        return buffer.getvalue()

    @staticmethod
    def pins(opa: bytes, cedar: bytes, program: str = "cedar") -> dict:
        return {
            "opa": {
                "version": "1.0.0",
                "url": "https://github.com/open-policy-agent/opa/releases/download/v1.0.0/opa_linux_amd64_static",
                "sha256": hashlib.sha256(opa).hexdigest(),
                "size": len(opa),
                "source": "the release checksum file",
            },
            "cedar": {
                "version": "4.15.0",
                "url": "https://github.com/cedar-policy/cedar/releases/download/v4.15.0/cedar.tar.xz",
                "sha256": hashlib.sha256(cedar).hexdigest(),
                "size": len(cedar),
                "source": "the release checksum file",
                "program": program,
            },
        }

    @staticmethod
    def write(tmp_path: Path, pins: dict) -> Path:
        path = tmp_path / "pins.json"
        path.write_text(json.dumps(pins), encoding="utf-8")
        return path


class TestAFileThatMatchesItsPin:
    def test_the_programs_are_ready_and_named_for_the_tests(self, tmp_path, monkeypatch) -> None:
        opa, cedar = b"opa program", Release.archive("cedar", b"cedar program")
        pins = Release.pins(opa, cedar)
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            Served({pins["opa"]["url"]: opa, pins["cedar"]["url"]: cedar}),
        )
        lines = Main.run(Release.write(tmp_path, pins), tmp_path / "bin")
        assert [line.split("=")[0] for line in lines] == ["CORDON_OPA", "CORDON_CEDAR"]
        opa_path, cedar_path = (Path(line.split("=", 1)[1]) for line in lines)
        assert opa_path.read_bytes() == opa and cedar_path.read_bytes() == b"cedar program"
        # The owner's execute bit is POSIX; Windows has none to set (the job runs on Linux).
        if os.name == "posix":
            assert opa_path.stat().st_mode & 0o100 and cedar_path.stat().st_mode & 0o100


class TestAFileThatDoesNotMatch:
    def test_it_is_deleted_and_nothing_is_unpacked_or_run(self, tmp_path, monkeypatch) -> None:
        opa, cedar = b"opa program", Release.archive("cedar", b"cedar program")
        pins = Release.pins(opa, cedar)
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            Served({pins["opa"]["url"]: b"changed", pins["cedar"]["url"]: cedar}),
        )
        with pytest.raises(PinMismatch, match="expected"):
            Main.run(Release.write(tmp_path, pins), tmp_path / "bin")
        assert list((tmp_path / "bin").iterdir()) == []

    def test_a_cedar_archive_that_does_not_match_is_not_opened(self, tmp_path, monkeypatch) -> None:
        opa, cedar = b"opa program", Release.archive("cedar", b"cedar program")
        pins = Release.pins(opa, cedar)
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            Served(
                {pins["opa"]["url"]: opa, pins["cedar"]["url"]: Release.archive("cedar", b"other")}
            ),
        )
        with pytest.raises(PinMismatch):
            Main.run(Release.write(tmp_path, pins), tmp_path / "bin")
        assert not (tmp_path / "bin" / "cedar-program").exists()


class TestAnArchiveThatDoesNotHoldExactlyOneProgram:
    def test_two_files_of_the_name_are_refused(self, tmp_path, monkeypatch) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:xz") as bundle:
            for name in ("a/cedar", "b/cedar"):
                info = tarfile.TarInfo(name)
                info.size = 1
                bundle.addfile(info, io.BytesIO(b"x"))
        opa, cedar = b"opa program", buffer.getvalue()
        pins = Release.pins(opa, cedar)
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            Served({pins["opa"]["url"]: opa, pins["cedar"]["url"]: cedar}),
        )
        with pytest.raises(PinMismatch, match="2 plain files"):
            Main.run(Release.write(tmp_path, pins), tmp_path / "bin")

    def test_none_is_refused(self, tmp_path, monkeypatch) -> None:
        opa, cedar = b"opa program", Release.archive("other", b"x")
        pins = Release.pins(opa, cedar)
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            Served({pins["opa"]["url"]: opa, pins["cedar"]["url"]: cedar}),
        )
        with pytest.raises(PinMismatch, match="0 plain files"):
            Main.run(Release.write(tmp_path, pins), tmp_path / "bin")


class TestThePinsFile:
    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"sha256": "abc"}, "lowercase SHA-256"),
            ({"sha256": "A" * 64}, "lowercase SHA-256"),
            ({"url": "http://github.com/x"}, "GitHub release URL"),
            ({"url": "https://example.com/opa"}, "GitHub release URL"),
            ({"version": ""}, "no version"),
            ({"size": 0}, "no size"),
            ({"source": ""}, "where its hash came from"),
        ],
    )
    def test_a_pin_that_is_not_exact_is_refused(self, tmp_path, change, message) -> None:
        pins = Release.pins(b"a", b"b")
        pins["opa"].update(change)
        with pytest.raises(ValueError, match=message):
            Pins.load(Release.write(tmp_path, pins))

    def test_the_committed_pins_are_readable_and_name_the_versions_the_tests_expect(self) -> None:
        pins = Pins.load(PINS)
        assert pins["cedar"]["version"] == "4.15.0"
        assert pins["opa"]["version"].startswith("1.")
        for engine, pin in pins.items():
            assert pin["version"] in pin["url"], engine

    def test_the_workflow_runs_this_script_on_the_committed_pins_only(self) -> None:
        text = (ROOT / ".github" / "workflows" / "policy-engines.yml").read_text(encoding="utf-8")
        assert "scripts/checks/policy_engines.py ci/policy-engines.json" in text
        assert "contents: read" in text and "secrets." not in text
        assert "tests/unit/decide/export" in text


class TestEveryPlatformHasItsOwnPin:
    def test_the_committed_pins_cover_linux_macos_and_windows(self) -> None:
        for platform in ("linux-x86_64", "macos-arm64", "windows-x86_64"):
            pins = Pins.load(PINS, platform)
            for engine, pin in pins.items():
                assert pin["version"] in pin["url"], (platform, engine)
        assert Pins.load(PINS, "macos-arm64")["opa"]["sha256"] != Pins.load(PINS)["opa"]["sha256"]

    def test_a_platform_without_a_pin_stops_the_job(self) -> None:
        with pytest.raises(ValueError, match="no pin for opa on freebsd-x86_64"):
            Pins.load(PINS, "freebsd-x86_64")

    def test_the_platform_is_named_as_the_pins_name_it(self, monkeypatch) -> None:
        import platform as host

        for system, machine, named in (
            ("Linux", "x86_64", "linux-x86_64"),
            ("Darwin", "arm64", "macos-arm64"),
            ("Windows", "AMD64", "windows-x86_64"),
        ):
            monkeypatch.setattr(host, "system", lambda system=system: system)
            monkeypatch.setattr(host, "machine", lambda machine=machine: machine)
            assert Platform.current() == named

    def test_a_windows_zip_is_opened_for_the_one_program_it_holds(
        self, tmp_path, monkeypatch
    ) -> None:
        opa = b"opa exe"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            bundle.writestr("cedar-policy-cli/cedar.exe", b"cedar exe")
        cedar = buffer.getvalue()
        pins = Release.pins(opa, b"unused")
        pins["opa"]["platforms"] = {
            "windows-x86_64": {**pins["opa"], "url": pins["opa"]["url"] + ".exe"}
        }
        pins["cedar"]["platforms"] = {
            "windows-x86_64": {
                **pins["cedar"],
                "url": "https://github.com/cedar-policy/cedar/releases/download/v4.15.0/cedar.zip",
                "sha256": hashlib.sha256(cedar).hexdigest(),
                "size": len(cedar),
                "program": "cedar.exe",
            }
        }
        served = {
            pins["opa"]["platforms"]["windows-x86_64"]["url"]: opa,
            pins["cedar"]["platforms"]["windows-x86_64"]["url"]: cedar,
        }
        monkeypatch.setattr(urllib.request, "urlopen", Served(served))
        lines = Main.run(Release.write(tmp_path, pins), tmp_path / "bin", "windows-x86_64")
        opa_path, cedar_path = (Path(line.split("=", 1)[1]) for line in lines)
        assert opa_path.read_bytes() == opa and cedar_path.read_bytes() == b"cedar exe"
        assert cedar_path.suffix == ".exe"

    def test_a_zip_that_does_not_match_its_pin_is_not_opened(self, tmp_path, monkeypatch) -> None:
        pins = Release.pins(b"opa", b"unused")
        pins["cedar"]["platforms"] = {
            "windows-x86_64": {
                **pins["cedar"],
                "url": "https://github.com/cedar-policy/cedar/releases/download/v4.15.0/cedar.zip",
                "program": "cedar.exe",
            }
        }
        pins["opa"]["platforms"] = {"windows-x86_64": dict(pins["opa"])}
        served = {
            pins["opa"]["url"]: b"opa",
            pins["cedar"]["platforms"]["windows-x86_64"]["url"]: b"not the pinned zip",
        }
        monkeypatch.setattr(urllib.request, "urlopen", Served(served))
        with pytest.raises(PinMismatch, match="expected"):
            Main.run(Release.write(tmp_path, pins), tmp_path / "bin", "windows-x86_64")
        assert not (tmp_path / "bin" / "cedar-program.exe").exists()
