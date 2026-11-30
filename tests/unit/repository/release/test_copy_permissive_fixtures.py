"""`scripts/reference/copy_permissive_fixtures.py`: ten named files, each equal to the SHA-256 recorded when it was fetched.

The two sources are directories of real benign applications; the script copies only the files whose recorded licence the
repository may redistribute, and refuses anything that does not match its record. Here the sources and the repository are
small stand-ins built in a temporary directory.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from support import ROOT

_spec = importlib.util.spec_from_file_location(
    "copy_permissive_fixtures", ROOT / "scripts" / "reference" / "copy_permissive_fixtures.py"
)
assert _spec is not None and _spec.loader is not None
copy_permissive_fixtures = importlib.util.module_from_spec(_spec)
sys.modules["copy_permissive_fixtures"] = copy_permissive_fixtures
_spec.loader.exec_module(copy_permissive_fixtures)
Fixtures = copy_permissive_fixtures.Fixtures
Refused = copy_permissive_fixtures.Refused
APKS = copy_permissive_fixtures.APKS
SIGNED = copy_permissive_fixtures.SIGNED


class World:
    """Sources and a repository whose records match the sources, and the files' bytes."""

    def __init__(self, tmp_path: Path, licence: str = "MIT") -> None:
        self.apks, self.signed, self.repository = (
            tmp_path / "apks",
            tmp_path / "signed",
            tmp_path / "repo",
        )
        self.apks.mkdir()
        self.signed.mkdir()
        self.bytes = {name: f"content of {name}".encode() for name in (*APKS, *SIGNED)}
        for name, data in self.bytes.items():
            (self.apks if name in APKS else self.signed).joinpath(name).write_bytes(data)
        folder = self.repository / "tests/unit/data/rule_reference/android/fdroid"
        folder.mkdir(parents=True)
        rows = ["file\tsha256\tsource\tlicence\tpackage\tversion"]
        rows += [
            f"{name}\t{hashlib.sha256(self.bytes[name]).hexdigest()}\thttps://example.test/{name}\t{licence}\tp\t1"
            for name in APKS
        ]
        (folder / "PROVENANCE.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
        signed_folder = self.repository / "tests/unit/data/rule_reference/signed"
        signed_folder.mkdir(parents=True)
        record = {name: {"sha256": hashlib.sha256(self.bytes[name]).hexdigest()} for name in SIGNED}
        (signed_folder / "reference-x-1.21.0.json").write_text(json.dumps(record), encoding="utf-8")

    def run(self) -> list[str]:
        return Fixtures.run(self.apks, self.signed, self.repository)


class TestTheTenFiles:
    def test_each_is_copied_and_reported_by_name_size_and_sha256_only(self, tmp_path: Path) -> None:
        world = World(tmp_path)
        report = world.run()
        assert len(report) == 11 and report[-1].startswith("10 files, ")
        for name in (*APKS, *SIGNED):
            assert any(line.startswith(f"{name}  ") for line in report)
        assert not any("content of" in line for line in report)
        copied = world.repository / "tests/unit/data/rule_reference/android/fdroid/apks" / APKS[0]
        assert copied.read_bytes() == world.bytes[APKS[0]]
        signed = world.repository / "tests/unit/data/rule_reference/signed/files" / SIGNED[1]
        assert signed.read_bytes() == world.bytes[SIGNED[1]]

    def test_a_second_run_changes_nothing_and_reports_the_same(self, tmp_path: Path) -> None:
        world = World(tmp_path)
        assert world.run() == world.run()


class TestWhatIsRefused:
    def test_a_file_that_is_not_the_recorded_one_writes_nothing(self, tmp_path: Path) -> None:
        world = World(tmp_path)
        (world.apks / APKS[2]).write_bytes(b"swapped")
        with pytest.raises(Refused, match="not the"):
            world.run()
        assert not (
            world.repository / "tests/unit/data/rule_reference/android/fdroid/apks" / APKS[2]
        ).exists()

    def test_a_file_missing_from_its_source_is_refused(self, tmp_path: Path) -> None:
        world = World(tmp_path)
        (world.signed / SIGNED[0]).unlink()
        with pytest.raises(Refused, match="not a plain file"):
            world.run()

    @pytest.mark.parametrize("licence", ["GPL-3.0-only", "GPL-2.0-or-later", "unknown"])
    def test_an_apk_whose_recorded_licence_is_not_permissive_is_never_copied(
        self, tmp_path: Path, licence: str
    ) -> None:
        world = World(tmp_path, licence=licence)
        with pytest.raises(Refused, match="does not redistribute"):
            world.run()
        assert not (
            world.repository / "tests/unit/data/rule_reference/android/fdroid/apks"
        ).exists()

    def test_a_different_file_already_in_the_repository_is_refused(self, tmp_path: Path) -> None:
        world = World(tmp_path)
        existing = world.repository / "tests/unit/data/rule_reference/signed/files" / SIGNED[0]
        existing.parent.mkdir(parents=True)
        existing.write_bytes(b"other")
        with pytest.raises(Refused, match="already in the repository"):
            world.run()

    def test_a_link_in_a_source_is_not_followed(self, tmp_path: Path) -> None:
        world = World(tmp_path)
        victim = tmp_path / "elsewhere"
        victim.write_bytes(world.bytes[APKS[0]])
        (world.apks / APKS[0]).unlink()
        try:
            (world.apks / APKS[0]).symlink_to(victim)
        except (OSError, NotImplementedError):
            pytest.skip("this account cannot make a symbolic link")
        with pytest.raises(Refused, match="not a plain file"):
            world.run()


class TestTheNamedFiles:
    def test_the_eight_apks_are_the_ones_the_repository_records_as_permissive(self) -> None:
        rows = Fixtures.recorded_apks(ROOT)
        permissive = sorted(
            n for n, r in rows.items() if r["licence"] in copy_permissive_fixtures.PERMISSIVE
        )
        assert permissive == sorted(APKS)

    def test_the_two_signed_files_are_the_ones_the_reference_records(self) -> None:
        assert sorted(Fixtures.recorded_signed(ROOT)) == sorted(SIGNED)
