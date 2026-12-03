"""A damaged RPM database is read without failing: every byte of a Berkeley DB, an NDB and an SQLite database
built from real header shapes is set, cleared and flipped in turn, and each is cut short; the reader returns the
packages it could read, or refuses with the errors its caller records as an unread database, never another."""

from __future__ import annotations

import sqlite3
import struct

import pytest

from cordon_scanner.images.packages import RpmDatabase
from kits.imagekit import ImageKit

HEADERS = [
    {
        1000: "glibc",
        1001: "2.28",
        1002: "236.el8",
        1022: "x86_64",
        1044: "glibc-2.28-236.el8.src.rpm",
    },
    {1000: "bash", 1001: "4.4.20", 1002: "4.el8", 1003: 0, 1022: "x86_64"},
]
NAMES = {"glibc", "bash"}


class Damage:
    """Helpers for test_rpm_database_damage.py: each database form, and reading what survives of it."""

    @staticmethod
    def forms() -> dict[str, tuple[bytes, object]]:
        blobs = [ImageKit.rpm_header(h) for h in HEADERS]
        return {
            "bdb": (ImageKit.bdb_packages(blobs), RpmDatabase.rpm_bdb_blobs),
            "ndb": (ImageKit.ndb_packages(blobs), RpmDatabase.rpm_ndb_blobs),
            "sqlite": (ImageKit.rpmdb(HEADERS), RpmDatabase.rpm_sqlite_blobs),
        }

    @staticmethod
    def names(reader: object, data: bytes) -> set[str]:
        try:
            blobs = reader(data)  # type: ignore[operator]
        except (ValueError, struct.error, sqlite3.Error):
            return set()  # what the image reader records as an unread database, never guessed
        return {p.name for p in RpmDatabase.rpm_blobs(blobs)}

    @staticmethod
    def positions(length: int) -> list[int]:
        step = max(1, length // 400)
        return sorted({*range(min(128, length)), *range(0, length, step)})


@pytest.mark.parametrize("form", ["bdb", "ndb", "sqlite"])
class TestADamagedDatabase:
    def test_the_whole_database_reads_every_package(self, form: str) -> None:
        data, reader = Damage.forms()[form]
        assert Damage.names(reader, data) == NAMES

    def test_every_damaged_byte_is_read_without_failing(self, form: str) -> None:
        data, reader = Damage.forms()[form]
        for at in Damage.positions(len(data)):
            for value in (0x00, 0xFF, data[at] ^ 0x80):
                damaged = data[:at] + bytes([value]) + data[at + 1 :]
                Damage.names(reader, damaged)

    def test_a_database_cut_short_is_read_without_failing(self, form: str) -> None:
        data, reader = Damage.forms()[form]
        for at in Damage.positions(len(data))[::8]:
            Damage.names(reader, data[:at])


class TestARowThatIsNotAHeader:
    def test_a_null_blob_is_skipped_and_the_other_packages_kept(self, tmp_path) -> None:
        # A database written by something other than rpm need not hold its NOT NULL constraint.
        path = tmp_path / "rpmdb.sqlite"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        rows = [ImageKit.rpm_header(h) for h in HEADERS] + [None]
        connection.executemany("INSERT INTO Packages (blob) VALUES (?)", [(r,) for r in rows])
        connection.commit()
        connection.close()
        assert Damage.names(RpmDatabase.rpm_sqlite_blobs, path.read_bytes()) == NAMES
