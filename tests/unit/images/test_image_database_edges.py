"""Package databases, Java groups and binaries on the inputs that are rarely met: damaged page chains, an unreadable advisory file, a layer file with no content (`images/packages.py`, `images/binmeta.py`, `images/oci.py`)."""

from __future__ import annotations

import io
import struct
import tarfile
import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.images import binmeta, packages
from cordon_scanner.images.binmeta import KnownBinaries, KnownGroups
from cordon_scanner.images.oci import ImageLayers
from cordon_scanner.images.packages import (
    RPM_BASENAMES,
    DpkgDatabase,
    PackageGraph,
    RpmDatabase,
)
from cordon_scanner.intel.advisories.shipped import ShippedAdvisories
from kits.imagekit import ImageKit

BLOBS = [b"a" * 20, b"b" * 20]
HEADER = {1000: "bash", 1001: "4.4.20", 1002: "4.el8", 1003: 0, 1022: "x86_64"}
HASH_ITEM = 4096 + 4079
"""Where the first package's off-page item sits in a one-package Berkeley DB file."""


class TestAHashDatabaseWithADamagedChain:
    def test_an_item_that_is_not_an_off_page_pointer_is_skipped(self) -> None:
        data = bytearray(ImageKit.bdb_packages(BLOBS[:1]))
        data[HASH_ITEM] = 1
        assert RpmDatabase.rpm_bdb_blobs(bytes(data)) == []

    def test_a_value_longer_than_the_reader_keeps_is_skipped(self) -> None:
        data = bytearray(ImageKit.bdb_packages(BLOBS[:1]))
        struct.pack_into("<I", data, HASH_ITEM + 8, 0xFFFFFFFF)
        assert RpmDatabase.rpm_bdb_blobs(bytes(data)) == []

    def test_a_chain_page_that_is_not_an_overflow_page_ends_the_chain(self) -> None:
        data = bytearray(ImageKit.bdb_packages(BLOBS[:1]))
        data[8192 + 25] = 0
        assert RpmDatabase.rpm_bdb_blobs(bytes(data)) == []

    def test_the_reader_stops_at_the_package_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(packages, "MAX_PACKAGES", 1)
        assert RpmDatabase.rpm_bdb_blobs(ImageKit.bdb_packages(BLOBS)) == BLOBS[:1]


class TestAnNdbDatabaseWithADamagedSlot:
    @staticmethod
    def damaged(how: str) -> bytes:
        data = bytearray(ImageKit.ndb_packages(BLOBS))
        if how == "slot":
            data[16:32] = bytes(16)
        elif how == "index":
            struct.pack_into("<I", data, 20, 0)
        elif how == "magic":
            data[4096:4100] = b"XXXX"
        elif how == "number":
            struct.pack_into("<I", data, 4100, 99)
        else:
            struct.pack_into("<I", data, 4108, 10**6)
        return bytes(data)

    @pytest.mark.parametrize("how", ["slot", "index", "magic", "number", "length"])
    def test_the_damaged_slot_is_skipped_and_the_other_kept(self, how: str) -> None:
        assert RpmDatabase.rpm_ndb_blobs(self.damaged(how)) == BLOBS[1:]

    def test_the_reader_stops_at_the_package_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(packages, "MAX_PACKAGES", 1)
        assert RpmDatabase.rpm_ndb_blobs(ImageKit.ndb_packages(BLOBS)) == BLOBS[:1]


class TestOtherPackageReaders:
    def test_a_write_ahead_log_beside_the_database_is_given_to_sqlite(self) -> None:
        database = ImageKit.rpmdb([HEADER])
        plain = RpmDatabase.rpm_sqlite_blobs(database)
        assert RpmDatabase.rpm_sqlite_blobs(database, b"not a log") == plain

    def test_a_file_name_with_no_end_is_dropped_not_read_past_the_header(self) -> None:
        blob = struct.pack(">II", 1, 3)
        blob += struct.pack(">iiii", RPM_BASENAMES, packages._RPM_STRING_ARRAY, 0, 1) + b"abc"
        assert RpmDatabase._rpm_arrays(blob) == ([], [], [])

    def test_two_openers_with_no_closer_on_a_line_both_stay(self) -> None:
        assert DpkgDatabase.unqualified("a (b (c") == "a (b (c"

    def test_a_package_two_others_need_is_walked_once(self) -> None:
        asked = [types.SimpleNamespace(requested=None) for _ in range(4)]
        edges = [[1, 2], [3], [3], []]
        direct = PackageGraph.direct(asked, edges)  # type: ignore[arg-type]
        assert direct == [True, False, False, False]


class TestJavaGroupsThatCannotBeRead:
    @pytest.fixture(autouse=True)
    def fresh(self) -> Any:
        KnownGroups._index.cache_clear()
        KnownGroups._curated.cache_clear()
        yield
        KnownGroups._index.cache_clear()
        KnownGroups._curated.cache_clear()

    def test_an_unreadable_advisory_database_names_no_group(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(ecosystem: str) -> None:
            raise OSError("gone")

        monkeypatch.setattr(ShippedAdvisories, "records", staticmethod(refuse))
        assert KnownGroups.of("guava") is None

    def test_a_missing_curated_file_names_no_group(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(binmeta.PackagePaths, "data", staticmethod(lambda area: tmp_path))
        assert KnownGroups.curated("guava") is None


class TestABinaryThatOnlyLooksLikeAKnownOne:
    def test_an_elf_named_zstd_that_is_not_the_tool_is_not_read(self) -> None:
        assert KnownBinaries.identify("/usr/bin/zstd", b"\x7fELF" + bytes(64)) == []


class TestALayerFileThatHasNoContent:
    def test_a_kept_file_the_archive_cannot_open_is_left_out(self) -> None:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as out:
            info = tarfile.TarInfo("etc/os-release")
            info.size = 3
            out.addfile(info, io.BytesIO(b"abc"))
        raw.seek(0)
        files: dict[str, bytes] = {}
        with tarfile.open(fileobj=raw, mode="r") as layer:
            layer.extractfile = lambda member: None  # type: ignore[method-assign]
            ImageLayers._apply_layer(layer, files, lambda path, size: True, [1000])
        assert files == {}
