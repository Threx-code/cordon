"""Every binary format reader reads a damaged file without failing: each real fixture a reader recognises is set,
cleared and flipped byte by byte (its headers densely, the rest spread), and cut short at those places. The
reader returns what it could read, every value fully built, and never raises: a hostile file can make a reader
see less, never stop the scan."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules.dotnet import Dotnet
from cordon_scanner.detect.binary.modules.elf import Elf
from cordon_scanner.detect.binary.modules.formats.dex import Dex
from cordon_scanner.detect.binary.modules.formats.macho import Macho
from cordon_scanner.detect.binary.modules.formats.zip import Zip
from cordon_scanner.detect.binary.modules.pe import Pe
from support import ROOT

DATA = ROOT / "tests" / "unit" / "data" / "rule_reference"
READERS: dict[str, Callable[[bytes], Any]] = {
    "pe": Pe.data,
    "dotnet": Dotnet.data,
    "elf": Elf.data,
    "macho": Macho.data,
    "dex": Dex.data,
    "zip": Zip.data,
}
FIXTURES = sorted(
    p
    for folder in ("modules", "signed", "yara_tests", "android")
    for p in (DATA / folder).iterdir()
    if p.is_file()
    and p.suffix not in (".json", ".md", ".txt", ".gz")
    and p.name != "LICENSE"
    and p.stat().st_size < 400_000
)


class Damage:
    """Helpers for test_format_damage.py: which reader recognises a file, where to damage it, reading it all."""

    @staticmethod
    def built(value: Any) -> Any:
        """The value with every lazily built part built, as a rule reading it all would."""
        if isinstance(value, Mapping):
            return {k: Damage.built(value[k]) for k in list(value)}
        if isinstance(value, list | tuple):
            return [Damage.built(v) for v in value]
        return value

    @staticmethod
    def recognised(reader: str, data: bytes) -> bool:
        """Whether the reader finds more in the file than in an empty one."""
        read = READERS[reader]
        return Damage.built(read(data)) != Damage.built(read(b""))

    @staticmethod
    def positions(length: int, count: int) -> list[int]:
        """The first 256 bytes, where every format keeps its headers, and `count` positions spread after."""
        step = max(1, length // count)
        return sorted({*range(min(256, length)), *range(0, length, step)})


PAIRS = [
    pytest.param(reader, path, id=f"{reader}-{path.name}")
    for path in FIXTURES
    for reader in READERS
    if Damage.recognised(reader, path.read_bytes())
]


@pytest.mark.parametrize(("reader", "path"), PAIRS)
class TestADamagedFile:
    def test_every_damaged_byte_is_read_without_failing(self, reader: str, path) -> None:
        data = path.read_bytes()
        read = READERS[reader]
        for at in Damage.positions(len(data), 150):
            for value in (0x00, 0xFF, data[at] ^ 0x80):
                Damage.built(read(data[:at] + bytes([value]) + data[at + 1 :]))

    def test_a_file_cut_short_anywhere_is_read_without_failing(self, reader: str, path) -> None:
        data = path.read_bytes()
        read = READERS[reader]
        for at in Damage.positions(len(data), 100)[::4]:
            Damage.built(read(data[:at]))


class TestTheFixtures:
    def test_every_reader_has_a_file_to_damage(self) -> None:
        assert {reader for reader, _path in (p.values for p in PAIRS)} == set(READERS)
