"""A damaged .NET assembly is read without failing: bytes across the real fixtures' CLI header, metadata root,
stream headers and tables are set, cleared and flipped in turn, and the file is cut short at each of those
places. The reader returns what it could read, every value still of its declared shape, and never raises."""

from __future__ import annotations

import json
import struct
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules.dotnet import Dotnet, _Method
from cordon_scanner.detect.binary.modules.values import Data
from support import ROOT
from unit.detect.binary.modules.test_dotnet import Build

DIR = ROOT / "tests" / "unit" / "data" / "rule_reference" / "modules"
EXPECTED: dict[str, Any] = json.loads((DIR / "expected.json").read_text(encoding="utf-8"))
DOTNET = sorted(
    n for n, e in EXPECTED.items() if (e["modules"].get("dotnet") or {}).get("is_dotnet")
)


class Damage:
    """Helpers for test_dotnet_damage.py: where a fixture's .NET structures are, and reading a damaged copy."""

    MAGIC = b"BSJB"

    @staticmethod
    def positions(data: bytes, count: int = 300) -> list[int]:
        """The metadata root's first 512 bytes (version, stream headers, table header) all included, the PE
        and CLI headers before it, and `count` positions spread over the rest of the file."""
        root = data.find(Damage.MAGIC)
        assert root > 0, "a .NET fixture without a metadata root"
        step = max(1, len(data) // count)
        return sorted(
            {
                *range(0x3C, 0x40),
                *range(root, min(len(data), root + 512)),
                *range(0, len(data), step),
            }
        )

    @staticmethod
    def read_all(data: bytes) -> None:
        """Read every value, the lazily built classes and methods included, and check each one's shape."""
        found = Dotnet.data(data)
        assert Data.conforms(Dotnet.SCHEMA, found) == []
        for kind in found.get("classes", {}).values():
            for method in kind.get("methods", {}).values():
                dict(method)


@pytest.mark.parametrize("name", DOTNET)
class TestADamagedAssembly:
    def test_every_damaged_byte_is_read_without_failing(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        for at in Damage.positions(data):
            for value in (0x00, 0xFF, data[at] ^ 0x80):
                Damage.read_all(data[:at] + bytes([value]) + data[at + 1 :])

    def test_a_file_cut_short_anywhere_is_read_without_failing(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        for at in Damage.positions(data, 100):
            Damage.read_all(data[:at])


class TestAMethodRecord:
    def test_it_answers_only_for_the_fields_it_has(self) -> None:
        method = _Method((b".ctor", 0, [], b"void", [], 0, 0), None, None)  # type: ignore[arg-type]
        assert len(method) == len(list(method))
        assert "return_type" not in method
        for missing in ("return_type", "no such field"):
            with pytest.raises(KeyError):
                method[missing]


class TestAHeaderOutOfReach:
    #: Where Build.pe32plus_dotnet's image holds NumberOfRvaAndSizes.
    COUNT_AT = 0x80 + 4 + 20 + 108

    @staticmethod
    def image(at: int, value: int) -> bytes:
        data = bytearray(Build.pe32plus_dotnet())
        struct.pack_into("<I", data, at, value)
        return bytes(data)

    def test_too_few_directories_is_not_dotnet(self) -> None:
        found = Dotnet.data(self.image(self.COUNT_AT, 13))
        assert found.get("is_dotnet") in (None, 0)
