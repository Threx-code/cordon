"""The Runner's readers of a repository's facts for a fix, one class per ecosystem: the table a `facts` job decides by."""

from __future__ import annotations

from typing import ClassVar

from cordon_scanner.cloud.fix_facts.base import FactReader, FactsRefused
from cordon_scanner.cloud.fix_facts.nix import NixFacts
from cordon_scanner.cloud.fix_facts.vcpkg import VcpkgFacts


class FactReaders:
    TABLE: ClassVar[dict[str, type[FactReader]]] = {
        reader.ecosystem: reader for reader in (NixFacts, VcpkgFacts)
    }


__all__ = ["FactReader", "FactReaders", "FactsRefused"]
