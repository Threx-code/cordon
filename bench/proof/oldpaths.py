"""Old `cordon_scanner` module paths for the proof tools, after the 0.7.0 restructure.

Import this first. When an old dotted name (for example `cordon_scanner.core.config`) fails to import the normal way, the
module it moved to is loaded under the old name too. On a snapshot from before the move the old name imports normally and
this does nothing. The map (`oldpaths.json`) was generated from git (`git diff -M --name-status` over the move), not written
by hand. It maps to the layout of 0.7.0 (the module paths of the release the restructure shipped in): it is for a snapshot
from before 0.7.0 run against a 0.7.0 tree, and a later tree has moved some of those targets again."""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any


class OldPaths:
    MAP: dict[str, str] = json.loads(
        Path(__file__).with_name("oldpaths.json").read_text(encoding="utf-8")
    )
    #: Old package names (`cordon_scanner.core`) that no longer exist: imported as empty namespaces, so that their moved
    #: submodules can load beneath them.
    PACKAGES: frozenset[str] = frozenset(
        {key.rsplit(".", depth)[0] for key in MAP for depth in range(1, key.count("."))}
        - {"cordon_scanner"}
    )


class Moved(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Answers an old module name with the module that took its place."""

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
        if fullname in OldPaths.MAP:
            return importlib.util.spec_from_loader(fullname, self)
        if fullname in OldPaths.PACKAGES:
            return importlib.util.spec_from_loader(fullname, self, is_package=True)
        return None

    def create_module(self, spec: Any) -> ModuleType | None:
        if spec.name in OldPaths.MAP:
            return importlib.import_module(OldPaths.MAP[spec.name])
        return None  # an empty namespace package

    def exec_module(self, module: ModuleType) -> None:
        return None

    @classmethod
    def install(cls) -> Moved:
        """Last on the import path, so that a name that still exists (an old snapshot) always imports from its own place first."""
        finder = cls()
        sys.meta_path.append(finder)
        return finder
