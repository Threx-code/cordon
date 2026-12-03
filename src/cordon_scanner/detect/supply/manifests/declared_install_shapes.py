"""The three install-hook commands that run something the manifest names but nothing here has read.

A hook that is not a recognised build step is `SUSPECT.INSTALL.SCRIPT.001`. Three of its shapes have a package behind them that the
manifest declares and the scan does not read, so each has its own rule and can be told apart from a hook that is merely unusual:

* `DECLARED_COMMAND`: the hook runs the command of a dependency the manifest declares, and that dependency is not an established
  package (`postinstall: bip40` beside `"bip40": "^1.0.0"`): whatever the dependency ships as a bin runs.
* `PIN_DRIFT`: the hook installs a declared dependency at a version other than the declared one.
* `PIN_EXTRA`: the hook installs a declared dependency and, beside it, a package the manifest does not declare.

A hook counts only when every other step of it is a recognised build step, so each shape is the whole reason the hook is not one.
"""

from __future__ import annotations

import re
from typing import ClassVar

from cordon_scanner.detect.supply.manifests.scripts import (
    PINNED_INSTALL,
    REDIRECT_OUTSIDE,
    RUNNERS,
    ManifestScripts,
)
from cordon_scanner.intel.registry import EstablishedPackageNames


class DeclaredInstallShapes:
    DECLARED_COMMAND: ClassVar[str] = "MALWARE.INSTALL.DECLARED_COMMAND.001"
    PIN_DRIFT: ClassVar[str] = "MALWARE.INSTALL.PIN_DRIFT.001"
    PIN_EXTRA: ClassVar[str] = "MALWARE.INSTALL.PIN_EXTRA.001"
    ALL: ClassVar[tuple[str, ...]] = (DECLARED_COMMAND, PIN_DRIFT, PIN_EXTRA)
    #: The registry whose established names clear a declared command: the hooks read here are package.json scripts.
    REGISTRY: ClassVar[str] = "npm"

    @staticmethod
    def of(command: str, scripts: dict[str, str], declared: dict[str, str]) -> str | None:
        """The rule id of the shape `command` is, or None when it is none of the three or has another step that is not a build step."""
        parts = [p.strip(" ()") for p in re.split(r"&&|\|\||;|\||\n", command) if p.strip(" ()")]
        unsafe = [
            part for part in parts if not ManifestScripts._safe_part(part, scripts, declared, 0)
        ]
        if len(unsafe) != 1:
            return None
        return DeclaredInstallShapes.shape_of(unsafe[0], declared)

    @staticmethod
    def shape_of(part: str, declared: dict[str, str]) -> str | None:
        pinned = PINNED_INSTALL.fullmatch(part)
        if pinned is not None:
            names = []
            versions = []
            for spec in pinned.group("specs").split():
                name, _, version = spec.rpartition("@")
                names.append(name)
                versions.append(version)
            known = [n for n in names if n in declared]
            if not known:
                return None
            if len(known) < len(names):
                return DeclaredInstallShapes.PIN_EXTRA
            drifted = any(
                declared[n].strip().lstrip("^~=v") != v
                for n, v in zip(names, versions, strict=True)
            )
            return DeclaredInstallShapes.PIN_DRIFT if drifted else None
        command = part.split(maxsplit=1)[0] if part.strip() else ""
        if (
            command
            and command in declared
            and command not in RUNNERS
            and not REDIRECT_OUTSIDE.search(part)
            and command not in EstablishedPackageNames.established(DeclaredInstallShapes.REGISTRY)
        ):
            return DeclaredInstallShapes.DECLARED_COMMAND
        return None
