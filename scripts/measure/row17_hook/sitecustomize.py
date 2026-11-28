"""Started by every Python process of a row 17 scan (the folder is on `PYTHONPATH`): each time a reader builds a package
identity, one byte is appended to a file named for the process in `ROW17_NOTES`. The scanner reads files in worker
processes, so a count kept in the parent would never see them. Only counts ever leave this: no name, no content."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any


class Note:
    @staticmethod
    def install() -> None:
        folder = os.environ.get("ROW17_NOTES")
        if not folder:
            return
        try:
            from cordon_scanner.detect.supply import name_risk
        except Exception:  # noqa: BLE001  # S2: a process that cannot import the scanner has nothing to note
            return
        original = name_risk.PackageIdentities.read.__func__  # type: ignore[attr-defined]

        def traced(klass: type, unit: Any, ctx: Any) -> Any:
            identity = original(klass, unit, ctx)
            if identity is not None:
                with (Path(folder) / str(os.getpid())).open("ab") as handle:
                    handle.write(b"x")
            return identity

        name_risk.PackageIdentities.read = classmethod(traced)  # type: ignore[method-assign,assignment]


Note.install()
