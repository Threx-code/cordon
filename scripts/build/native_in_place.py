"""Compile the native extensions into the source tree, beside the modules that load them, for a test run
that measures both matchers: an editable install builds no extension, so without this every line that
only runs with the native one goes unmeasured.

    python scripts/build/native_in_place.py

Uses the build backend's own compile (`scripts/backend/cordon_build.py`, `Native.build`), with
`CORDON_BUILD_NATIVE=require` so a missing compiler fails here rather than measuring the pure matcher
twice. Prints each file it writes.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path


class NativeInPlace:
    #: Run from the repository's root, as CI runs it.
    BACKEND = Path("scripts") / "backend"
    SOURCE = Path("src")

    @classmethod
    def build(cls) -> list[Path]:
        sys.path.insert(0, str(cls.BACKEND))
        import cordon_build  # type: ignore[import-not-found]

        os.environ["CORDON_BUILD_NATIVE"] = "require"
        written: list[Path] = []
        with tempfile.TemporaryDirectory() as work:
            built = cordon_build.Native.build(cordon_build.Project(), Path(work))
        for name, data in built:
            target = cls.SOURCE / name
            target.write_bytes(data)
            written.append(target)
        return written

    @classmethod
    def main(cls) -> int:
        for path in cls.build():
            print(path)
        return 0


if __name__ == "__main__":
    sys.exit(NativeInPlace.main())
