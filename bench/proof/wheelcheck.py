"""Wheel contents check: every non-Python file under src/cordon_scanner in the snapshot is in the built wheel, and so is every
Python module. Prints the counts and any file missing from the wheel.

    python -I bench/proof/wheelcheck.py SNAPSHOT_DIR WHEEL"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path


class WheelCheck:
    #: The one exclusion: the third-party YARA sources the shipped pack (`rules/yara/cordon-builtin.yar`, the only YARA file the
    #: scanner loads: `detect/binary/yara_rules.py` BUILTIN_PACK) is assembled from. They ship in the sdist, not the wheel.
    EXCLUDED = "cordon_scanner/rules/yara/upstream/"

    @classmethod
    def missing(cls, root: Path, wheel: Path) -> tuple[list[str], list[str], int, int]:
        """(data files missing from the wheel, Python modules missing from it, data files in the snapshot, modules in it)."""
        with zipfile.ZipFile(wheel) as archive:
            names = set(archive.namelist())
        src = root / "src"
        data = [
            path.relative_to(src).as_posix()
            for path in (src / "cordon_scanner").rglob("*")
            if path.is_file()
            and path.suffix not in (".py", ".pyc")
            and "__pycache__" not in path.parts
        ]
        modules = [
            path.relative_to(src).as_posix() for path in (src / "cordon_scanner").rglob("*.py")
        ]
        lost_data = sorted(
            item for item in data if item not in names and not item.startswith(cls.EXCLUDED)
        )
        lost_modules = sorted(item for item in modules if item not in names)
        return lost_data, lost_modules, len(data), len(modules)

    @classmethod
    def main(cls, argv: list[str]) -> int:
        if len(argv) != 2:
            print(__doc__)
            return 2
        lost_data, lost_modules, data, modules = cls.missing(Path(argv[0]), Path(argv[1]))
        print(
            f"data files {data} missing {len(lost_data)}; python modules {modules} missing {len(lost_modules)}"
        )
        for item in lost_data + lost_modules:
            print("  MISSING", item)
        return 1 if lost_data or lost_modules else 0


if __name__ == "__main__":
    sys.exit(WheelCheck.main(sys.argv[1:]))
