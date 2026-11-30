"""Copy the ten permissively licensed test fixtures out of their two read-only sources and into the repository.

    python scripts/reference/copy_permissive_fixtures.py APK_SOURCE SIGNED_SOURCE REPOSITORY

`APK_SOURCE` is the directory holding the F-Droid APKs (the Docker volume `cordon-android-apks`, mounted read
only), `SIGNED_SOURCE` the one holding the GitHub CLI files (`cordon-signed-fixtures`), `REPOSITORY` the checkout
the files go into. Exactly ten files are named below, and no other is ever read:

* the eight APKs `tests/unit/data/rule_reference/android/fdroid/PROVENANCE.tsv` records under the MIT or Apache-2.0
  licence. A file whose recorded licence is anything else is refused, so a GPL app cannot be copied by a mistake in
  the list below.
* the two GitHub CLI 2.102.0 files (MIT, Copyright 2019 GitHub Inc.), named in
  `tests/unit/data/rule_reference/signed/README.md`.

Each file's SHA-256 must equal the one recorded when it was fetched (the PROVENANCE row for an APK, the record in
`reference-x-1.21.0.json` for a signed file) before it is written; a file that differs, is missing or is not a plain
file stops the run with nothing written for it. A file already in the repository must be byte for byte the same.

The script prints only the names of these ten fixtures, their sizes and their SHA-256, and the total. It never
prints the content of a file.

APKs are written to `tests/unit/data/rule_reference/android/fdroid/apks/`, the signed files to
`tests/unit/data/rule_reference/signed/files/`.
"""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import sys
from pathlib import Path

PERMISSIVE = frozenset({"MIT", "Apache-2.0"})
APKS = (
    "io.github.jeffin_v.apiflow_5.apk",
    "io.github.mority.gloomy_3.apk",
    "espero.jiofibatterynotifier_9.apk",
    "com.tananaev.calculator_11.apk",
    "org.y20k.stayput_12.apk",
    "com.beemasfincon.cyclicalarms_2026102107.apk",
    "com.lolo.io.onelist_22.apk",
    "com.oF2pks.chairlock_18.apk",
)
SIGNED = ("gh_2.102.0_windows_386.msi", "gh-macos-arm64")
APK_FOLDER = Path("tests/unit/data/rule_reference/android/fdroid")
SIGNED_FOLDER = Path("tests/unit/data/rule_reference/signed")
CHUNK = 1 << 20


class Refused(Exception):
    """A file that must not be copied, with the reason."""


class Fixtures:
    @staticmethod
    def digest(path: Path) -> str:
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(CHUNK):
                hasher.update(chunk)
        return hasher.hexdigest()

    @staticmethod
    def recorded_apks(repository: Path) -> dict[str, dict[str, str]]:
        text = (repository / APK_FOLDER / "PROVENANCE.tsv").read_text(encoding="utf-8")
        return {row["file"]: row for row in csv.DictReader(text.splitlines(), delimiter="\t")}

    @staticmethod
    def recorded_signed(repository: Path) -> dict[str, str]:
        record = json.loads(
            (repository / SIGNED_FOLDER / "reference-x-1.21.0.json").read_text(encoding="utf-8")
        )
        return {name: str(record[name]["sha256"]) for name in SIGNED}

    @classmethod
    def plan(cls, repository: Path) -> list[tuple[str, str, Path]]:
        """`(name, recorded sha256, destination)` for the ten files, after the licence of each APK is checked."""
        rows = cls.recorded_apks(repository)
        out: list[tuple[str, str, Path]] = []
        for name in APKS:
            row = rows.get(name)
            if row is None:
                raise Refused(f"{name} has no row in PROVENANCE.tsv")
            if row["licence"] not in PERMISSIVE:
                raise Refused(
                    f"{name} is licensed {row['licence']}, which this repository does not redistribute"
                )
            out.append((name, row["sha256"], repository / APK_FOLDER / "apks" / name))
        signed = cls.recorded_signed(repository)
        out.extend(
            (name, signed[name], repository / SIGNED_FOLDER / "files" / name) for name in SIGNED
        )
        return out

    @classmethod
    def copy_one(cls, source: Path, wanted: str, destination: Path) -> int:
        if not source.is_file() or source.is_symlink():
            raise Refused(f"{source.name} is not a plain file in its source")
        found = cls.digest(source)
        if found != wanted:
            raise Refused(
                f"{source.name}: its sha256 is {found}, not the {wanted} recorded when it was fetched"
            )
        if destination.exists():
            if cls.digest(destination) != wanted:
                raise Refused(
                    f"{destination.name} is already in the repository and is not the recorded file"
                )
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        return source.stat().st_size

    @classmethod
    def run(cls, apk_source: Path, signed_source: Path, repository: Path) -> list[str]:
        lines: list[str] = []
        total = 0
        for name, wanted, destination in cls.plan(repository):
            source = (apk_source if name in APKS else signed_source) / name
            size = cls.copy_one(source, wanted, destination)
            total += size
            lines.append(f"{name}  {size}  {wanted}  matches the recorded sha256")
        lines.append(f"{len(lines)} files, {total} bytes")
        return lines


if __name__ == "__main__":
    try:
        report = Fixtures.run(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
    except (Refused, OSError, KeyError, IndexError) as error:
        print(f"copy_permissive_fixtures: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
    print("\n".join(report))
