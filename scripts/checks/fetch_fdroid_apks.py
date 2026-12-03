"""Fetch the GPL-licensed F-Droid apps the APK reader's tests are held to, each by its recorded SHA-256, for one test run.

The twenty real apps of `tests/unit/data/rule_reference/android/fdroid` are checked against F-Droid's index sha256 (the
`PROVENANCE.tsv` rows). The eight under the MIT or Apache-2.0 licence are committed; the twelve under a GPL licence are not
redistributed in this repository. A test job runs this script to get them from f-droid.org into the runner's temporary
folder, where the tests read them (`CORDON_ANDROID_APKS`) and the runner discards them:

    python scripts/checks/fetch_fdroid_apks.py PROVENANCE.tsv DIRECTORY

A file whose SHA-256 is not the recorded one is deleted and the script exits non-zero, so a changed file fails the job and
is never read. Only https://f-droid.org/repo/ is fetched. It prints `CORDON_ANDROID_APKS=<DIRECTORY>` for the file GitHub
Actions reads environment variables from. Nothing fetched is committed or shipped.
"""

from __future__ import annotations

import csv
import hashlib
import sys
import urllib.request
from pathlib import Path

PERMISSIVE = frozenset({"MIT", "Apache-2.0"})
REPOSITORY = "https://f-droid.org/repo/"
CHUNK = 1 << 20
LIMIT = 200 << 20


class Mismatch(Exception):
    """A fetched file is not the recorded one, or a row asks for a place other than F-Droid's repository."""


class Apps:
    @staticmethod
    def rows(table: Path) -> list[dict[str, str]]:
        """The rows of the provenance table that are not under a permissive licence: the ones to fetch."""
        text = table.read_text(encoding="utf-8").splitlines()
        rows = [
            row for row in csv.DictReader(text, delimiter="\t") if row["licence"] not in PERMISSIVE
        ]
        for row in rows:
            if not row["source"].startswith(REPOSITORY):
                raise Mismatch(f"{row['file']}: the source is not {REPOSITORY}")
            if len(row["sha256"]) != 64 or set(row["sha256"]) - set("0123456789abcdef"):
                raise Mismatch(f"{row['file']}: the recorded hash is not a lowercase SHA-256")
            if Path(row["file"]).name != row["file"]:
                raise Mismatch(f"{row['file']}: not a plain file name")
        return rows

    @staticmethod
    def download(url: str, target: Path) -> str:
        """The file at `url`, written to `target`; its SHA-256."""
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(url, timeout=120) as response, target.open("wb") as out:  # noqa: S310
            while chunk := response.read(CHUNK):
                size += len(chunk)
                if size > LIMIT:
                    raise Mismatch(f"{url} is larger than {LIMIT} bytes")
                digest.update(chunk)
                out.write(chunk)
        return digest.hexdigest()

    @classmethod
    def fetch(cls, table: Path, directory: Path) -> list[Path]:
        directory.mkdir(parents=True, exist_ok=True)
        fetched: list[Path] = []
        for row in cls.rows(table):
            target = directory / row["file"]
            found = cls.download(row["source"], target)
            if found != row["sha256"]:
                target.unlink(missing_ok=True)
                raise Mismatch(f"{row['file']}: expected {row['sha256']}, the download is {found}")
            fetched.append(target)
        return fetched


if __name__ == "__main__":
    try:
        Apps.fetch(Path(sys.argv[1]), Path(sys.argv[2]))
    except (Mismatch, OSError, KeyError) as error:
        print(f"f-droid apps: {error}", file=sys.stderr)
        sys.exit(1)
    print(f"CORDON_ANDROID_APKS={Path(sys.argv[2])}")
