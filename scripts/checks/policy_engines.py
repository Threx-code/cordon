"""Fetch the Open Policy Agent and Cedar command-line programs for the export tests, each held to a committed SHA-256.

The Rego and Cedar exports are only proved by running them through the engines themselves
(`tests/unit/decide/export/test_engines.py`, which skips unless `CORDON_OPA` and `CORDON_CEDAR` name a
program). This script is what the `policy-engines` workflow runs to get those programs:

    python scripts/checks/policy_engines.py ci/policy-engines.json DIRECTORY

The pin of an engine is for Linux x86-64; an entry's `platforms` table holds the pins of the other runners
(`macos-arm64`, `windows-x86_64`), and the script takes the one for the platform it runs on, or stops.

For each engine in the pins file it downloads the named release file, checks its SHA-256 against the
pin, and only then unpacks it. A file that does not match is deleted and the script exits non-zero
before anything has run. The programs are used by the tests only: nothing is shipped, and nothing is
added as a dependency of Cordon.

On success it prints `CORDON_OPA=<path>` and `CORDON_CEDAR=<path>` lines, which the workflow appends
to the file GitHub Actions reads environment variables from.

The pins file is `{"opa": {...}, "cedar": {...}}`; each entry has `version`, `url`, `sha256`, `size` (bytes) and
`source` (where the hash was read from) and, for a tar archive, `program`, the file name of the program inside
it (the one regular file with that name; none or several is refused).
"""

from __future__ import annotations

import hashlib
import json
import platform
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ENGINES = ("opa", "cedar")
VARIABLES = {"opa": "CORDON_OPA", "cedar": "CORDON_CEDAR"}
DEFAULT_PLATFORM = "linux-x86_64"
CHUNK = 1 << 20
LIMIT = 200 << 20


class PinMismatch(Exception):
    """A downloaded file's SHA-256 is not the pinned one."""


class Platform:
    @staticmethod
    def current() -> str:
        """The runner's platform as the pins name it: `linux-x86_64`, `macos-arm64`, `windows-x86_64`."""
        system = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(
            platform.system(), platform.system().lower()
        )
        machine = {"x86_64": "x86_64", "AMD64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(
            platform.machine(), platform.machine().lower()
        )
        return f"{system}-{machine}"


class Pins:
    @staticmethod
    def load(path: Path, on: str = DEFAULT_PLATFORM) -> dict[str, dict[str, Any]]:
        """The pin of each engine for the platform `on`: the entry itself for Linux x86-64, else its `platforms` table's."""
        document = json.loads(path.read_text(encoding="utf-8"))
        chosen: dict[str, dict[str, Any]] = {}
        for engine in ENGINES:
            whole = document.get(engine)
            if not isinstance(whole, dict):
                raise ValueError(f"{path}: no pin for {engine}")
            table = whole.get("platforms", {})
            entry = table.get(on) if on in table else (whole if on == DEFAULT_PLATFORM else None)
            if not isinstance(entry, dict):
                raise ValueError(f"{path}: no pin for {engine} on {on}")
            chosen[engine] = entry
            for key in ("version", "url", "sha256"):
                if not isinstance(entry.get(key), str) or not entry[key]:
                    raise ValueError(f"{path}: the pin for {engine} has no {key}")
            if not isinstance(entry.get("size"), int) or entry["size"] <= 0:
                raise ValueError(f"{path}: the pin for {engine} has no size")
            if not isinstance(entry.get("source"), str) or not entry["source"]:
                raise ValueError(
                    f"{path}: the pin for {engine} does not say where its hash came from"
                )
            if len(entry["sha256"]) != 64 or set(entry["sha256"]) - set("0123456789abcdef"):
                raise ValueError(f"{path}: the pin for {engine} is not a lowercase SHA-256")
            if not entry["url"].startswith("https://github.com/"):
                raise ValueError(f"{path}: the pin for {engine} is not a GitHub release URL")
        return chosen


class Fetch:
    @staticmethod
    def download(url: str, target: Path) -> str:
        """The file at `url`, written to `target`; its SHA-256."""
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(url, timeout=120) as response, target.open("wb") as out:  # noqa: S310
            while chunk := response.read(CHUNK):
                size += len(chunk)
                if size > LIMIT:
                    raise PinMismatch(f"{url} is larger than {LIMIT} bytes")
                digest.update(chunk)
                out.write(chunk)
        return digest.hexdigest()

    @classmethod
    def verified(cls, engine: str, pin: dict[str, Any], directory: Path) -> Path:
        """The downloaded file, only if it is the pinned one; otherwise it is deleted and `PinMismatch` is raised."""
        target = directory / Path(pin["url"]).name
        found = cls.download(pin["url"], target)
        if found != pin["sha256"] or target.stat().st_size != pin["size"]:
            target.unlink(missing_ok=True)
            raise PinMismatch(
                f"{engine} {pin['version']}: expected {pin['sha256']}, the download is {found}"
            )
        return target

    @staticmethod
    def program(engine: str, pin: dict[str, Any], archive: Path, directory: Path) -> Path:
        """The runnable program: the file itself, or the member of the verified archive that the pin names."""
        name = pin.get("program")
        if not name:
            archive.chmod(archive.stat().st_mode | stat.S_IXUSR)
            return archive
        out = directory / f"{engine}-program{Path(name).suffix}"
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as bundle:
                members = [
                    m for m in bundle.infolist() if not m.is_dir() and Path(m.filename).name == name
                ]
                if len(members) != 1:
                    raise PinMismatch(
                        f"{engine}: the archive holds {len(members)} plain files named {name}, not one"
                    )
                out.write_bytes(bundle.read(members[0]))
        else:
            with tarfile.open(archive) as tarred:
                found = [m for m in tarred.getmembers() if m.isfile() and Path(m.name).name == name]
                if len(found) != 1:
                    raise PinMismatch(
                        f"{engine}: the archive holds {len(found)} plain files named {name}, not one"
                    )
                source = tarred.extractfile(found[0])
                if source is None:
                    raise PinMismatch(f"{engine}: {name} cannot be read from the archive")
                out.write_bytes(source.read())
        out.chmod(out.stat().st_mode | stat.S_IXUSR)
        return out


class Main:
    @staticmethod
    def run(pins_path: Path, directory: Path, on: str = DEFAULT_PLATFORM) -> list[str]:
        """The `NAME=path` lines to export, after every pinned file has matched."""
        pins = Pins.load(pins_path, on)
        directory.mkdir(parents=True, exist_ok=True)
        archives = {engine: Fetch.verified(engine, pins[engine], directory) for engine in ENGINES}
        return [
            f"{VARIABLES[engine]}={Fetch.program(engine, pins[engine], archives[engine], directory)}"
            for engine in ENGINES
        ]


if __name__ == "__main__":
    try:
        lines = Main.run(Path(sys.argv[1]), Path(sys.argv[2]), Platform.current())
    except (
        PinMismatch,
        ValueError,
        OSError,
        tarfile.TarError,
        zipfile.BadZipFile,
        KeyError,
    ) as error:
        print(f"policy engines: {error}", file=sys.stderr)
        sys.exit(1)
    print("\n".join(lines))
