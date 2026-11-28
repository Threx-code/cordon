"""Fetch the sampled release archives of every ecosystem, for the name-signal block-rate measurement (row 17).

A HOST script, run by a person: it has the network and reads nothing it fetches. Each archive is written exactly as
the registry served it (after the product's own digest check) and is never opened here; the measurement opens them
later in `row17_scan.py`, in a container with no network. They are legitimate, popular public packages.

For each ecosystem the names are every Nth name of its committed list (`intel/data/<ecosystem>.txt`, or
`.index.txt` for a registry with no ranking), N = ceil(size / 1,000): the same stride for all 29, so the sample
covers the whole list and is repeatable. A container image is fetched as its manifest and config blob only, never its
layers. Requests are paced, the agent is generic, an archive over `CAP_BYTES` is skipped, and what a registry
refuses is counted by kind, not printed by name.

    python3 scripts/measure/row17_fetch.py OUT_DIR [--only ECOSYSTEM ...] [--limit N]

Output is counts only: per ecosystem, how many were written, skipped as too large, and failed (by error kind).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import re
import sys
import tarfile
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Final

#: The repository, found from the working directory: run this from the repository root, as the refresh scripts are.
ROOT: Final = Path.cwd().resolve()
sys.path.insert(0, str(ROOT / "src"))

GENERIC_AGENT: Final = "Mozilla/5.0"
TARGET: Final = 1_000
CAP_BYTES: Final = 100 << 20
DISK_LIMIT: Final = 40 << 30
"""Stop, and say so, when the archives held come to more than this. The cap is not lowered to make room."""
PACE: Final = 0.5
SLOWER: Final = {
    "hex": 1.2,
    "helm": 3.0,
    "homebrew": 1.0,
    "terraform": 1.0,
    "vscode": 1.0,
    "gradle": 2.5,
    "maven": 1.0,
    "cocoapods": 1.0,
    "conan": 1.0,
    "actions": 1.0,
}
"""A registry that answered 429 at the usual pace is asked more slowly, never skipped."""
SAFE: Final = re.compile(r"[^A-Za-z0-9._-]+")


class Agent:
    @staticmethod
    def make_generic() -> None:
        """Every request this script makes carries the generic agent, whichever module sends it."""
        import cordon_scanner.version as version

        vars(version)["USER_AGENT"] = GENERIC_AGENT
        for module in list(sys.modules.values()):
            if getattr(module, "__name__", "").startswith(
                ("cordon_scanner", "cordon_sandbox")
            ) and ("USER_AGENT" in vars(module)):
                vars(module)["USER_AGENT"] = GENERIC_AGENT


Agent.make_generic()

from cordon_scanner.ecosystems.registry import EcosystemRegistry  # noqa: E402
from cordon_scanner.intel.registries.archive_sources.git_sourced import Repo  # noqa: E402
from cordon_scanner.intel.registries.archive_sources.oci import ImageRef  # noqa: E402
from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources  # noqa: E402
from cordon_scanner.intel.registries.registry_http import RegistryHttp  # noqa: E402
from cordon_scanner.intel.registries.registry_image import Pull, RegistryImage  # noqa: E402

DATA: Final = ROOT / "src" / "cordon_scanner" / "intel" / "data"


class Sample:
    """Which names of an ecosystem are fetched."""

    SHARED: Final = {"gradle": "maven"}

    @classmethod
    def names(cls, ecosystem: str) -> tuple[list[str], int, int]:
        """`(sampled names, list size, N)`."""
        owner = cls.SHARED.get(ecosystem, ecosystem)
        path = DATA / f"{owner}.txt"
        if not path.is_file():
            path = DATA / f"{owner}.index.txt"
        lines = path.read_text(encoding="utf-8").splitlines()
        names = [line.strip() for line in lines if line.strip() and not line.startswith("#")]
        step = max(1, math.ceil(len(names) / TARGET))
        return names[::step], len(names), step


class Archives:
    """One release archive of one package, as its registry serves it."""

    @staticmethod
    def image_config(name: str) -> tuple[str, bytes]:
        """A container image's manifest and config blob, as a one-member tar: never its layers."""
        found = ImageRef.of(name)
        if found is None:
            raise ValueError("not an image name")
        image = RegistryImage(found[0], found[1])
        body, _media = image.manifest("latest")
        document = json.loads(body)
        if "manifests" in document:
            children = [
                d
                for d in document["manifests"]
                if not str((d.get("platform") or {}).get("os", "")).startswith("unknown")
            ]
            chosen = next(
                (
                    d
                    for d in children
                    if (d.get("platform") or {}).get("os") == "linux"
                    and (d.get("platform") or {}).get("architecture") == "amd64"
                ),
                children[0],
            )
            body, _media = image.manifest(str(chosen["digest"]))
            document = json.loads(body)
        digest = str(document["config"]["digest"])
        config = image.blob(digest, Pull())
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo(f"blobs/sha256/{digest.removeprefix('sha256:')}")
            info.size = len(config)
            archive.addfile(info, io.BytesIO(config))
        return "image-config.tar", buffer.getvalue()

    @classmethod
    def of(cls, ecosystem: str, name: str) -> tuple[str, bytes]:
        if ecosystem == "image":
            return cls.image_config(name)
        raw = Raw.of(ecosystem, name)
        if raw is not None:
            return raw
        archive = ArchiveSources.package_archive(ecosystem, Resolve.of(ecosystem, name), None)
        return archive.filename, archive.data


class Resolve:
    """The full package name where a committed list holds only part of it (a Terraform provider's type without its namespace, a
    Swift package's repository name without its owner), from the registry's own public listing, by the generic agent."""

    PACKAGES: Final = (
        "https://raw.githubusercontent.com/SwiftPackageIndex/PackageList/main/packages.json"
    )
    PROVIDERS: Final = (
        "https://registry.terraform.io/v2/providers?filter%5Bname%5D={name}&page%5Bsize%5D=20"
    )
    REGISTRY: Final = (
        "https://raw.githubusercontent.com/JuliaRegistries/General/master/Registry.toml"
    )
    NAMED: Final = re.compile(r'name = "([^"]{1,100})"')
    repositories: dict[str, str] | None = None
    packages: dict[str, str] | None = None

    @classmethod
    def julia(cls, name: str) -> str:
        """General's package names keep their case (`AAindex`); the committed list holds them lower-cased."""
        if cls.packages is None:
            cls.packages = {}
            for found in cls.NAMED.findall(RegistryHttp.text(cls.REGISTRY)):
                cls.packages.setdefault(found.lower(), found)
        return cls.packages.get(name.lower(), name)

    @classmethod
    def swift(cls, name: str) -> str:
        if cls.repositories is None:
            cls.repositories = {}
            for url in RegistryHttp.json(cls.PACKAGES):
                found = Repo.of(str(url))
                if found is not None:
                    cls.repositories.setdefault(found[1].lower(), f"{found[0]}/{found[1]}")
        return cls.repositories.get(name.lower(), name)

    @classmethod
    def terraform(cls, name: str) -> str:
        if "/" in name:
            return name
        listing = RegistryHttp.json(cls.PROVIDERS.format(name=urllib.parse.quote(name, safe="")))
        best, downloads = name, -1
        for entry in listing.get("data") or ():
            attributes = entry.get("attributes") or {}
            if attributes.get("name") == name and int(attributes.get("downloads") or 0) > downloads:
                best, downloads = (
                    f"{attributes.get('namespace')}/{name}",
                    int(attributes.get("downloads") or 0),
                )
        return best

    @classmethod
    def of(cls, ecosystem: str, name: str) -> str:
        if ecosystem == "swift" and "/" not in name:
            return cls.swift(name)
        if ecosystem == "terraform":
            return cls.terraform(name)
        if ecosystem == "julia":
            return cls.julia(name)
        return name


class Raw:
    """Where a registry's own files are served raw and its archive path needs the code host's API (vcpkg, opam, Nix: the product asks
    the API, which an unauthenticated address may ask 60 times an hour), the package's own metadata files are fetched raw instead and
    kept as a one-folder tar. What the readers read is those files, and the table says these three were fetched this way."""

    VCPKG: Final = "https://raw.githubusercontent.com/microsoft/vcpkg/master/ports/{name}/{file}"
    OPAM: Final = "https://opam.ocaml.org/packages/{name}/"
    OPAM_FILE: Final = "https://raw.githubusercontent.com/ocaml/opam-repository/master/packages/{name}/{name}.{version}/opam"
    NIX: Final = "https://raw.githubusercontent.com/NixOS/nixpkgs/master/pkgs/by-name/{two}/{name}/package.nix"
    SAFE_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,99}")

    @staticmethod
    def tar(name: str, files: dict[str, bytes]) -> tuple[str, bytes]:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for member, data in files.items():
                info = tarfile.TarInfo(f"{name}/{member}")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return f"{name}.tar", buffer.getvalue()

    @classmethod
    def vcpkg(cls, name: str) -> tuple[str, bytes]:
        files = {
            file: RegistryHttp.get(cls.VCPKG.format(name=name, file=file), accept="*/*")
            for file in ("vcpkg.json", "portfile.cmake")
        }
        return cls.tar(name, files)

    @classmethod
    def opam(cls, name: str) -> tuple[str, bytes]:
        from cordon_scanner.intel.advisories.versions import Versions

        page = RegistryHttp.text(cls.OPAM.format(name=name))
        versions = re.findall(
            rf'href="\.\./{re.escape(name)}/{re.escape(name)}\.([^"/]{{1,60}})/"', page
        )
        if not versions:
            raise ValueError("no versions")
        newest = versions[0]
        for candidate in versions[1:]:
            if Versions.compare("opam", candidate, newest) > 0:
                newest = candidate
        body = RegistryHttp.get(cls.OPAM_FILE.format(name=name, version=newest), accept="*/*")
        return cls.tar(f"{name}.{newest}", {"opam": body})

    @classmethod
    def nix(cls, name: str) -> tuple[str, bytes]:
        lowered = name.lower().lstrip("_")
        body = RegistryHttp.get(cls.NIX.format(two=lowered[:2], name=lowered), accept="*/*")
        return cls.tar(lowered, {"package.nix": body})

    @classmethod
    def of(cls, ecosystem: str, name: str) -> tuple[str, bytes] | None:
        if ecosystem not in ("vcpkg", "opam", "nix"):
            return None
        if not cls.SAFE_NAME.fullmatch(name):
            raise ValueError("not a package name")
        fetched: tuple[str, bytes] = getattr(cls, ecosystem)(name)
        return fetched


class Fetch:
    total = 0
    """The bytes of the archives held, counted once at the start and added to as each is written."""

    @staticmethod
    def held(out: Path) -> int:
        """The bytes of every archive under `out`."""
        return sum(p.stat().st_size for p in out.rglob("*") if p.is_file())

    @staticmethod
    def patient(ecosystem: str, name: str) -> tuple[str, bytes]:
        """`Archives.of`, waiting out a registry's rate limit (a minute, then two, then four) before giving the name up."""
        for wait in (60, 120, 240):
            try:
                return Archives.of(ecosystem, name)
            except Exception as exc:
                if type(exc).__name__ != "RateLimited":
                    raise
                time.sleep(wait)
        return Archives.of(ecosystem, name)

    @staticmethod
    def one(ecosystem: str, out: Path, limit: int | None) -> Counter[str]:
        names, size, step = Sample.names(ecosystem)
        directory = out / ecosystem
        directory.mkdir(parents=True, exist_ok=True)
        counts: Counter[str] = Counter()
        for position, name in enumerate(names[:limit]):
            stem = f"{position:04d}-{SAFE.sub('_', name)[:80]}"
            if any(directory.glob(f"{stem}__*")):
                counts["already"] += 1
                continue
            try:
                filename, data = Fetch.patient(ecosystem, name)
            except Exception as exc:  # noqa: BLE001 - a registry's refusal is a count, whatever its kind
                counts[f"failed:{type(exc).__name__}"] += 1
                time.sleep(SLOWER.get(ecosystem, PACE))
                continue
            if len(data) > CAP_BYTES:
                counts["too-large"] += 1
            else:
                target = directory / f"{stem}__{SAFE.sub('_', filename)[:100]}"
                target.write_bytes(data)
                counts["written"] += 1
                Fetch.total += len(data)
                if Fetch.total > DISK_LIMIT:
                    print(f"{ecosystem}: STOPPED, the archives held exceed {DISK_LIMIT >> 30} GiB")
                    raise SystemExit(3)
            time.sleep(SLOWER.get(ecosystem, PACE))
        print(
            f"{ecosystem}: list {size:,}, every {step:,}th, sampled {len(names):,}; "
            + ", ".join(f"{k} {v:,}" for k, v in sorted(counts.items())),
            flush=True,
        )
        return counts


class Command:
    @staticmethod
    def main() -> int:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("out", type=Path)
        parser.add_argument("--only", nargs="+", choices=sorted(EcosystemRegistry.BY_ID))
        parser.add_argument(
            "--limit", type=int, default=None, help="at most this many names per ecosystem"
        )
        args = parser.parse_args()
        digest = hashlib.sha256(Path(sys.argv[0]).read_bytes()).hexdigest()[:12]
        args.out.mkdir(parents=True, exist_ok=True)
        Fetch.total = Fetch.held(args.out)
        print(
            f"row17_fetch {digest}; agent {GENERIC_AGENT}; cap {CAP_BYTES >> 20} MiB; pace {PACE}s",
            flush=True,
        )
        for ecosystem in args.only or sorted(EcosystemRegistry.BY_ID):
            Fetch.one(ecosystem, args.out, args.limit)
        return 0


if __name__ == "__main__":
    raise SystemExit(Command.main())
