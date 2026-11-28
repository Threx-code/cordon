"""Conan (`conan install`, `conan create`, ...): every recipe the lock pins, downloaded at its exact revision, checked against
its own manifest and scanned before Conan loads it.

A recipe is Python that Conan runs as soon as it loads it, so what is scanned must be what Conan loads. The project's lock
(`conan.lock`) pins each requirement as `name/version#recipe-revision%timestamp`. Cordon downloads each recipe with
`conan download <ref> --only-recipe` (which stores its files and runs none of them), has Conan check the stored files against
the recipe's `conanmanifest.txt` (`conan cache check-integrity`), re-checks every listed file's md5 itself, and scans the
files. The recipe revision in the reference is the hash of that manifest, so a recipe other than the one the lock names is
never the one scanned or loaded. Only then does `conan install` run, from the same cache and the same lock. A project with
no lock, and a requirement pinned without a revision, are refused."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.sources.install.plan import InstallPlan, InstallRefused

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from subprocess import CompletedProcess

    Run = Callable[[Sequence[str], Path, dict[str, str]], CompletedProcess[str]]


class ConanPlanner:
    #: Commands that load a recipe, which runs it.
    LOADS: ClassVar[frozenset[str]] = frozenset(
        {
            "install",
            "create",
            "build",
            "test",
            "graph",
            "lock",
            "export",
            "source",
            "export-pkg",
            "inspect",
        }
    )
    SECTIONS: ClassVar[tuple[str, ...]] = (
        "requires",
        "build_requires",
        "python_requires",
        "config_requires",
    )
    REFERENCE: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?P<name>[a-z0-9][a-z0-9_+.-]{1,99})/(?P<version>[0-9A-Za-z][0-9A-Za-z.+_-]{0,63})"
        r"#(?P<revision>[0-9a-f]{32})(?:%[0-9.]+)?$"
    )
    REMOTE: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    LINE: ClassVar[re.Pattern[str]] = re.compile(r"^(?P<file>[^\s:][^:]*): (?P<md5>[0-9a-f]{32})$")

    @classmethod
    def installs(cls, args: Sequence[str]) -> bool:
        words = [a for a in args if not a.startswith("-")]
        return bool(words) and words[0] in cls.LOADS and "--help" not in args

    @classmethod
    def enforce(cls, args: Sequence[str]) -> None:
        """Refuse what would take Conan off the lock Cordon read or off the remote it checked: `--no-lockfile`,
        `--lockfile-partial`, and a remote named on the command line."""
        for arg in args:
            if (
                arg in ("--no-lockfile", "--lockfile-partial")
                or arg in ("-r", "--remote")
                or arg.startswith("--remote=")
            ):
                raise InstallRefused(
                    f"{arg} takes Conan off the lock Cordon checks or onto a remote it did not: run with the project's "
                    "lock and the default remote"
                )

    @staticmethod
    def option(args: Sequence[str], long: str, short: str | None = None) -> str | None:
        for index, arg in enumerate(args):
            if arg.startswith(f"{long}="):
                return arg.split("=", 1)[1]
            if arg == long or (short and arg == short):
                return args[index + 1] if index + 1 < len(args) else None
        return None

    @classmethod
    def references(cls, project: Path, args: Sequence[str]) -> list[str]:
        """Every recipe the lock pins, each as `name/version#revision`."""
        named = cls.option(args, "--lockfile")
        lock = (project / named) if named else project / "conan.lock"
        if not lock.is_file():
            raise InstallRefused(
                "no conan.lock here: Conan loads each recipe as it resolves, so Cordon checks the recipes a lock pins. "
                "Create one where you trust the dependencies (`conan lock create .`), then run this again"
            )
        try:
            document = json.loads(lock.read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            raise InstallRefused("conan.lock is not JSON Cordon can read") from None
        found: list[str] = []
        for section in cls.SECTIONS:
            for entry in (document.get(section) if isinstance(document, dict) else None) or []:
                match = cls.REFERENCE.match(str(entry))
                if match is None:
                    raise InstallRefused(
                        f"conan.lock pins {str(entry)[:80]!r} without a recipe revision: re-create the lock so each "
                        "requirement names one"
                    )
                reference = f"{match['name']}/{match['version']}#{match['revision']}"
                if reference not in found:
                    found.append(reference)
        return found

    @classmethod
    def remote(cls, args: Sequence[str]) -> str:
        named = cls.option(args, "--remote", "-r") or "conancenter"
        if not cls.REMOTE.match(named):
            raise InstallRefused("the remote named on the command line is not a Conan remote name")
        return named

    @classmethod
    def fetch(
        cls, conan: str, reference: str, remote: str, project: Path, env: dict[str, str], run: Run
    ) -> Path:
        """The recipe of one reference in Conan's cache, downloaded and integrity-checked; its folder."""
        downloaded = run(
            [conan, "download", reference, "-r", remote, "--only-recipe"], project, env
        )
        if downloaded.returncode != 0:
            raise InstallRefused(
                f"`conan download {reference}` failed:\n"
                + (downloaded.stderr or downloaded.stdout or "").strip()[-1500:]
            )
        checked = run([conan, "cache", "check-integrity", reference], project, env)
        if checked.returncode != 0:
            raise InstallRefused(
                f"Conan's own integrity check of {reference} failed: its stored files are not its manifest"
            )
        where = run([conan, "cache", "path", reference], project, env)
        words = (where.stdout or "").strip().splitlines() if where.returncode == 0 else []
        folder = Path(words[-1]) if words else None
        if folder is None or not folder.is_dir():
            raise InstallRefused(f"Conan could not say where the recipe {reference} is stored")
        return folder

    @staticmethod
    def revision_of(listed: dict[str, str]) -> str:
        """The recipe revision Conan gives files and their md5s: the md5 of the sorted `name: md5` lines, one per line."""
        lines = [f"{name}: {md5}" for name, md5 in sorted(listed.items())]
        return hashlib.md5("\n".join([*lines, ""]).encode()).hexdigest()  # noqa: S324 - Conan's own revision hash

    @classmethod
    def verified(cls, folder: Path, reference: str) -> dict[str, bytes]:
        """The recipe's files, each held to the md5 its `conanmanifest.txt` lists, and nothing in the folder the manifest
        does not list (but the manifest itself)."""
        manifest = folder / "conanmanifest.txt"
        if not manifest.is_file():
            raise InstallRefused(f"the recipe {reference} has no conanmanifest.txt")
        listed: dict[str, str] = {}
        for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            match = cls.LINE.match(line.strip())
            if match is None:
                raise InstallRefused(f"the manifest of {reference} holds a line Cordon cannot read")
            listed[match["file"]] = match["md5"]
        if cls.revision_of(listed) != reference.rpartition("#")[2]:
            raise InstallRefused(
                f"the recipe {reference} downloaded is not the revision the lock names: its manifest hashes to another"
            )
        files: dict[str, bytes] = {}
        for name, md5 in listed.items():
            if name.startswith("export_source/"):
                continue  # held in the cache's source folder, checked by Conan's integrity check above
            path = folder / name
            if (
                Path(name).is_absolute()
                or name.startswith("/")
                or ".." in Path(name).parts
                or not path.is_file()
                or path.is_symlink()
            ):
                raise InstallRefused(
                    f"the recipe {reference} lists {name!r}, which is not a file in its folder"
                )
            data = path.read_bytes()
            if hashlib.md5(data).hexdigest() != md5:  # noqa: S324 - Conan's own manifest hash
                raise InstallRefused(
                    f"{name} of the recipe {reference} is not the file its manifest lists"
                )
            files[name] = data
        extra = sorted(
            p.relative_to(folder).as_posix()
            for p in folder.rglob("*")
            if p.is_file()
            and p.relative_to(folder).as_posix() not in listed
            and p.name != "conanmanifest.txt"
        )
        if extra:
            raise InstallRefused(
                f"the recipe {reference} holds files its manifest does not list: {extra[:5]}"
            )
        return files

    @classmethod
    def plan(
        cls,
        conan: str,
        args: Sequence[str],
        project: Path,
        scratch: Path,
        run: Run,
        env: dict[str, str],
    ) -> InstallPlan:
        cls.enforce(args)
        remote = cls.remote(args)
        local: list[Path] = []
        for reference in cls.references(project, args):
            folder = cls.fetch(conan, reference, remote, project, env, run)
            files = cls.verified(folder, reference)
            target = scratch / re.sub(r"[^A-Za-z0-9._-]", "_", reference)
            for name, data in files.items():
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            shutil.copy2(folder / "conanmanifest.txt", target / "conanmanifest.txt")
            local.append(target)
        return InstallPlan("conan", local=local)


__all__ = ["ConanPlanner"]
