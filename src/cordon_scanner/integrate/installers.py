"""For each ecosystem: the install command that goes through Cordon's install guard, or the reason
there is none.

The command is chosen from the lockfile the directory actually has, in the form that installs
exactly what the lockfile says (`npm ci`, `uv sync --frozen`, `cargo fetch --locked`, ...). A test
checks every command here against the install guard's own predicate, so a generated step is never
one the guard would pass through unscanned.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from cordon_scanner.integrate.project import Directory


@dataclass(frozen=True, slots=True)
class InstallStep:
    """`cordon-scanner <tool> <args>` in `directory`, and why it is that command."""

    directory: str
    tool: str
    args: tuple[str, ...]
    why: str

    @property
    def command(self) -> str:
        return " ".join(("cordon-scanner", self.tool, *self.args))


@dataclass(frozen=True, slots=True)
class NoStep:
    """Why an ecosystem gets no install step; the scan still reads its manifests and lockfiles."""

    directory: str
    reason: str


class Installers:
    #: Language names a developer types, to the registry's ecosystem ids. Each id is also a
    #: target in its own right (`integrate npm`).
    LANGUAGES: ClassVar[dict[str, tuple[str, ...]]] = {
        "javascript": ("npm",),
        "typescript": ("npm",),
        "node": ("npm",),
        "python": ("pypi", "conda"),
        "php": ("composer",),
        "java": ("maven", "gradle"),
        "kotlin": ("gradle", "maven"),
        "scala": ("maven", "gradle"),
        "ruby": ("rubygems",),
        "go": ("gomod",),
        "rust": ("cargo",),
        "csharp": ("nuget",),
        "dotnet": ("nuget",),
        "fsharp": ("nuget",),
        "dart": ("pub",),
        "flutter": ("pub",),
        "elixir": ("hex",),
        "erlang": ("hex",),
        "objective-c": ("cocoapods",),
        "r": ("cran",),
        "c": ("conan", "vcpkg"),
        "cpp": ("conan", "vcpkg"),
        "haskell": ("hackage",),
        "julia": ("julia",),
        "ocaml": ("opam",),
        "docker": ("image",),
        "kubernetes": ("helm", "image"),
        "github-actions": ("actions",),
    }

    #: Ecosystems with no installer Cordon guards, and what covers them instead.
    NO_INSTALLER: ClassVar[dict[str, str]] = {
        "gradle": (
            "Gradle resolves inside its own build, which Cordon does not wrap yet; the scan reads "
            "the build files and the lockfile, and the package firewall covers what Gradle fetches"
        ),
        "swift": "SwiftPM resolves inside its build; the scan reads Package.resolved",
        "cocoapods": "CocoaPods is not wrapped yet; the scan reads Podfile.lock",
        "cran": "R installs inside R; the scan reads renv.lock",
        "conan": "Conan is not wrapped yet; the scan reads conan.lock",
        "vcpkg": "vcpkg is not wrapped yet; the scan reads vcpkg.json and its baseline",
        "hackage": "Cabal and Stack are not wrapped yet; the scan reads the freeze and lock files",
        "julia": "Julia's package manager runs inside Julia; the scan reads Manifest.toml",
        "opam": "opam is not wrapped yet; the scan reads the lock files",
        "nix": "Nix builds are pinned by the flake lock, which the scan reads",
        "bazel": "Bazel fetches inside its build; the scan reads MODULE.bazel and its lockfile",
        "actions": "GitHub runs actions itself; the scan checks every `uses:` reference and its pin",
        "image": "images are pulled by the runtime; the scan and the deploy gate check references",
        "homebrew": "the scan reads the Brewfile and its lock",
        "vscode": "editors install extensions; the device agent and the scan check them",
        "conda": (
            "Cordon checks `conda create` and `conda install`, not `conda env create`; create the "
            "environment with `cordon-scanner conda create --file <lockfile>` where you use one"
        ),
    }

    @classmethod
    def ecosystems_for(cls, target: str) -> tuple[str, ...]:
        if target in cls.LANGUAGES:
            return cls.LANGUAGES[target]
        return (target,)

    @classmethod
    def step(cls, ecosystem: str, directory: Directory) -> InstallStep | NoStep:
        files = set(directory.lockfiles) | set(directory.manifests)
        where = directory.path
        chooser = getattr(cls, f"_{ecosystem}", None)
        if chooser is not None:
            chosen: InstallStep | NoStep | None = chooser(where, files)
            if chosen is not None:
                return chosen
        if ecosystem in cls.NO_INSTALLER:
            return NoStep(where, cls.NO_INSTALLER[ecosystem])
        return NoStep(
            where,
            "no lockfile here, so an install cannot be checked ahead of time; commit the lockfile",
        )

    @staticmethod
    def _npm(where: str, files: set[str]) -> InstallStep | NoStep | None:
        if files & {"package-lock.json", "npm-shrinkwrap.json"}:
            return InstallStep(
                where, "npm", ("ci",), "installs exactly the lockfile, every package scanned first"
            )
        if "pnpm-lock.yaml" in files:
            return InstallStep(
                where,
                "pnpm",
                ("install", "--frozen-lockfile"),
                "installs exactly the lockfile, every package scanned first",
            )
        if "yarn.lock" in files:
            return InstallStep(
                where,
                "yarn",
                ("install", "--frozen-lockfile"),
                "installs exactly the lockfile, every package scanned first",
            )
        if files & {"bun.lock", "bun.lockb"}:
            return NoStep(where, "Bun is not wrapped yet; the scan reads bun's lockfile")
        return None

    @staticmethod
    def _pypi(where: str, files: set[str]) -> InstallStep | NoStep | None:
        if "uv.lock" in files:
            return InstallStep(
                where,
                "uv",
                ("sync", "--frozen"),
                "installs exactly uv.lock, every file scanned first",
            )
        if "poetry.lock" in files:
            return InstallStep(
                where,
                "poetry",
                ("install", "--no-root"),
                "installs exactly poetry.lock, every file scanned first",
            )
        pinned = sorted(f for f in files if f.startswith("requirements") and f.endswith(".txt"))
        if pinned:
            name = "requirements.txt" if "requirements.txt" in pinned else pinned[0]
            return InstallStep(
                where,
                "pip",
                ("install", "--require-hashes", "-r", name),
                "installs the pinned requirements, refusing any file whose hash is not listed",
            )
        if "Pipfile.lock" in files:
            return NoStep(where, "Pipenv is not wrapped yet; the scan reads Pipfile.lock")
        return None

    @staticmethod
    def _cargo(where: str, files: set[str]) -> InstallStep | None:
        if "Cargo.lock" in files:
            return InstallStep(
                where, "cargo", ("fetch", "--locked"), "fetches exactly Cargo.lock, scanned first"
            )
        return None

    @staticmethod
    def _gomod(where: str, files: set[str]) -> InstallStep | None:
        if "go.sum" in files or "go.mod" in files:
            return InstallStep(
                where, "go", ("mod", "download"), "downloads the modules go.sum pins, scanned first"
            )
        return None

    @staticmethod
    def _rubygems(where: str, files: set[str]) -> InstallStep | None:
        if "Gemfile.lock" in files:
            return InstallStep(
                where,
                "bundler",
                ("install",),
                "installs exactly Gemfile.lock, every gem scanned first",
            )
        return None

    @staticmethod
    def _nuget(where: str, files: set[str]) -> InstallStep | None:
        if "packages.lock.json" in files:
            return InstallStep(
                where,
                "dotnet",
                ("restore", "--locked-mode"),
                "restores exactly packages.lock.json, every package scanned first",
            )
        if files:
            return InstallStep(
                where, "dotnet", ("restore",), "restores the packages, every package scanned first"
            )
        return None

    @staticmethod
    def _composer(where: str, files: set[str]) -> InstallStep | None:
        if "composer.lock" in files:
            return InstallStep(
                where,
                "composer",
                ("install", "--no-interaction", "--no-progress"),
                "installs exactly composer.lock, every package scanned first",
            )
        return None

    @staticmethod
    def _maven(where: str, files: set[str]) -> InstallStep | None:
        if "pom.xml" in files:
            return InstallStep(
                where,
                "mvn",
                ("--batch-mode", "dependency:resolve"),
                "resolves the build's dependencies, every artifact scanned before Maven uses it",
            )
        return None

    @staticmethod
    def _pub(where: str, files: set[str]) -> InstallStep | None:
        if "pubspec.lock" in files or "pubspec.yaml" in files:
            return InstallStep(
                where,
                "dart",
                ("pub", "get"),
                "gets exactly pubspec.lock, every package scanned first",
            )
        return None

    @staticmethod
    def _hex(where: str, files: set[str]) -> InstallStep | None:
        if "mix.lock" in files:
            return InstallStep(
                where, "mix", ("deps.get",), "gets exactly mix.lock, every package scanned first"
            )
        return None

    @staticmethod
    def _terraform(where: str, files: set[str]) -> InstallStep | None:
        return InstallStep(
            where,
            "terraform",
            ("init", "-backend=false"),
            "fetches the providers and modules, scanned first, without touching any state",
        )

    @staticmethod
    def _helm(where: str, files: set[str]) -> InstallStep | None:
        if "Chart.yaml" in files:
            return InstallStep(
                where,
                "helm",
                ("dependency", "build"),
                "fetches the chart's dependencies, scanned first",
            )
        return None

    @staticmethod
    def _ansible(where: str, files: set[str]) -> InstallStep | None:
        name = next((f for f in sorted(files) if f.startswith("requirements")), None)
        if name is None:
            return None
        return InstallStep(
            where,
            "ansible-galaxy",
            ("install", "-r", name),
            "installs the roles and collections, scanned first",
        )


__all__ = ["InstallStep", "Installers", "NoStep"]
