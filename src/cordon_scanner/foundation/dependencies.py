"""The shared dependency record: one schema for every ecosystem, and what each check concluded.

A dependency in the report carries the same keys whatever ecosystem it came from -- namespace,
declared constraint, resolved version and how it was resolved, source, integrity, the path it
arrived by, its platform conditions, where it was declared and resolved -- and one status per
check. The statuses are the point of this module.

"No vulnerability found" and "the vulnerability check did not run" are different answers, and a
single `vulnerable: false` cannot tell them apart. So every check answers in words:

```
  advisory_status    vulnerable | no_matching_advisory | unavailable_feed | skipped |
                     not_applicable | error
  malware_status     malicious | suspicious | no_known_malicious_release | unavailable_feed |
                     skipped | not_applicable | error
  integrity_status   verified | mismatched | recorded | unavailable | not_applicable
  provenance_status  verified | invalid | absent | unsupported | not_checked
  licence_status     identified | conflicting | unknown | policy_violation | not_applicable
```

`not_applicable` throughout is a platform requirement (`python >=3.10`, Composer's `php`): in
the inventory, and not a package any package check is about.

`recorded` is a hash the lockfile carries and nothing has compared against the registry yet
(offline): present, not verified. `skipped` always says why in the resolution reason or the
scan's operational findings; it is never a silent pass.

Statuses are derived after every detector has run, from the findings each produced and from the
positive results detectors write into a `CheckLog` (a hash that matched, provenance that
verified), which no finding records because nothing was wrong.
"""

from __future__ import annotations

import functools
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib.metadata import entry_points
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol

from cordon_scanner.foundation.models import Hook, Scope

if TYPE_CHECKING:
    # Read only in annotations: results imports this module to classify a Dependency.
    from cordon_scanner.foundation.results import Dependency

ARCHIVE_SUFFIXES: Final = (
    ".tgz",
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".zip",
    ".whl",
    ".gem",
    ".crate",
    ".nupkg",
    ".jar",
    ".war",
    ".aar",
)
GIT_PREFIXES: Final = (
    "git+",
    "git:",
    "git@",
    "github:",
    "gitlab:",
    "bitbucket:",
    "ssh://",
    "gist:",
)
PATH_PREFIXES: Final = ("file:", "link:", "portal:", "path:", "workspace:", "./", "../", "/", "~/")
_COMMIT: Final = re.compile(
    r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])|(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])"
)
_USERINFO: Final = re.compile(r"(?<=://)[^/@\s]{1,512}@")

#: Ecosystems whose registries publish verifiable build provenance Cordon checks (`--online`). The provenance detector reads this same
#: set (`detect/supply/provenance.py`), so what the inventory calls supported is what is verified.
PROVENANCE_ECOSYSTEMS: Final = frozenset(
    {
        "npm",
        "pypi",
        "maven",
        "gradle",
        "rubygems",
        "image",
        "homebrew",
        "bazel",
        "helm",
        "ansible",
        "terraform",
        "gomod",
        "actions",
        "nuget",
        "hackage",
        "vscode",
    }
)
#: Registries whose own documentation, read on 2026-11-25, states no build-provenance attestation or signature a client can fetch and verify
#: for a released package. Each reason names what was read; a registry that begins to publish one moves out of this table into
#: `PROVENANCE_ECOSYSTEMS`. (A registry that publishes something not yet verified here is NOT in this table: it is an owed feature.)
PROVENANCE_NOT_PUBLISHED: Final = MappingProxyType(
    {
        "cargo": "No verifiable per-release signature was found in the crates.io development update of 2026-01-21 (blog.rust-lang.org/2026/01/21/crates-io-development-update), which covers trusted publishing as publisher authentication only; the crates.io trusted-publishing docs page rendered no content (checked 2026-11-25).",
        "composer": "No verifiable per-release signature was found on the Packagist supply-chain post of 2026-05-27 (blog.packagist.com/an-update-on-composer-packagist-supply-chain-security) or in Composer's config docs; the post and a 2026-11-12 teaser describe signed immutable artifacts as planned, not shipped (checked 2026-11-25).",
        "cocoapods": "No verifiable per-release signature was found on guides.cocoapods.org/making/getting-setup-with-trunk.html or the CocoaPods/Specs README on GitHub (neither page is dated; checked 2026-11-25).",
        "pub": "No verifiable per-release signature was found on dart.dev/tools/pub/automated-publishing (last updated 2026-11-18): it links a pub.dev audit-log entry to the publishing run, which is not a signature a client verifies (checked 2026-11-25).",
        "cran": "No verifiable per-release signature was found on cran.r-project.org/web/packages/policies.html (undated) or in the first 100,000 characters of the R Installation and Administration manual (R 4.6.2, 2026-10-29); the rest of that manual was not read (checked 2026-11-25).",
        "conan": "ConanCenter ships no package signatures; Conan's signing plugin is experimental and signs only where a user configures it (docs.conan.io, package signing).",
        "vcpkg": "No verifiable per-release signature was found on learn.microsoft.com/en-us/vcpkg/maintainers/registries (updated 2025-12-15) or /vcpkg/concepts/asset-caching (updated 2025-03-31): versions are git tree hashes and assets carry a SHA512, which are hashes, not signatures (checked 2026-11-25).",
        "julia": "No verifiable per-release signature was found on pkgdocs.julialang.org/dev/protocol/ or /dev/registries/ (built 2026-11-23): resources are content-addressed by hash, which is not a signature (checked 2026-11-25).",
        "hex": "Hex signs its registry index with one fixed key and publishes no per-release signature or attestation (hex.pm public keys page).",
        "opam": "The default opam-repository is unsigned; the signed-metadata scheme (conex) is a separate beta, not the default (discuss.ocaml.org).",
        "conda": "anaconda.org and conda-forge publish no attestations: conda-content-trust is out of support and Sigstore attestations (CEP 27) exist only on prefix.dev.",
        "nix": "A Nix dependency here is a pinned source revision (a flake input with its narHash): cache.nixos.org signs built store paths in its narinfo files, which a flake.lock does not name, so there is nothing to look up (nix manual, binary cache; checked 2026-11-25).",
        "swift": "Swift packages resolve from git repositories; no public default package registry publishes signatures (SE-0292 registries may sign, none is the default).",
    }
)
#: Where a dependency was found installed rather than declared: an image's packages.
INSTALLED_MARKERS: Final = frozenset({"installed-in-image"})
ECOSYSTEM_IDS: Final = frozenset(
    {
        "npm",
        "pypi",
        "cargo",
        "gomod",
        "maven",
        "gradle",
        "nuget",
        "composer",
        "rubygems",
        "cocoapods",
        "pub",
        "swift",
        "hex",
        "cran",
        "conan",
        "conda",
        "bazel",
        "actions",
        "terraform",
        "helm",
        "ansible",
        "nix",
        "vcpkg",
        "homebrew",
        "hackage",
        "julia",
        "opam",
        "image",
        "vscode",
    }
)
"""Every ecosystem Cordon reads, by the id `ecosystems/registry.py` gives it: what a policy may name.
Kept equal to the registry by `tests/unit/ecosystems/test_ecosystem_matrix.py`."""
OS_ECOSYSTEMS: Final = frozenset({"deb", "apk", "rpm", "alpm", "ebuild"})
"""A distribution's packages, as their purl types name them (`images/packages.py` OsPackage)."""
OS_ADVISORY_ECOSYSTEMS: Final = frozenset({"deb", "apk", "rpm"})
"""The ones a distribution advisory source covers: Arch and Gentoo publish none Cordon reads."""
NAMED_BY_FILE: Final = "file-name"
"""`resolved_from` of a jar with no Maven metadata, named after its file: inventory, not a
coordinate any registry knows."""
RUNTIME_ECOSYSTEM: Final = "runtime"
"""A language runtime installed from its own release (`pkg:generic/node@22.23.3`): inventoried,
with no advisory source of its own -- Go's is matched as `stdlib`."""

LICENCE_POLICY_RULES: Final = frozenset(
    {
        "POLICY.LICENSE.COPYLEFT.001",
        "POLICY.LICENSE.WEAK_COPYLEFT.001",
        "POLICY.LICENSE.NETWORK_COPYLEFT.001",
        "POLICY.LICENSE.DENIED.001",
        "POLICY.LICENSE.NOT_ALLOWED.001",
        "POLICY.LICENSE.UNKNOWN.001",
    }
)
INTEGRITY_MISMATCH_RULES: Final = frozenset(
    {
        # The lockfile's hash is not among those the registry publishes for that version.
        "SUSPECT.PROVENANCE.MISMATCH.001",
        "SUSPECT.LOCKFILE.INTEGRITY_CONFLICT.001",
        "SUSPECT.LOCKFILE.INTEGRITY_MALFORMED.001",
    }
)
PROVENANCE_INVALID_RULE: Final = "VULNERABLE.PROVENANCE.INVALID.001"
PROVENANCE_INVALID_RULES: Final = frozenset({PROVENANCE_INVALID_RULE})


class EcosystemFacts(Protocol):
    """What classifying a dependency asks of the ecosystems, without naming one: the port the
    ecosystems layer provides (`ecosystems.registry.RegistryFacts`), so the domain imports nothing
    above it."""

    def is_registry_host(self, ecosystem: str, url: str) -> bool:
        """Whether the URL is on one of that ecosystem's own registry hosts."""
        ...

    def lockfile_ecosystem(self, path: str) -> str | None:
        """Which ecosystem's lockfile the path is, if any."""
        ...


class EcosystemNaming(Protocol):
    """How an ecosystem names its packages: the namespace part of a name, a name that is the
    toolchain's own rather than a package's, and the separator of a coordinate name."""

    def namespace(self, ecosystem: str, name: str, alias: str | None = None) -> str | None:
        """The namespace part of a package's identity (`@scope`, a Maven group, a tap), if any."""
        ...

    def is_builtin(self, ecosystem: str, name: str) -> bool:
        """Whether the name is the toolchain's own, not a package (Go's `stdlib`)."""
        ...

    def coordinate_separator(self, ecosystem: str) -> str | None:
        """The separator of a coordinate name (Maven's `group:artifact`), if names have one."""
        ...


class EcosystemVersions(Protocol):
    """What an ecosystem's versions pin: a digest, a version re-published in place, a declared
    version an installer reads as its lowest admitted one."""

    def pinned_by_digest(self, ecosystem: str) -> bool:
        """Whether a dependency of this ecosystem is pinned by its digest (`integrity`), as an
        image is, rather than by its version."""
        ...

    def is_mutable_version(self, ecosystem: str, version: str) -> bool:
        """Whether the version is re-published in place (a Maven `-SNAPSHOT`)."""
        ...

    def admits_lowest(self, ecosystem: str, declared_spec: str) -> bool:
        """Whether the installer restores the lowest version a declared spec admits (NuGet's bare
        `Version="1.2.3"`)."""
        ...

    def is_held_version(self, ecosystem: str, version: str) -> bool:
        """Whether the version is the registry's own tombstone for a name it took over (npm's
        `0.0.1-security`), not a release anyone published."""
        ...


class EcosystemTraits(Protocol):
    """What an ecosystem's packages can carry: install scripts, scoped names, CI steps, and the
    ecosystems a lookalike of one of its names is looked for in."""

    def has_install_scripts(self, ecosystem: str) -> bool: ...
    def has_scoped_names(self, ecosystem: str) -> bool: ...
    def is_ci_step(self, ecosystem: str, name: str) -> bool: ...
    def squat_comparisons(self, ecosystem: str) -> tuple[str, ...]: ...
    def vulnerabilities_by_contents(self, ecosystem: str) -> bool: ...
    def manifest_runs_at_build(self, ecosystem: str) -> bool: ...
    def name_carries_registry(self, ecosystem: str) -> bool: ...


@dataclass(frozen=True, slots=True)
class InstallTool:
    """One package tool's install command, as a package check reads it from a shell command."""

    names: frozenset[str]
    """The executable's names."""
    reader: str
    """How its arguments are read: `generic`, `npm`, `npx`, `python`, `composer`, `dotnet` or
    `unchecked` (recognised, but not checked by name)."""
    subcommands: frozenset[str] = frozenset()
    """The first words that install; empty where the reader knows the tool's own."""
    runners: frozenset[str] = frozenset()
    """Subcommands that fetch and run one package once (`pnpm dlx`)."""
    version_flags: frozenset[str] = frozenset()
    """Flags whose value is the version (`--vers 1.0`)."""
    at_version: bool = False
    """`name@version` names the version."""
    version_queries: frozenset[str] = frozenset()
    """Words in the version's place that ask for one instead (`@latest`): no version."""
    single: bool = False
    """One package per command."""
    any_case: bool = False
    """The subcommand is matched in any case."""
    note: str = ""
    """What an `unchecked` tool's install is told."""
    valued: frozenset[str] = frozenset()
    """Flags that take their value as the next word: the value is not a package."""
    registry_flags: tuple[tuple[str, str], ...] = ()
    """Flags that change where the code comes from, each with the kind of change it makes (`registry`, `index`, `extra`, `trusted`, `links`, `source`)."""


class EcosystemProjects(Protocol):
    """The projects a package check writes for an ecosystem, and the tools whose install commands
    name its packages."""

    def pinned_project(
        self, ecosystem: str, pins: Sequence[tuple[str, str]]
    ) -> dict[str, str] | None:
        """A project pinning these releases, as the ecosystem's lockfile: `{path: content}`."""
        ...

    def loose_project(self, ecosystem: str, names: Sequence[str]) -> dict[str, str] | None:
        """A project naming these packages with no version; raises ValueError where the ecosystem
        records none without one."""
        ...

    def install_tool(self, ecosystem: str) -> Sequence[InstallTool]: ...


class EcosystemVersionSyntax(Protocol):
    """How an ecosystem writes a version."""

    def normalised_version(self, ecosystem: str, version: str) -> str:
        """A version as given, in the form the ecosystem's records keep (Go keeps its `v`)."""
        ...


class EcosystemReleaseIdentity(Protocol):
    """Which release a published archive of the ecosystem is, read from the manifest it ships."""

    def identity_in_metadata(self, ecosystem: str) -> bool: ...

    def release_manifest(self, ecosystem: str) -> re.Pattern[str] | None: ...

    def release_identity(
        self, ecosystem: str, path: str, text: str, found: re.Match[str]
    ) -> tuple[str, str] | None: ...


class EcosystemArchiveTraits(Protocol):
    """What a published archive of the ecosystem runs at install."""

    def compiled_is_inert(self, ecosystem: str) -> bool: ...

    def install_manifests(self, ecosystem: str) -> frozenset[str]: ...

    def foreign_install_manifests(self, ecosystem: str) -> frozenset[str]:
        """Every other ecosystem's install manifests: author-time files in this one's archive."""
        ...


class EcosystemResolution(Protocol):
    """How the ecosystem's dependency graph is read: a checksum file that completes it, ranges
    written in brackets, the fixed place of a published archive's manifest."""

    def completes_from_checksums(self, ecosystem: str) -> bool: ...

    def bracket_ranges(self, ecosystem: str) -> bool: ...

    def archive_manifest(self, ecosystem: str) -> str | None: ...


class EcosystemPackageEntries(Protocol):
    """What of a published archive runs when it is used rather than installed, and where its
    manifest says its source lives."""

    def library_entries(
        self,
        ecosystem: str,
        members: Mapping[str, str],
        manifest: Mapping[str, Any],
        with_bin: bool,
    ) -> set[str]: ...

    def published_repository(self, ecosystem: str, manifest: Mapping[str, Any]) -> str: ...


class EcosystemPublishedCode(Protocol):
    """What a published package of the ecosystem runs: its built output, and its hooks' language."""

    def ships_built_code(self, ecosystem: str) -> bool:
        """Whether a published archive's `dist/` and bundles are the code that runs, not build
        output beside it (npm)."""
        ...

    def hooks_run_javascript(self, ecosystem: str) -> bool:
        """Whether its install hooks and entry points run JavaScript (npm)."""
        ...


class InstalledEcosystemFacts(
    EcosystemFacts,
    EcosystemNaming,
    EcosystemVersions,
    EcosystemTraits,
    EcosystemProjects,
    EcosystemVersionSyntax,
    EcosystemReleaseIdentity,
    EcosystemArchiveTraits,
    EcosystemResolution,
    EcosystemPackageEntries,
    EcosystemPublishedCode,
    Protocol,
):
    """The installed facts object as the provider holds it; each reader asks for the one port it
    uses (`naming`, `versions`, `traits`)."""


class EcosystemFactsProvider:
    """The installed `EcosystemFacts`: the built-in one, registered through an entry point as the
    built-in detectors are."""

    GROUP: Final = "cordon_scanner.ecosystem_facts"

    @staticmethod
    @functools.cache
    def facts() -> InstalledEcosystemFacts:
        found = [e for e in entry_points(group=EcosystemFactsProvider.GROUP) if e.name == "builtin"]
        if not found:
            raise RuntimeError(
                f"no {EcosystemFactsProvider.GROUP} entry point named builtin: reinstall cordon-scanner"
            )
        facts: InstalledEcosystemFacts = found[0].load()()
        return facts

    @staticmethod
    def naming() -> EcosystemNaming:
        return EcosystemFactsProvider.facts()

    @staticmethod
    def versions() -> EcosystemVersions:
        return EcosystemFactsProvider.facts()

    @staticmethod
    def traits() -> EcosystemTraits:
        return EcosystemFactsProvider.facts()

    @staticmethod
    def published() -> EcosystemPublishedCode:
        return EcosystemFactsProvider.facts()


class HookKinds:
    """What a manifest's hook is, where the answer is the ecosystem's (`EcosystemTraits`)."""

    @staticmethod
    def action_step(hook: Hook) -> bool:
        """A published GitHub action's composite step: CI code on its consumers' runners, read in
        CI context and never as an install hook or a lifecycle script (review 98)."""
        return bool(hook.ecosystem) and EcosystemFactsProvider.traits().is_ci_step(
            str(hook.ecosystem), hook.name
        )


class DependencyIdentity:
    """The namespace part of a package's identity, where its ecosystem has one."""

    @staticmethod
    def namespace(ecosystem: str, name: str) -> str | None:
        """Each ecosystem declares its own (`EcosystemNaming.namespace`)."""
        return EcosystemFactsProvider.naming().namespace(ecosystem, name)


class DependencySource:
    """Where a dependency comes from: `(source_type, source_url)`.

    `source_type` is one of `registry`, `git`, `path`, `archive`, `url`, `vendored`, `installed`.
    The URL is the one the lockfile or manifest records with any credentials removed: userinfo
    (`https://user:token@host`) and the whole query string, where tokens are passed.
    """

    @staticmethod
    def sanitise(url: str | None) -> str | None:
        if not url:
            return None
        cleaned = _USERINFO.sub("", url.strip())
        if "?" in cleaned:
            base, _, rest = cleaned.partition("?")
            fragment = rest.partition("#")[2]
            cleaned = base + (f"#{fragment}" if fragment else "")
        return cleaned or None

    @staticmethod
    def classify(dependency: Dependency) -> tuple[str, str | None]:
        if dependency.integrity in INSTALLED_MARKERS or dependency.ecosystem in OS_ECOSYSTEMS:
            return "installed", None
        if dependency.local:
            return "path", None
        if dependency.resolved_from and dependency.resolved_from.startswith("vendored:"):
            return "vendored", dependency.resolved_from[len("vendored:") :]
        reference = (dependency.resolved_from or "").strip()
        declared = (dependency.declared_spec or "").strip()
        for candidate in (reference, declared):
            kind = DependencySource._kind(dependency.ecosystem, candidate)
            if kind is not None:
                if candidate.lower().startswith("registry:"):
                    return kind, candidate
                return kind, DependencySource.sanitise(candidate) if kind != "path" else candidate
        return "registry", DependencySource.sanitise(reference) if "://" in reference else None

    @staticmethod
    def _kind(ecosystem: str, value: str) -> str | None:
        lowered = value.lower()
        if not lowered:
            return None
        if lowered.startswith("registry:"):
            return "registry"  # a named registry the project configures (Cargo, Composer, NuGet)
        if lowered.startswith(GIT_PREFIXES) or re.search(r"\.git(?:[#@/]|$)", lowered):
            return "git"
        if lowered.startswith(PATH_PREFIXES):
            return "path"
        if lowered.startswith(("http://", "https://", "oci://")):
            if EcosystemFactsProvider.facts().is_registry_host(ecosystem, value):
                return "registry"
            path = lowered.partition("?")[0].partition("#")[0]
            # A code host's snapshot of a repository at a ref is that repository, not an
            # arbitrary download: `codeload.github.com/<owner>/<repo>/tar.gz/<commit>`,
            # `github.com/<owner>/<repo>/archive/<ref>.tar.gz`, GitLab's `/-/archive/`.
            if re.match(
                r"https?://codeload\.github\.com/[^/]+/[^/]+/(?:tar\.gz|zip|legacy\.tar\.gz)/", path
            ):
                return "git"
            if (
                re.match(r"https?://(?:www\.)?github\.com/[^/]+/[^/]+/archive/", path)
                or "/-/archive/" in path
            ):
                return "git"
            if path.endswith(ARCHIVE_SUFFIXES):
                return "archive"
            if re.match(
                r"https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+/?$",
                path,
            ):
                return "git"
            return "url"
        return None


class GitReference:
    """The ref a git source names: `URL@ref`, `URL#ref` (npm, Cargo), never a pip fragment."""

    TAG: Final = re.compile(r"v?\d{1,9}(?:\.\d{1,9}){1,6}(?:[-+][0-9A-Za-z.\-]{1,64})?")

    @staticmethod
    def ref(spec: str) -> str | None:
        text = spec.strip().removeprefix("git+")
        text, _, fragment = text.partition("#")
        if fragment and "=" not in fragment:
            return fragment or None
        body = text.split("://", 1)[1] if "://" in text else text
        before, at, after = body.rpartition("@")
        # The `@` of a ref follows the repository path; the one in `git@host:` is the user's.
        if at and "/" in before and after:
            return after
        return None


class DependencyResolution:
    """Whether a dependency's version is decided, and why: `(status, reason)`.

    `resolved`: an exact version from a lockfile, an exact pin, or an immutable commit.
    `partially_resolved`: a version is known but what installs can still move (a git branch or
    tag, which a push re-points). `unresolved`: a range, or nothing, with nothing to resolve it.
    """

    @staticmethod
    def by_lockfile(dependency: Dependency) -> bool:
        """Whether `declared_in` is a lockfile (it may also be the manifest: a pinned
        `requirements.txt` is both)."""
        if not dependency.declared_in:
            return False
        if dependency.declared_in != dependency.manifest_path:
            return True
        return (
            EcosystemFactsProvider.facts().lockfile_ecosystem(dependency.declared_in) is not None
            and dependency.version is not None
        )

    @staticmethod
    def status(dependency: Dependency) -> tuple[str, str]:
        if dependency.local:
            return "resolved", "the project's own code, read as source"
        if dependency.scope is Scope.PLATFORM:
            return (
                "unresolved",
                "a platform requirement, met by the environment rather than resolved",
            )
        if dependency.resolved_by and dependency.version:
            return "resolved", f"pinned by {dependency.resolved_by}"
        source, _ = DependencySource.classify(dependency)
        if source == "installed":
            return "resolved", "the version installed in the scanned image"
        if dependency.resolution_note and not dependency.version:
            return "unresolved", dependency.resolution_note
        reference = " ".join(
            filter(None, (dependency.resolved_from, dependency.declared_spec, dependency.version))
        )
        if source == "git":
            if _COMMIT.search(reference.lower()):
                return "resolved", "pinned to a commit"
            ref = GitReference.ref(dependency.resolved_from or dependency.declared_spec or "")
            if ref and GitReference.TAG.fullmatch(ref):
                return "partially_resolved", f"the tag {ref!r}, which can be re-pointed"
            if dependency.version:
                return "partially_resolved", "a git branch or tag, which can be re-pointed"
            if ref:
                return "unresolved", f"the branch or tag {ref!r}: a push can move either"
            if dependency.resolution_note:
                return "unresolved", dependency.resolution_note
            return "unresolved", "a git dependency with no recorded commit"
        if source == "vendored":
            return "resolved", "vendored into the repository at this version"
        versions = EcosystemFactsProvider.versions()
        if versions.pinned_by_digest(dependency.ecosystem):
            # A digest names exactly one image; a tag names whichever image was pushed under it last.
            if dependency.integrity:
                # An archive a Dockerfile ADDs is pinned by the checksum BuildKit verifies.
                return "resolved", "pinned by its checksum" if source in (
                    "archive",
                    "url",
                ) else "pinned by its digest"
            if dependency.version == "latest":
                return "partially_resolved", "the latest tag: whatever image was pushed last"
            if dependency.version:
                return (
                    "partially_resolved",
                    "a tag, which the registry can re-point to another image",
                )
            return "unresolved", "no tag or digest"
        if dependency.version and versions.is_mutable_version(
            dependency.ecosystem, dependency.version
        ):
            # A SNAPSHOT is re-published in place: the same version names whatever was deployed last.
            return "partially_resolved", "a SNAPSHOT version, which is re-published in place"
        if dependency.version:
            if dependency.declared_in and EcosystemFactsProvider.facts().lockfile_ecosystem(
                dependency.declared_in
            ):
                return "resolved", "resolved by the lockfile"
            declared = (dependency.declared_spec or "").strip()
            if versions.admits_lowest(dependency.ecosystem, declared):
                # `Version="1.2.3"` means at least 1.2.3, and NuGet restores the lowest version a
                # direct reference admits (`EcosystemVersions.admits_lowest`).
                return "resolved", "NuGet restores the lowest version the reference admits"
            return "resolved", "an exact pin in the manifest"
        if source in ("archive", "url"):
            return "unresolved", "a download URL with no recorded version"
        spec = (dependency.declared_spec or "").strip()
        if spec:
            return "unresolved", f"the range {spec!r} has no lockfile to resolve it"
        return "unresolved", "no version constraint and no lockfile"


class CheckLog:
    """Positive check results, written by detectors as they run: `(purl, check) -> status`.

    Findings record what went wrong. A registry hash that matched or a provenance bundle that
    verified produces no finding, so without this the record could only ever say `recorded`.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._results: dict[tuple[str, str], str] = {}

    def record(self, purl: str, check: str, status: str) -> None:
        with self._lock:
            self._results[(purl, check)] = status

    def get(self, purl: str, check: str) -> str | None:
        with self._lock:
            return self._results.get((purl, check))

    def __len__(self) -> int:
        return len(self._results)

    # A context can cross into a worker process; the lock cannot, and is recreated there.
    def __getstate__(self) -> dict[tuple[str, str], str]:
        with self._lock:
            return dict(self._results)

    def __setstate__(self, state: dict[tuple[str, str], str]) -> None:
        self._lock = threading.Lock()
        self._results = dict(state)


__all__ = [
    "ECOSYSTEM_IDS",
    "PROVENANCE_ECOSYSTEMS",
    "PROVENANCE_NOT_PUBLISHED",
    "CheckLog",
    "DependencyIdentity",
    "DependencyResolution",
    "DependencySource",
    "EcosystemFacts",
    "EcosystemFactsProvider",
    "HookKinds",
]
