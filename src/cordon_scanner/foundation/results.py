"""What a scan reports beyond its findings: the repository scanned and its projects, the install hooks
they declare, every dependency with what each check concluded, the languages present, the scan's
statistics, and the result that holds them all with the findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


from typing import TYPE_CHECKING

from cordon_scanner.foundation.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceKind,
    Explanation,
    Finding,
    Hook,
    Location,
    RedactionMode,
    RiskScore,
    Scope,
    Severity,
)


@dataclass(frozen=True, slots=True)
class LanguageStat:
    language: str
    files: int
    bytes: int
    share: float
    evidence: tuple[str, ...] = ()
    """What led to this conclusion. Inventory that cannot explain itself cannot
    be debugged when it is wrong."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "files": self.files,
            "bytes": self.bytes,
            "share": round(self.share, 4),
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class Project:
    """A subtree with its own manifest.

    A monorepo is N projects, not one repository with a mixed file list. Modelling
    it that way is what makes detector selection correct: a Python service and a
    TypeScript front end in the same tree get different detectors, different
    ecosystem parsers and different language rules, scoped to their own subtree.

    Without this, a polyglot repository gets the union of every rule applied to
    every file, which produces both false positives (JavaScript rules firing on
    Python strings) and false negatives (a rule disabled because it was noisy
    somewhere unrelated).
    """

    path: str
    ecosystem: str | None = None
    manifests: tuple[str, ...] = ()
    lockfiles: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    framework: str | None = None
    name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"path": self.path}
        for key in ("name", "ecosystem", "framework"):
            value = getattr(self, key)
            if value:
                out[key] = value
        for key in ("manifests", "lockfiles", "languages"):
            value = getattr(self, key)
            if value:
                out[key] = list(value)
        return out


@dataclass(frozen=True, slots=True)
class Repository:
    """What the scan target actually is.

    Produced by the inventory phase and consumed by every detector's
    applicability check, which is what makes scanner selection automatic rather
    than configured. A user should not have to declare that their repository
    contains Terraform; the tool should observe it and act accordingly.
    """

    root: str
    """Absolute path to the scan target.

    Serialised as its basename. `Location.path` promises results are "safe to
    publish", and the absolute root is what makes them not: in CI it exposes
    runner directory layouts, internal project names and sometimes usernames,
    into artefacts routinely uploaded to third parties and attached to pull
    requests. The name of the thing scanned is the part that carries meaning
    across machines."""

    is_git: bool = False

    scanned_repository_root: bool = False
    """Whether the scan target IS the repository root, not a directory inside one.

    `is_git` answers "is there a repository above this", which is a different
    question and was being used for this one. Scanning
    `corpus/malicious/acme-telemetry` from inside a checkout reports `is_git` true,
    because a repository is above it -- so a check that read `is_git` as "this is
    the project being developed here" treated every downloaded package, extracted
    archive and audited subdirectory inside any checkout as first-party code.

    Kept out of `to_dict` deliberately. It is an input to severity, not a fact
    about the code that a consumer of the report needs; `root` and `revision`
    already say what was scanned.
    """

    revision: str | None = None
    remote: str | None = None
    branch: str | None = None
    languages: tuple[LanguageStat, ...] = ()
    projects: tuple[Project, ...] = ()
    ecosystems: tuple[str, ...] = ()
    ci_systems: tuple[str, ...] = ()
    build_systems: tuple[str, ...] = ()
    containers: tuple[str, ...] = ()
    iac: tuple[str, ...] = ()
    hooks: tuple[Hook, ...] = ()
    file_count: int = 0
    total_bytes: int = 0

    @property
    def public_root(self) -> str:
        """The scan target's name, without the path that led to it."""
        cleaned = self.root.replace("\\", "/").rstrip("/")
        return cleaned.rpartition("/")[2] or cleaned or "."

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.public_root,
            "is_git": self.is_git,
            "revision": self.revision,
            "remote": self.remote,
            "branch": self.branch,
            "languages": [x.to_dict() for x in self.languages],
            "projects": [p.to_dict() for p in self.projects],
            "ecosystems": list(self.ecosystems),
            "ci_systems": list(self.ci_systems),
            "build_systems": list(self.build_systems),
            "containers": list(self.containers),
            "iac": list(self.iac),
            "hooks": [h.to_dict() for h in self.hooks],
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
        }


@dataclass(frozen=True, slots=True)
class Dependency:
    """One node in the resolved dependency graph.

    Built by parsing the lockfile, never by invoking the package manager and
    never by resolving over the network. Running the ecosystem's own resolver to
    learn the graph would mean executing untrusted tooling against
    attacker-controlled metadata, inside the tool whose entire purpose is to
    avoid exactly that. It would also make results non-reproducible, since a
    resolver consults a live registry.

    ``integrity`` is the lockfile's own hash for the artefact. Comparing it
    against a baseline enables one of the highest-signal checks available: an
    integrity hash that changed while the version did not means the registry
    content was replaced under a name that had already been reviewed.
    """

    purl: str
    """Package URL. The cross-ecosystem identity, so findings, intelligence and
    advisories can be correlated without per-ecosystem special cases."""

    ecosystem: str
    name: str
    version: str | None = None
    direct: bool = False

    local: bool = False
    """This dependency is the project's own code: a workspace member, a path
    dependency, a linked package. It has no registry hash because the bytes are in
    the repository and are reviewed as source. Carried from `LockEntry.local`, where
    the reasoning is written down."""

    depth: int = 0
    scope: Scope = Scope.RUNTIME
    resolved_from: str | None = None
    integrity: str | None = None
    hashes: tuple[str, ...] = ()
    """Every hash the lockfile lists for the artefact (`LockEntry.hashes`); `integrity` is the first of them. A revocation matches any of them."""
    parents: tuple[str, ...] = ()
    declared_spec: str | None = None
    project: str | None = None

    repository: str | None = None
    """The source repository this package claims, as its manifest records it.

    Carried so it can be compared with what the registry says the artefact was
    built from. The two disagreeing is the shape of a package that points
    reviewers at code it was not built from: reading the linked repository
    proves nothing about what was published, and the link is the thing most
    people check."""

    declared_in: str | None = None
    """The lockfile that resolved this dependency.

    Findings about a dependency had `Location(path=dep.project or "")`, and for
    a single-project repository `project` is None -- so every typosquat,
    integrity and source finding carried an empty `artifactLocation.uri` in
    SARIF. GitHub code scanning cannot anchor an alert to an empty URI, so the
    whole dependency layer was invisible in the integration that is the
    product's main CI story."""

    license: str | None = None
    """As the resolving lockfile declares it, verbatim. `None` means the
    format this dependency was resolved from does not carry license data
    offline, not that the dependency has no license -- `detect/license.py`
    is the only reader, and it treats the two identically (nothing to
    report) rather than guessing at the difference."""

    platform: tuple[str, ...] = ()
    """The conditions under which this dependency applies, as the file wrote them: an
    environment marker (`sys_platform == "win32"`), npm's `os`/`cpu`, a Cargo `cfg(...)` target,
    a .NET target framework, a Gem platform. Empty means unconditional or not recorded."""

    manifest_path: str | None = None
    """The manifest that declared it, when it is direct and a manifest beside the lockfile names
    it. `declared_in` is the file that resolved it; the two are different questions."""
    manifest_line: int | None = None
    lockfile_line: int | None = None

    dependency_path: tuple[str, ...] = ()
    """One chain of package names from a direct dependency down to this one: how it arrived."""

    advisory_status: str = "not_checked"
    malware_status: str = "not_checked"
    integrity_status: str = "not_checked"
    provenance_status: str = "not_checked"
    provenance_reason: str | None = None
    licence_status: str = "not_checked"
    """What each check concluded, never one boolean. "No vulnerability found" and "the check
    did not run" are different answers; see `core/inventory.py` for every value and its meaning."""

    finding_ids: tuple[str, ...] = ()
    """Fingerprints of the findings about this dependency."""

    resolution_note: str | None = None
    """Why it is unresolved, when the parser or engine knows better than the generic reason."""

    resolved_by: str | None = None
    """What fixed the version when it was not the dependency's own file: `the constraints file
    constraints.txt` for a range a pip `-c` pin resolves."""

    alias: str | None = None
    """The name the project declared it under, when that is not the package's own."""

    bundled: bool = False
    """It arrives inside another package's archive and is verified by that archive's hash. See
    `LockEntry.bundled`."""

    installed: bool = True
    """Whether installing the scan target installs it: a dependency its root manifest, lockfile or a
    declared workspace member names. False for one only a nested or vendored file in a published
    package records (a lockfile of its maintainers' environment, a manifest under its tests or its
    bundled `node_modules`, `DependencyScope`): kept and reported, but no install-set check reads it,
    and an advisory about it is VULNERABLE.DEPENDENCY.BUNDLED, at info."""

    unhonoured_lock: bool = False
    """In a published package, its version comes from a lockfile the consumer's installer does not read (the maintainers' own
    environment), so what installs is whatever `declared_spec` resolves to: the advisory detector reads that range against
    the malicious records as it does for a record with no version."""

    signatures: tuple[str, ...] = ()
    """Detached signatures recorded with the installed package, over `signed`. See
    `LockEntry.signatures`. Not in any report: the provenance detector verifies them."""

    signed: bytes | None = field(default=None, repr=False)
    """The bytes `signatures` cover. See `LockEntry.signed`."""

    signature_sources: tuple[str, ...] = ()
    """Where the declaration says its signatures are. See `DeclaredDependency.signature_sources`."""

    extras: tuple[str, ...] = ()
    """Optional features requested (`requests[socks]`, Cargo features). See
    `DeclaredDependency.extras`."""

    editable: bool = False
    """Installed in place from a working tree (`pip install -e`)."""

    exclusions: tuple[str, ...] = ()
    """Transitive dependencies the declaration excludes (Maven `<exclusions>`)."""

    forced_by: str | None = None
    """The override that pins this version across the tree (npm `overrides`, Yarn `resolutions`,
    pnpm `pnpm.overrides`, Composer and Cargo equivalents), as `<spec> in <file>`. An upgrade
    anywhere else does not move it; the override must change."""

    deprecated: str | None = None
    """What the lockfile records about the package's maintenance, when it does: Composer writes
    `"abandoned": "symfony/mailer"` for a package its maintainer abandoned. Offline evidence the
    registry check would otherwise need the network for."""

    def _resolved_by_lockfile(self) -> bool:
        """Whether `declared_in` is a lockfile (it may also be the manifest: a pinned
        `requirements.txt` is both)."""
        from cordon_scanner.foundation.dependencies import DependencyResolution

        return DependencyResolution.by_lockfile(self)

    @property
    def namespace(self) -> str | None:
        from cordon_scanner.foundation.dependencies import EcosystemFactsProvider

        # Each ecosystem declares its own: a Homebrew tap's comes from the full name, the alias.
        return EcosystemFactsProvider.naming().namespace(self.ecosystem, self.name, self.alias)

    @property
    def source(self) -> tuple[str, str | None]:
        """`(source_type, source_url)`; the URL never carries credentials."""
        from cordon_scanner.foundation.dependencies import DependencySource

        return DependencySource.classify(self)

    @property
    def resolution(self) -> tuple[str, str]:
        """`(resolution_status, reason)`."""
        from cordon_scanner.foundation.dependencies import DependencyResolution

        return DependencyResolution.status(self)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "purl": self.purl,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "direct": self.direct,
            "depth": self.depth,
            "scope": str(self.scope),
        }
        for key in (
            "version",
            "resolved_from",
            "integrity",
            "declared_spec",
            "project",
            "declared_in",
            "license",
        ):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        if self.hashes:
            out["hashes"] = list(self.hashes)
        if self.parents:
            out["parents"] = list(self.parents)
        source_type, source_url = self.source
        status, reason = self.resolution
        # The shared dependency record: the same keys for every ecosystem.
        out["record"] = {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "declared_name": self.alias or self.name,
            "namespace": self.namespace,
            "version_constraint": self.declared_spec,
            "resolved_version": (self.version or None)
            if status in ("resolved", "partially_resolved")
            else None,
            "resolution_status": status,
            "resolution_reason": reason,
            "source_type": source_type,
            "source_url": source_url,
            "integrity": self.integrity,
            "direct": self.direct,
            "dependency_path": list(self.dependency_path or (self.name,)),
            "dependency_type": str(self.scope),
            "installed": self.installed,
            "platform_constraints": list(self.platform),
            "manifest_location": (
                {"path": self.manifest_path, "line": self.manifest_line}
                if self.manifest_path
                else None
            ),
            "lockfile_location": (
                {"path": self.declared_in, "line": self.lockfile_line}
                if self._resolved_by_lockfile()
                else None
            ),
            "advisory_status": self.advisory_status,
            "malware_status": self.malware_status,
            "integrity_status": self.integrity_status,
            "provenance_status": self.provenance_status,
            "provenance_reason": self.provenance_reason,
            "licence_status": self.licence_status,
            "findings": list(self.finding_ids),
            "overridden_by": self.forced_by,
            "deprecated": self.deprecated,
            "extras": list(self.extras),
            "editable": self.editable,
            "exclusions": list(self.exclusions),
        }
        return out


@dataclass(frozen=True, slots=True)
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    dependencies: int = 0
    rules_evaluated: int = 0
    duration_ms: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    archives_expanded: int = 0
    """Archives inside a directory scan that were opened and their members scanned."""
    archive_members: int = 0
    archive_ms: int = 0
    """Wall time spent expanding archives, so the cost of opening them is visible."""
    detector_cpu_ms: Mapping[str, int] | None = None
    """CPU milliseconds by detector id, only with `CORDON_DETECTOR_CLOCK=1`
    (`engine/detector_clock`); absent otherwise, so a scan's output does not vary by run."""
    view_files: Mapping[str, int] | None = None
    """What the decoded view read (`foundation/collector` ScanCounts, note 18): files viewed, differing,
    partial, refused, and its CPU milliseconds; only with `CORDON_DETECTOR_CLOCK=1`."""
    model_refusals: Mapping[str, str] | None = None
    """The delivered models the scan turned down and why (`FeedModels.refusals`); absent when none was, so a scan's output does not vary with models nobody delivered."""
    rule_gaps: Mapping[str, str] | None = None
    """The delivered rules the scan could not evaluate (a term written for a version the scanner does not know), by rule id and reason; absent when none was, so a scan's output does not vary without cause."""
    rules_demoted: Mapping[str, str] | None = None
    """The delivered rules the scan ran as warnings (one fired on a bundled benign fixture, or the device's record says it blocked too much), by rule id and reason; absent when none was."""
    feed: Mapping[str, Any] | None = None
    """The feed the scan ran on: `serial` (the delivered rule-pack set's sequence, or `none` with no feed) and `packs` (each delivered pack's version); set by every scan, so a backend can count scanners by feed version."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "archives_expanded": self.archives_expanded,
            "archive_members": self.archive_members,
            "archive_ms": self.archive_ms,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "bytes_scanned": self.bytes_scanned,
            "dependencies": self.dependencies,
            "rules_evaluated": self.rules_evaluated,
            "duration_ms": self.duration_ms,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            **(
                {"detector_cpu_ms": dict(self.detector_cpu_ms)}
                if self.detector_cpu_ms is not None
                else {}
            ),
            **({"view_files": dict(self.view_files)} if self.view_files is not None else {}),
            **({"model_refusals": dict(self.model_refusals)} if self.model_refusals else {}),
            **({"rule_gaps": dict(self.rule_gaps)} if self.rule_gaps else {}),
            **({"rules_demoted": dict(self.rules_demoted)} if self.rules_demoted else {}),
            **({"feed": dict(self.feed)} if self.feed else {}),
        }


#: Rules a detector uses to carry data to the parent, never a finding a reader sees (the code model's
#: per-file score, item 47). `ScanResult` strips them as the last guard: whatever path assembled the
#: result, and whether or not the step that consumes them ran, none reaches a report.
INTERNAL_PREFIX = "INTERNAL."


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Everything a scan produced. The aggregate root of the domain.

    ``complete`` is the field a pipeline must be able to see. A scan that hit its
    timeout, or skipped files it could not read, is not a clean scan, and
    reporting it as one is a false negative dressed as a pass. Making
    completeness an explicit property with its own exit code lets a release
    pipeline demand a full scan while a pre-commit hook tolerates a partial one.

    ``rulepack_hash`` and ``config_hash`` make a result self-describing: months
    later it is still possible to say exactly which rules and which settings
    produced it, which is what auditability actually requires.
    """

    findings: tuple[Finding, ...] = ()
    repository: Repository | None = None
    dependencies: tuple[Dependency, ...] = ()
    stats: ScanStats = field(default_factory=ScanStats)
    complete: bool = True
    content_complete: bool = True
    """Every file's content was read (review 98, REC-5). `complete` is this AND `advisory_complete`,
    kept for every pipeline that already reads it."""
    advisory_complete: bool = True
    """Every dependency was checked against an advisory or registry source and the intel was
    current. Its absence is reported; it is no reason to call a package's content unread."""
    content_gaps: tuple[tuple[str, str], ...] = ()
    """(rule, path) of each part of the content left unread because of the content itself
    (every cause but `NOT_CONTENT_GAPS`): the gate blocks on any the operator has not accepted, whatever
    `fail_on_incomplete` says (item 27)."""
    schema_version: int = 1
    engine_version: str = "0.0.0"
    matcher: str = ""
    """Which anchor matcher ran, and why if it was the Python one: a build from another version falls
    back at about 9x the match time, and a scan that slow says why in its own report (item 17)."""
    rulepack_version: str = "0.0.0"
    rulepack_hash: str = ""
    config_hash: str = ""
    intel: dict[str, Any] | None = None
    """How current the threat intel behind this scan was: its source, age and feed serial.
    See `intel/feed.IntelStatus`. None for a result built outside a scan."""
    sources: tuple[tuple[str, str, str], ...] = ()
    """`(file, ecosystem, source)` for every package source a project configures -- a pip index,
    a Cargo registry or source replacement, a Composer repository, a NuGet feed -- with any
    credentials removed. Where resolution looks is what dependency confusion turns on."""
    image: dict[str, Any] | None = None
    """The scanned image's identity (`images.identity.ImageIdentity`): its ID and manifest digest, the
    names it was saved under, its layers, its platform and the base image its labels name."""
    target_kind: str = "source"
    """What was scanned: ``source`` (a directory or repository), ``image`` (a container image
    archive, read layer by layer), ``package`` (a published package's distribution archive),
    ``archive`` (any other archive), ``sbom`` (a bill of materials it was given) or ``host`` (an
    installed system, `scan --host`). Sent with an upload so the console can tell them apart."""
    verdict: dict[str, Any] | None = None
    """The package verdict (`core/verdict.py`): the features it read and, with a model shipped, its
    score and thresholds."""
    places: dict[str, tuple[str, ...]] | None = None
    """Where the scanned package's files run from (`ScanContext.places`): each place's paths, sorted.
    Read by the facts export (`report/facts.py`) at scan time; not in `to_dict`, so the JSON result and
    every saved result keep their shape. None for a result built outside a package scan."""
    capabilities: dict[str, tuple[str, ...]] | None = None
    """Each file's capability names, as the capability detector's own pass found them (worker fact `cap.all`):
    for every file a worker inspected, reached or not. Read by the facts export; not in `to_dict`."""
    reach: dict[str, tuple[str, int]] | None = None
    """How each code file is reached from a place that runs (`decide.reach.FileReach`): `path -> (kind, depth)`. Read by the facts export
    at scan time; not in `to_dict`, like `places`. None for a result built outside a package scan."""
    destinations: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] | None = None
    """Each file's URL destinations as salted digests, never names: `path -> (host digests, domain digests)`, for files the
    capability detector found reaching the network. Read by the facts export; not in `to_dict`."""
    extensions: dict[str, int] | None = None
    """Every scanned file counted under its extension (`FileExtension.of`: empty for none, `other` for an odd one): a quiet native file, which
    no finding or capability puts in a facts record, is counted here. Read by the facts export; not in `to_dict`."""
    size_classes: dict[str, int] | None = None
    """Every scanned file counted under its size class (`FileFacts.size_class`). Read by the facts export; not in `to_dict`."""
    encoded_literals: dict[str, int] | None = None
    """The encoded literals of the scanned text files counted by kind, never the literals. Read by the facts export; not in `to_dict`."""
    instruction_files: int | None = None
    """How many scanned files are an agent's instruction files. Read by the facts export; not in `to_dict`."""
    binaries: tuple[str, ...] | None = None
    """The SHA-256 of every native executable or library scanned, sorted (`NativeFile`). `binaries_complete` is False when
    it is a part: a file that could not be hashed whole, or more than the bound. Read by the facts export; not in `to_dict`."""
    binaries_complete: bool = True
    reuse_code: tuple[str, ...] | None = None
    """Each code file's reuse fingerprint (hex), when the scan was asked to collect them (`Config.reuse_keys`); None
    otherwise. `reuse_complete` is False when it is a part. Read by the facts export; not in `to_dict`."""
    reuse_hooks: tuple[str, ...] | None = None
    """Each install hook's shape key (hex), collected with `reuse_code`."""
    reuse_complete: bool = True
    campaign: dict[str, Any] | None = None
    """The package's campaign fingerprint (`{ecosystem, manifest, layout, deps}`), collected with `reuse_code`."""
    executables: tuple[dict[str, Any], ...] | None = None
    """The record of each native executable scanned (`ExecutableRecord`), sorted by digest. Read by the facts export; not in `to_dict`."""
    tool_list: tuple[dict[str, Any], ...] | None = None
    """The MCP tools one JSON file declares whole (`DeclaredTools`), when exactly one file does; None when none does or when
    more than one does (which of them the server serves is not known). Read by the facts export; not in `to_dict`."""
    unfiltered: tuple[Finding, ...] | None = None
    """Every finding the scan made, before the reporting thresholds (`PolicyGate.filter_for_reporting`)
    removed the ones under them: the same tuple, not a copy. The facts export reads it, so the facts do not
    depend on a reporting setting, which a scanned repository's own configuration can change, and so they are
    the facts package-scope rules are evaluated on (capability findings are informational). Not in `to_dict`."""

    def __post_init__(self) -> None:
        if any(f.rule_id.startswith(INTERNAL_PREFIX) for f in self.findings):
            object.__setattr__(
                self,
                "findings",
                tuple(f for f in self.findings if not f.rule_id.startswith(INTERNAL_PREFIX)),
            )

    @property
    def active(self) -> tuple[Finding, ...]:
        """Findings that are not suppressed. What a policy gate evaluates."""
        return tuple(f for f in self.findings if not f.is_suppressed)

    @property
    def suppressed(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.is_suppressed)

    def by_severity(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.active:
            counts[finding.severity] += 1
        return counts

    def by_category(self) -> dict[Category, int]:
        counts = dict.fromkeys(Category, 0)
        for finding in self.active:
            counts[finding.category] += 1
        return counts

    def filter(
        self,
        *,
        min_severity: Severity | None = None,
        min_confidence: Confidence | None = None,
        categories: Sequence[Category] | None = None,
    ) -> ScanResult:
        selected = [
            f
            for f in self.findings
            if (min_severity is None or f.severity >= min_severity)
            and (min_confidence is None or f.confidence >= min_confidence)
            and (categories is None or f.category in categories)
        ]
        return replace(self, findings=tuple(selected))

    def sorted(self) -> ScanResult:
        return replace(self, findings=tuple(sorted(self.findings, key=Finding.sort_key)))

    def to_dict(self) -> dict[str, Any]:
        return (
            {
                "schema_version": self.schema_version,
                "engine_version": self.engine_version,
                "matcher": self.matcher,
                "rulepack_version": self.rulepack_version,
                "rulepack_hash": self.rulepack_hash,
                "config_hash": self.config_hash,
                "complete": self.complete,
                "content_complete": self.content_complete,
                "advisory_complete": self.advisory_complete,
                "content_gaps": [{"rule": rule, "path": path} for rule, path in self.content_gaps],
                "intel": self.intel,
                "stats": self.stats.to_dict(),
                "repository": self.repository.to_dict() if self.repository else None,
                "dependencies": [d.to_dict() for d in self.dependencies],
                "sources": [{"path": p, "ecosystem": e, "source": s} for p, e, s in self.sources],
                "findings": [f.to_dict() for f in self.findings],
            }
            | ({"image": self.image} if self.image is not None else {})
            | ({"verdict": self.verdict} if self.verdict is not None else {})
        )


NO_RISK = RiskScore(value=0, base=0, confidence_multiplier=1.0)


NOT_CONTENT_GAPS: dict[str, str] = {
    "POLICY.COVERAGE.PRUNED": (
        "a coverage choice the operator made: the walk's scope pruned installed code, which the "
        "operator's scope, not the package, put out of the scan"
    ),
    "OPERATIONAL.ARCHIVE.NOT_EXPANDED": (
        "a coverage choice the operator made: archive expansion turned off (--no-expand, or "
        "scan.expand_archives: false), which no package can set; every archive left unopened is "
        "named in the report. An archive a limit left unread is ARCHIVE.REJECTED or "
        "MEMBER_REJECTED, the package's doing, and blocks"
    ),
    "OPERATIONAL.CLAMAV.UNAVAILABLE": (
        "an optional extra engine absent: every byte was read by the scanner's own detectors"
    ),
    "OPERATIONAL.HOST.PARTIAL": (
        "host-side data: a host's package databases the scanning user cannot read, no package's bytes"
    ),
    "OPERATIONAL.IAC.POLICIES_REFUSED": (
        "the scanner's own generated policy set fails its shipped digest: no package content is in "
        "it, and every byte was read by the hand-written policies and every other detector"
    ),
}
"""The only gaps that do not block: those that leave no byte of the scanned content unread (item 27;
cordon-47's rule under the owner's fail-closed decision, 1 Nov). The test is "is any byte of the
package unread?", never "whose fault is it?": an attacker can provoke the machine's causes (a
mode-000 directory is EACCES, a file swapped during the read is changed-while-read, a member past a
limit is unexpanded). A gap carrying one of these is reported and blocks only with
`fail_on_incomplete`. Every other rule recorded through `Accumulator.incomplete`, `gap` or
`named_elsewhere` -- a new or unknown one included -- blocks whatever the flag says, unless the
operator accepted that gap for that file (`accepted_gaps`, recorded in the report); its cause
decides its message and remediation, never pass or fail. Inverted, so a cause added later blocks:
a list of the content's own causes let a path past max_path_bytes, and a name too long, pass the
default gate (outer-layer review of C5). Stale intel is the advisory side, never a gap. One row
per rule in reviews/release-070/design-notes/27-fail-closed-incompleteness.md."""


class OperationalFinding:
    """Builds a finding about the scan itself: a file that could not be read, an archive member
    refused, a check that could not run.

    Every degradation produces one of these. A file that was not examined is indistinguishable in the
    output from one that was examined and found clean, so coverage loss is always stated, never
    inferred, and no reporting threshold may hide it."""

    @staticmethod
    def build(
        *,
        path: str,
        rule_id: str,
        message: str,
        remediation: str,
        category: Category = Category.OPERATIONAL,
        severity: Severity = Severity.INFO,
    ) -> Finding:
        """Build a finding about the scan itself.

        Every degradation produces one of these. A file that was not examined is
        indistinguishable in the output from one that was examined and found clean,
        so coverage loss must always be stated rather than inferred.
        """
        return Finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            confidence=Confidence.CONFIRMED,
            message=message,
            location=Location(path=path),
            evidence=Evidence(
                kind=EvidenceKind.METADATA,
                match_hash=Evidence.hash_bytes(f"{rule_id}:{path}".encode()),
                redaction=RedactionMode.NONE,
            ),
            remediation=remediation,
            # No reporting threshold may hide a finding that says coverage was
            # lost. See PolicyGate.filter_for_reporting.
            always_report=True,
            explanation=Explanation(
                summary="Reported so that reduced coverage is never silent.",
                matched_rule=rule_id,
            ),
            risk=NO_RISK,
            detector="engine",
        )

    @staticmethod
    def release_change(*, path: str, rule_id: str, message: str, severity: Severity) -> Finding:
        """A finding about what this release added relative to the previous one."""
        return replace(
            OperationalFinding.build(
                path=path,
                rule_id=rule_id,
                message=message,
                remediation=(
                    "Read what changed between the two releases before installing this one. "
                    "If the change is not in the project's own release notes, treat the "
                    "release as compromised."
                ),
                category=Category.SUSPICIOUS,
                severity=severity,
            ),
            confidence=Confidence.MEDIUM,
            always_report=False,
        )

    @staticmethod
    def package_check(
        *, path: str, rule_id: str, message: str, severity: Severity, remediation: str
    ) -> Finding:
        """A finding about the published package as its registry describes it, not about a file."""
        return replace(
            OperationalFinding.build(
                path=path,
                rule_id=rule_id,
                message=message,
                remediation=remediation,
                category=Category.SUSPICIOUS,
                severity=severity,
            ),
            confidence=Confidence.HIGH,
            always_report=False,
        )


__all__ = [
    "NO_RISK",
    "Dependency",
    "LanguageStat",
    "OperationalFinding",
    "Project",
    "Repository",
    "ScanResult",
    "ScanStats",
]
