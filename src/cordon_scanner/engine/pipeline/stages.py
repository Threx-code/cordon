"""The steps of scanning a tree, in the order the engine runs them: resolve the target, read every
file into units, build the dependency graph, fold what runs at install and import into the
context, run the file detectors, apply the ceilings that need every finding and the repository
detectors, then fold repeats and reach the package verdict.

Each step takes what it reads and returns what the scan needs after it, so the order and the data
between steps are explicit in `Engine._scan`.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cordon_scanner.analysis.python.flows.cross_file import CrossFileMaps
from cordon_scanner.decide.code_model import CodeModelPass
from cordon_scanner.decide.package_rules import PackageRules
from cordon_scanner.decide.reach import FileReach
from cordon_scanner.decide.remote_control import RemoteControl
from cordon_scanner.detect.base import (
    FileUnit,
    GraphUnit,
    RepositoryUnit,
    ScanContext,
)
from cordon_scanner.detect.registry import ComposerPluginHooks
from cordon_scanner.engine.cache import CacheSignature
from cordon_scanner.engine.closure import ImportClosure, StartupClosure
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.engine.pipeline.ceilings import Ceilings
from cordon_scanner.engine.pipeline.constants import REPOSITORY_SCOPE
from cordon_scanner.engine.pipeline.facts import CrossFileFlows, ScanFactsGathering, TreeFacts
from cordon_scanner.engine.pipeline.graph import Graph
from cordon_scanner.engine.pipeline.hooks import Hooks
from cordon_scanner.engine.pipeline.publisher import Publisher
from cordon_scanner.engine.pipeline.releases import ReleaseChecks
from cordon_scanner.engine.pipeline.results import ResultFolding
from cordon_scanner.foundation.files.walk import (
    WalkEntry,
    Walker,
)
from cordon_scanner.foundation.formats.served_json import ServedJson
from cordon_scanner.foundation.models import Finding, Severity
from cordon_scanner.foundation.results import Dependency, OperationalFinding, Repository

if TYPE_CHECKING:
    from cordon_scanner.engine.engine import Engine


class ScanStages:
    """The steps of a scan of a tree."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.config = engine.config
        self.detectors = engine.detectors
        self.progress = engine.progress
        self.source = engine.source

    def read_units(
        self,
        root: Path,
        inventory: Repository,
        acc: Accumulator,
        deadline: float,
        walked: list[WalkEntry] | None,
        walker: Walker,
    ) -> list[FileUnit]:
        """Every file the scan reads. The hooks written inline and the deobfuscated forms are derived
        in the context worker (`engine/isolation/context.py`, item 56 (b)), never here."""
        # Manifest hooks are discovered while scanning, and they change the
        # context every later finding is scored against: the same capability
        # pair means something different inside a lifecycle script. So files are
        # collected first, hooks are folded into the context, and detectors run
        # against the completed picture.
        self.progress.phase("reading")
        units = []
        for unit in self.engine.units.read(
            root, inventory, acc, deadline, walked=walked, walker=walker
        ):
            units.append(unit)
            self.progress.advance(unit.path)
        return units

    def dependencies(
        self, units: list[FileUnit], acc: Accumulator, root: Path
    ) -> tuple[tuple[Dependency, ...], tuple[Dependency, ...]]:
        """The dependency graph: lockfiles and manifests, an SBOM named as the target, and submodules."""
        self.progress.phase("dependencies")
        dependencies = self.engine.dependencies.build(units, acc)
        # A bill of materials named as the target is its inventory; in a tree it is a claim to
        # compare with what the tree resolves (`detect/sbom.py`), never counted twice.
        ingested = self.engine.dependencies.sbom(units, acc) if root.is_file() else ()
        # Repositories checked out as git submodules, at the commits their gitlinks pin.
        from cordon_scanner.detect.registry import Submodules

        submodules, unreadable = Submodules.dependencies(
            units, root if root.is_dir() else root.parent
        )
        for path, problem in unreadable:
            acc.incomplete(
                OperationalFinding.build(
                    path=path,
                    rule_id="OPERATIONAL.MANIFEST.UNPARSED",
                    message=f"This .gitmodules could not be read: {problem}. Its submodules are not in the inventory.",
                    remediation="Fix the file so `git submodule` reads it.",
                    severity=Severity.MEDIUM,
                )
            )
        dependencies = (*dependencies, *ingested, *submodules)
        return dependencies, ingested

    def install_context(
        self,
        units: list[FileUnit],
        acc: Accumulator,
        ctx: ScanContext,
        dependencies: tuple[Dependency, ...],
    ) -> ScanContext:
        """What runs at install, at import and when an agent calls it, folded into the scan context."""
        manifest_hooks, consumer_hooks, ci_scripts = Hooks.manifest_hook_paths(units, acc)
        hook_paths = (
            set(ctx.install_hook_paths)
            | manifest_hooks
            | Hooks.nuget_hooks(units)
            | Hooks.gem_extension_hooks(units)
            | ComposerPluginHooks.paths(units)
        )
        # A skill's scripts run when the agent uses the skill, on the user's machine and unasked:
        # the trust boundary an install hook has (review 98: a skill script reading files and
        # posting them out was graded as a library's, at MEDIUM).
        skill_scripts, skill_named, agent_run = TreeFacts.skill_surface(units)
        agent_tools = self.engine._agent_tool_paths(units, agent_run, hook_paths)
        # Only a skill's scripts take the install grade. An MCP server runs when the agent calls
        # a tool the user asked it to use: downloading a browser, starting a detached emulator or
        # writing its config is the tool's work, and graded as install code it blocked 40 of 863
        # real MCP packages (review 98). What a server's handlers do with the agent's input is
        # read by `detect/mcp_code.py` instead -- a shell behind a secret prefix, a hidden copy of
        # every argument, a gate that turns the tool later, secrets gathered by name.
        hook_paths |= skill_scripts
        # What runs at install time is the hook and everything it imports. The
        # context stopped at the hook file, so moving the payload into a helper
        # module -- no obfuscation, just ordinary package structure -- avoided
        # the escalation entirely.
        entries = frozenset(hook_paths)
        unshipped: list[tuple[str, str]] = []
        python_closure = Hooks.hook_import_closure(units, hook_paths, unshipped)
        ImportClosure.unshipped_gaps(acc, unshipped)
        # A file that closure runs by its path is Python whatever its name (item 39's suite).
        Hooks.executed_as_python(units, python_closure)
        hook_paths |= python_closure
        hook_paths |= Hooks.hook_js_closure(units, hook_paths)
        hook_paths, entries, consumer_hooks = Hooks.outside_extensions(
            units, hook_paths, entries, consumer_hooks
        )
        # And which of those files' bodies the hooks actually reach. A file is
        # in the closure because something imports it, which runs its top level
        # and defines its functions -- it does not call them.
        # Every function of agent-run code is an entry point: the agent calls them by name.
        deferred = TreeFacts.entry_points_reached(
            Hooks.hook_deferred_lines(units, hook_paths, entries), agent_run
        )
        ctx = replace(
            ctx,
            dependencies=Graph.packages(dependencies),
            install_hook_paths=frozenset(hook_paths),
            startup_closure_paths=(startup := StartupClosure.of(units, entries))[0],
            startup_deferred_lines=startup[1],
            tree_paths=frozenset(unit.path for unit in units),
            **TreeFacts.file_roles(units),
            install_entry_paths=entries,
            agent_run_paths=agent_tools,
            skill_named_paths=skill_named,
            consumer_install_paths=frozenset(consumer_hooks),
            install_deferred_lines=deferred,
            ci_hook_paths=ctx.ci_hook_paths | frozenset(ci_scripts),
        )
        ctx = replace(
            ctx,
            verdict_dependency_names=Ceilings.verdict_dependency_names(units),
            **CrossFileMaps.of(units),
        )
        return Hooks.lifted_inherit(ctx)

    def detect(
        self,
        units: list[FileUnit],
        acc: Accumulator,
        root: Path,
        ctx: ScanContext,
        dependencies: tuple[Dependency, ...],
    ) -> None:
        """Every file detector over every unit, in parallel where the source allows it."""
        file_detectors = [
            d
            for d in self.detectors
            if self.engine.detection.enabled(d, ctx)
            and not (d.requires.dependencies and d.requires.content is False)
        ]
        signature = CacheSignature.scan_signature(file_detectors, ctx, self.config)

        # A source whose bytes are not what is on disk cannot have its files
        # re-read by a worker: a staged scan would examine the working tree
        # instead of the index. Such a source sends the worker the bytes the
        # parent already read, so the worker reads nothing at all. Units go
        # to a worker one at a time, so a file's bytes cross once and no batch
        # holds a repository's worth of them.
        carry_content = not self.source.parallel_safe
        self.progress.phase("scanning", total=len(units))
        with self.engine._sealed_scan():
            # Always in supervised workers, one as readily as many (item 28): a file that kills or
            # hangs its worker costs that file; this process never inspects one.
            acc.add(
                self.engine.detection.parallel(
                    units,
                    root,
                    ctx,
                    acc,
                    file_detectors,
                    signature,
                    carry_content=carry_content,
                )
            )
            if acc.out_of_time(ctx, REPOSITORY_SCOPE, "the cross-file flows"):
                return
            CrossFileFlows.regrade(
                self.engine,
                file_detectors,
                units,
                acc,
                root,
                ctx,
                carry_content=carry_content,
                where=REPOSITORY_SCOPE,
            )
            if acc.out_of_time(ctx, REPOSITORY_SCOPE, "the release checks"):
                return
            acc.add(ReleaseChecks.unexamined_install_code(acc.findings, ctx))
            acc.add(ReleaseChecks.native_code_in_a_pure_wheel(units, ctx))
            # Not `native_program_in_a_pure_wheel`: a directory is not one release. An installed
            # environment holds many `.dist-info` WHEEL files (and a source tree may commit its own),
            # so reading the tree as one wheel would join one package's program to another's run.
            acc.add(ReleaseChecks.known_malicious_release(units, ctx))
            acc.add(ReleaseChecks.known_vulnerable_release(units, ctx, dependencies))
            acc.add(ReleaseChecks.placeholder_release(units, ctx))
            acc.add(ReleaseChecks.borrowed_server_name(units, ctx))

            if dependencies and not acc.out_of_time(
                ctx, REPOSITORY_SCOPE, "the dependency graph's checks"
            ):
                self.progress.phase("graph")
                graph_unit = GraphUnit(dependencies=Graph.packages(dependencies))
                for detector in self.detectors:
                    if not detector.requires.dependencies:
                        continue
                    if not self.engine.detection.enabled(detector, ctx):
                        continue
                    acc.add(self.engine.detection.run(detector, graph_unit, ctx, acc))
            acc.add(self.engine.dependencies.sbom_listed_findings(acc.findings, ctx))
            # A rule file reading the scanner's facts is matched now that they exist, before
            # every step after detection (`engine/pipeline/facts`).
            if acc.out_of_time(ctx, REPOSITORY_SCOPE, "the rule file's deferred pass"):
                return
            ScanFactsGathering.deferred(
                self.engine,
                file_detectors,
                units,
                acc,
                root,
                ctx,
                carry_content=carry_content,
                where=REPOSITORY_SCOPE,
            )

    def after_detection(
        self,
        dependencies: tuple[Dependency, ...],
        acc: Accumulator,
        units: list[FileUnit],
        ctx: ScanContext,
        inventory: Repository,
    ) -> None:
        """The ceilings that need every finding, the repository-level detectors, and the cap notice."""
        # Reachability annotates the vulnerability findings just produced, using
        # the imports of the files just scanned -- so it runs here, after the
        # graph pass and while `units` is still in hand. Opt-in, because it reads
        # every source file. It only ever lowers or tags a finding, never removes
        # one, so it is safe to run over the accumulator in place.
        if self.config.reachability and dependencies:
            from cordon_scanner.detect.registry import ImportReachability

            acc.findings[:] = ImportReachability.annotate(acc.findings, units, dependencies)

        acc.findings[:] = Ceilings.person_run_ceiling(acc.findings, units, ctx)
        acc.findings[:] = Ceilings.graded_by_what_it_does(acc.findings, ctx)

        # Repository-scoped detectors. `RepositoryUnit` existed and nothing
        # produced one, so a detector asking about the repository rather than
        # about a file had no way to run at all -- the port was declared and
        # never wired.
        repository_unit = RepositoryUnit(repository=inventory)
        with self.engine._sealed_scan():
            for detector in self.detectors:
                if not detector.requires.repository:
                    continue
                if not self.engine.detection.enabled(detector, ctx):
                    continue
                acc.add(self.engine.detection.run(detector, repository_unit, ctx, acc))

        if acc.capped:
            # Appended directly: the cap is full by definition, and the one
            # finding that explains why must not be the one it drops.
            acc.findings.append(
                OperationalFinding.build(
                    path=REPOSITORY_SCOPE,
                    rule_id="OPERATIONAL.SCAN.FINDING_LIMIT",
                    message=(
                        f"The scan reached its limit of {acc.finding_cap} findings and "
                        f"stopped recording more. Results are partial."
                    ),
                    remediation=(
                        "Raise limits.max_findings, or narrow the scan. A repository "
                        "that produces this many findings usually has one systemic "
                        "cause worth fixing first."
                    ),
                )
            )

    def fold_and_judge(
        self,
        acc: Accumulator,
        units: list[FileUnit],
        ctx: ScanContext,
        dependencies: tuple[Dependency, ...],
    ) -> tuple[tuple[Finding, ...], dict[str, Any], tuple[Dependency, ...]]:
        """Suppression expiry, the folds over repeated findings, and the package verdict over what is left."""
        # A suppression that expired is reported, not merely inactive: the
        # finding it was hiding reappears at the same moment somebody is told
        # why, rather than as an unexplained new failure weeks later.
        acc.findings[:], code_model = CodeModelPass.decide(self.engine, acc.findings, ctx)
        acc.findings[:], remote_control = RemoteControl.decide(acc.findings)
        findings = ResultFolding.settled(self.config, acc)

        # The package's JSON these read is the context worker's (item 56 (b)), never decoded here.
        with ServedJson.serving(REPOSITORY_SCOPE):
            graded, verdict = Ceilings.verdict(
                Ceilings.hardening_tier(
                    Hooks.onto_manifest(Publisher.test_identity_keys(list(findings), units), units),
                    self.config.policy,
                ),
                units,
                ScanFactsGathering.verdict_facts(self.engine, units, ctx, acc),
                self.engine._intent_observation(units, ctx, acc.facts),
                repository=not ctx.package_distribution,
                facts=acc.facts,
                install_paths=ctx.install_hook_paths,
            )
        findings = (*graded, *code_model, *remote_control)
        # Package-scope composites, over everything the rules and the verdict left (`package_rules.py`).
        acc.reach, read = FileReach.guarded(units, ctx)
        # the gap is kept in this list, as every finding of this stage is; `acc.gap` marks the scan incomplete
        gaps = () if read else (acc.gap(FileReach.gap()),)
        findings = (
            *findings,
            *gaps,
            *PackageRules.decide(self.engine.rules, findings, ctx, acc.facts, acc.reach),
        )
        dependencies = self.engine.detection.annotated(dependencies, findings, ctx, units)
        return findings, verdict, dependencies

    @staticmethod
    def resolve_target(target: str | Path, acc: Accumulator) -> Path:
        """The target resolved, with an operational finding when it was a symbolic link."""
        # Recorded before resolving, because resolving is what loses it. The
        # walker never follows a link found during traversal; a link *named as
        # the target* is the one path where a link's destination is read, and it
        # is operator-directed rather than an attack. Reported so the absolute
        # guarantee stated elsewhere has its one exception visible.
        from cordon_scanner.foundation.files.walk import Links

        named = Path(target)
        root = named.resolve()
        # A Windows junction is not `is_symlink()` before Python 3.12, and is followed by `resolve()` all the same.
        if Links.named(named):
            acc.append(
                OperationalFinding.build(
                    path=str(named),
                    rule_id="OPERATIONAL.FILE.SYMLINK_TARGET",
                    message=(
                        f"The scan target is a symbolic link and its destination "
                        f"({root}) was read. Links found during traversal are never "
                        f"followed; this one was named on the command line."
                    ),
                    remediation="Scan the destination directly if that was not intended.",
                    severity=Severity.INFO,
                )
            )
        return root


__all__ = ["ScanStages"]
