"""`integrate`: set Cordon up in this project, its CI and its package managers, explained line by line.

Shows the plan and writes nothing unless `--write` is given. `integrate remove` takes everything
Cordon wrote back out.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from cordon_scanner.foundation.errors import ConfigError, ExitCode
from cordon_scanner.version import PROGRAM

if TYPE_CHECKING:
    from cordon_scanner.integrate.places import Placement
    from cordon_scanner.integrate.plan import Plan
    from cordon_scanner.integrate.project import ProjectFacts


@dataclass(slots=True)
class Selection:
    """What one `integrate` run sets up."""

    ci: list[str] = field(default_factory=list)
    ecosystems: list[str] = field(default_factory=list)
    languages_named: bool = False
    hooks: bool = False
    agents: list[str] = field(default_factory=list)
    firewall: bool = False
    deploy: list[str] = field(default_factory=list)
    organisation: bool = False
    build_files: bool = False
    cloud: bool = False
    config: bool = False


class IntegrateCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        from cordon_scanner.integrate.ci import CiJobs

        parser_ = sub.add_parser(
            "integrate",
            help="set Cordon up in this project: CI job, guarded installs, explained line by line",
            description=(
                f"`{PROGRAM} integrate` reads the project and shows what it would write. Name what "
                "to set up, or nothing for everything it finds: `ci github` (or gitlab, azure, "
                "bitbucket, circleci, buildkite, jenkins), a language (javascript, python, php, "
                "java, ...) or an ecosystem (npm, pypi, composer, maven, ...). `remove` takes it "
                "all out again. Nothing is written without --write, and nothing is sent anywhere."
            ),
        )
        parser_.add_argument(
            "targets", nargs="*", metavar="TARGET", help="what to set up; `remove` to take it out"
        )
        parser_.add_argument("--path", default=".", help="the project's root (default: here)")
        parser_.add_argument(
            "--mode",
            choices=CiJobs.MODES,
            default="watch",
            help="watch (report only, the default), warn (fail the job) or block (fail and require it)",
        )
        parser_.add_argument(
            "--upload",
            action="store_true",
            help="send results to Cordon Cloud with the CI job's own identity token (no secret stored)",
        )
        parser_.add_argument(
            "--organization",
            default="",
            metavar="ID",
            help="the Cordon organisation id, which Azure, CircleCI and Buildkite uploads must name",
        )
        parser_.add_argument("--write", action="store_true", help="write the files")
        parser_.add_argument(
            "--explain",
            action="store_true",
            help="print what every generated line does; write nothing",
        )
        parser_.add_argument(
            "--force", action="store_true", help="replace a Cordon block someone edited by hand"
        )
        parser_.add_argument(
            "--pin-file",
            default=None,
            metavar="PATH",
            help="install this scanner release instead (a `cordon-scanner==V --hash=...` file)",
        )
        parser_.add_argument(
            "--firewall-url",
            default=None,
            metavar="URL",
            help="the organisation's Cordon firewall (https, no path), for the `firewall` target",
        )
        parser_.add_argument(
            "--format", choices=("text", "json"), default="text", help="how to print the plan"
        )

    @classmethod
    def run(cls, args: argparse.Namespace) -> int:
        from cordon_scanner.integrate.pin import ScannerPin
        from cordon_scanner.integrate.plan import Plan
        from cordon_scanner.integrate.project import ProjectFacts

        root = Path(args.path).resolve()
        if not root.is_dir():
            raise ConfigError(f"{args.path} is not a directory")
        if args.targets[:1] == ["remove"]:
            return cls._remove(root, args)
        facts = ProjectFacts.read(root, frozenset(path for path, _ in Plan.managed_paths()))
        chosen = cls.targets(args.targets, facts)
        if chosen.firewall and not args.firewall_url:
            raise ConfigError(
                "`firewall` needs --firewall-url, the organisation's Cordon firewall address",
                hint="Control, Policy, Package installs in Cordon shows it",
            )
        places = cls.places(root, facts, chosen, args.firewall_url or "")
        pin = ScannerPin.from_file(Path(args.pin_file)) if args.pin_file else ScannerPin.packaged()
        plan = Plan.build(
            facts,
            pin,
            ci=chosen.ci,
            ecosystems=chosen.ecosystems,
            mode=args.mode,
            upload=args.upload or chosen.cloud,
            organization=args.organization,
            force=args.force,
            places=places,
            firewall=bool(chosen.firewall and chosen.ci),
        )
        if args.explain:
            from cordon_scanner.integrate.explained import Explained

            for change in plan.changes:
                if change.comment != "<!--":
                    sys.stdout.write(Explained.explain(change.path, change.lines) + "\n")
            return int(ExitCode.CLEAN)
        if args.write:
            plan.apply()
        if args.format == "json":
            sys.stdout.write(
                json.dumps(cls._as_json(plan, facts, written=bool(args.write)), indent=2) + "\n"
            )
        else:
            sys.stdout.write(cls._as_text(plan, facts, written=bool(args.write)))
        if plan.blocked and not args.write:
            return int(ExitCode.CONFIG_ERROR)
        return int(ExitCode.CLEAN)

    @staticmethod
    def targets(tokens: list[str], facts: ProjectFacts) -> Selection:
        """What the targets name; with none named, everything the project shows it uses."""
        from cordon_scanner.ecosystems.registry import EcosystemRegistry
        from cordon_scanner.integrate.ci import CiJobs
        from cordon_scanner.integrate.installers import Installers
        from cordon_scanner.integrate.places import Agents, Deploy

        chosen = Selection()
        words = [t.lower() for t in tokens]
        index = 0

        def argument(word: str, choices: tuple[str, ...]) -> str:
            nonlocal index
            if index + 1 >= len(words) or words[index + 1] not in choices:
                raise ConfigError(f"`{word}` takes one of: " + ", ".join(choices))
            index += 1
            return words[index]

        while index < len(words):
            word = words[index]
            if word == "ci":
                chosen.ci.append(argument(word, CiJobs.systems()))
            elif word in CiJobs.FILES:
                chosen.ci.append(word)
            elif word in ("hooks", "pre-commit", "git-hooks"):
                chosen.hooks = True
            elif word == "agent":
                chosen.agents.append(argument(word, Agents.names()))
            elif word == "firewall":
                chosen.firewall = True
            elif word == "deploy":
                chosen.deploy.append(argument(word, Deploy.KINDS))
            elif word in ("organisation", "organization", "org"):
                chosen.organisation = True
            elif word in ("docker", "devcontainer", "build-files", "makefile"):
                chosen.build_files = True
            elif word == "cloud":
                chosen.cloud = True
            elif word == "config":
                chosen.config = True
            elif word in Installers.LANGUAGES or EcosystemRegistry.get(word) is not None:
                chosen.ecosystems.extend(Installers.ecosystems_for(word))
                chosen.languages_named = True
            else:
                raise ConfigError(
                    f"`{word}` is not something integrate sets up",
                    hint="ci <system>, hooks, agent <name>, firewall, deploy <kind>, organisation, "
                    "docker, cloud, config, a language ("
                    + ", ".join(sorted(Installers.LANGUAGES))
                    + ") or an ecosystem id",
                )
            index += 1
        everything = not words
        if everything:
            chosen.hooks = chosen.build_files = chosen.config = True
            if (facts.root / ".claude").is_dir() or (facts.root / "CLAUDE.md").is_file():
                chosen.agents.append("claude-code")
        if chosen.languages_named:
            chosen.ecosystems = [
                e for e in dict.fromkeys(chosen.ecosystems) if e in facts.ecosystems
            ]
            if not chosen.ecosystems:
                raise ConfigError(
                    "none of the named languages has files in this project",
                    hint="found: " + (", ".join(facts.ecosystems) or "nothing"),
                )
        else:
            chosen.ecosystems = list(facts.ecosystems)
        needs_ci = everything or chosen.languages_named or chosen.cloud
        if not chosen.ci and (needs_ci or chosen.firewall or chosen.organisation):
            # The firewall and the organisation rules join whatever CI the project already has.
            chosen.ci = list(facts.ci_systems)
            if not chosen.ci and needs_ci:
                raise ConfigError(
                    "no CI system found in this project",
                    hint="name one: integrate ci " + "|".join(CiJobs.systems()),
                )
        chosen.ci = list(dict.fromkeys(chosen.ci))
        return chosen

    @staticmethod
    def places(root: Path, facts: ProjectFacts, chosen: Selection, firewall_url: str) -> Placement:
        from cordon_scanner.integrate.places import (
            Agents,
            BuildFiles,
            Deploy,
            Firewall,
            Hooks,
            Organisation,
            Placement,
            RepoConfig,
        )

        placement = Placement()
        if chosen.config:
            placement.extend(RepoConfig.place(root))
        if chosen.hooks:
            placement.extend(Hooks.place(root))
        for agent in dict.fromkeys(chosen.agents):
            placement.extend(Agents.place(root, agent))
        if chosen.firewall:
            placement.extend(Firewall.place(root, chosen.ecosystems, firewall_url))
        for kind in dict.fromkeys(chosen.deploy):
            placement.extend(Deploy.place(kind))
        if chosen.organisation:
            placement.extend(Organisation.place(chosen.ci))
        if chosen.build_files:
            placement.extend(BuildFiles.place(root, facts))
        return placement

    @staticmethod
    def _as_text(plan: Plan, facts: ProjectFacts, *, written: bool) -> str:
        from cordon_scanner.integrate.managed import Change

        out = [f"{PROGRAM} integrate: {facts.root}"]
        found = ", ".join(
            f"{eco} ({len(dirs)} {'directory' if len(dirs) == 1 else 'directories'})"
            for eco, dirs in facts.ecosystems.items()
        )
        out.append(f"  found: {found or 'no package manifests'}")
        out.append(f"  CI: {', '.join(facts.ci_systems) or 'none found'}")
        out.append(f"  scanner pinned: {plan.version}")
        out.append("")
        for change in plan.changes:
            verb = change.outcome.change.value
            out.append(f"  {verb:<16}{change.path}  ({change.purpose})")
        for step in plan.steps:
            out.append(f"  install step    {step.directory}: {step.command}")
        for skipped in plan.skipped:
            out.append(f"  no install step {skipped.directory}: {skipped.reason}")
        for line in plan.manual:
            out.append(f"  by hand         {line}")
        for line in plan.notes:
            out.append(f"  note            {line}")
        out.append("")
        if plan.blocked:
            out.append(
                "  Cordon's block was edited by hand in "
                + ", ".join(c.path for c in plan.blocked)
                + "; review it, then rerun with --force to replace it."
            )
        elif written:
            changed = [c for c in plan.changes if c.outcome.change is not Change.UNCHANGED]
            out.append(f"  wrote {len(changed)} file(s). Read INTEGRATION.md, then commit them.")
        else:
            out.append(
                "  Nothing written. --explain shows every line's purpose; --write writes the files."
            )
        return "\n".join(out) + "\n"

    @staticmethod
    def _as_json(plan: Plan, facts: ProjectFacts, *, written: bool) -> dict[str, object]:
        return {
            "root": str(facts.root),
            "scanner": plan.version,
            "written": written,
            "found": {eco: [d.path for d in dirs] for eco, dirs in facts.ecosystems.items()},
            "ci": list(facts.ci_systems),
            "changes": [
                {"path": c.path, "change": c.outcome.change.value, "purpose": c.purpose}
                for c in plan.changes
            ],
            "install_steps": [
                {"directory": s.directory, "command": s.command, "why": s.why} for s in plan.steps
            ],
            "no_install_step": [
                {"directory": s.directory, "reason": s.reason} for s in plan.skipped
            ],
            "by_hand": plan.manual,
            "notes": plan.notes,
        }

    @staticmethod
    def _remove(root: Path, args: argparse.Namespace) -> int:
        from cordon_scanner.integrate.managed import Change, ManagedBlock
        from cordon_scanner.integrate.plan import Plan

        if not args.write:
            found = []
            for path, comment in Plan.managed_paths():
                full = root / path
                if full.is_file() and ManagedBlock(comment).find(full.read_text(encoding="utf-8")):
                    found.append(path)
            sys.stdout.write(
                "\n".join(f"  would remove Cordon's block from {p}" for p in found)
                + ("\n" if found else "  nothing of Cordon's to remove\n")
                + "  Nothing written. --write removes it.\n"
            )
            return int(ExitCode.CLEAN)
        for path, change in [*Plan.remove(root, Plan.managed_paths()), *Plan.remove_whole(root)]:
            verb = "deleted" if change is Change.DELETE else "restored"
            sys.stdout.write(f"  {verb} {path}\n")
        return int(ExitCode.CLEAN)


__all__ = ["IntegrateCommand"]
