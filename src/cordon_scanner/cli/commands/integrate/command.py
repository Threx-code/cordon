"""`integrate`: set Cordon up in this project, its CI and its package managers, explained line by line.

Shows the plan and writes nothing unless `--write` is given. `integrate remove` takes everything
Cordon wrote back out.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from cordon_scanner.foundation.errors import ConfigError, ExitCode
from cordon_scanner.integrate.project import ProjectFacts
from cordon_scanner.version import PROGRAM

if TYPE_CHECKING:
    from cordon_scanner.integrate.places import Placement
    from cordon_scanner.integrate.plan import Plan
    from cordon_scanner.integrate.profile import Profile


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
        IntegrateCommand._add_rollout_options(parser_)

    @staticmethod
    def _add_rollout_options(parser_: argparse.ArgumentParser) -> None:
        """The failure threshold, runner, mirrors, the organisation profile and pull requests."""
        from cordon_scanner.integrate.ci import CiJobs

        parser_.add_argument(
            "--fail-on",
            choices=CiJobs.SEVERITIES,
            default=None,
            help="the severity that fails the job (default high, or the organisation profile's)",
        )
        parser_.add_argument(
            "--runner",
            choices=CiJobs.RUNNERS,
            default=None,
            help="the CI runner's operating system",
        )
        parser_.add_argument(
            "--pip-index",
            default=None,
            metavar="URL",
            help="install the scanner from this mirror of PyPI (air-gapped or proxied networks)",
        )
        parser_.add_argument(
            "--intel-bundle",
            default=None,
            metavar="DIR",
            help="sync advisories from this carried, signed bundle and scan offline",
        )
        parser_.add_argument(
            "--profile",
            default=None,
            metavar="PATH|org",
            help="the organisation's signed integration profile: a file, or `org` to fetch it from "
            "Cordon Cloud; checked against CORDON_POLICY_KEYS, refused unless it verifies",
        )
        parser_.add_argument(
            "--open-pr",
            action="store_true",
            help="write the integration on a branch and open a pull request (GITHUB_TOKEN or GITLAB_TOKEN)",
        )
        parser_.add_argument(
            "--repos",
            default=None,
            metavar="SPEC",
            help="open the integration as a pull request in many repositories: org:NAME, "
            "group:NAME (GitLab), a comma list of owner/name, or @FILE with one per line",
        )
        parser_.add_argument(
            "--state-file",
            default=".cordon-rollout.json",
            metavar="PATH",
            help="where a --repos rollout records progress, so a second run resumes",
        )
        parser_.add_argument(
            "--online",
            action="store_true",
            help="`integrate check`: also check the firewall answers",
        )

    @classmethod
    def run(cls, args: argparse.Namespace) -> int:
        root = Path(args.path).resolve()
        if not root.is_dir():
            raise ConfigError(f"{args.path} is not a directory")
        if args.targets[:1] == ["remove"]:
            return cls._remove(root, args)
        if args.targets[:1] == ["check"]:
            return cls._check(root, args)
        profile = cls._profile(args)
        if args.repos:
            return cls._many(args, profile)
        if args.open_pr:
            from cordon_scanner.integrate.rollout import Rollout

            outcome = Rollout(lambda r: cls._plan(r, args, profile)).open_here(root)
            sys.stdout.write(f"  {outcome.result}: {outcome.detail}\n")
            return int(ExitCode.CLEAN)
        plan = cls._plan(root, args, profile)
        if args.explain:
            from cordon_scanner.integrate.explained import Explained

            for change in plan.changes:
                if change.comment != "<!--":
                    sys.stdout.write(Explained.explain(change.path, change.lines) + "\n")
            return int(ExitCode.CLEAN)
        if args.write:
            plan.apply()
        facts = plan.facts
        if facts is None:
            raise ConfigError("the plan was built without the project it describes")
        if args.format == "json":
            sys.stdout.write(
                json.dumps(cls._as_json(plan, facts, written=bool(args.write)), indent=2) + "\n"
            )
        else:
            sys.stdout.write(cls._as_text(plan, facts, written=bool(args.write)))
        if plan.blocked and not args.write:
            return int(ExitCode.CONFIG_ERROR)
        return int(ExitCode.CLEAN)

    @classmethod
    def _plan(cls, root: Path, args: argparse.Namespace, profile: Profile | None) -> Plan:
        from cordon_scanner.integrate.pin import ScannerPin
        from cordon_scanner.integrate.plan import Plan

        facts = ProjectFacts.read(root, frozenset(path for path, _ in Plan.managed_paths()))
        tokens = list(args.targets)
        if not tokens and profile is not None and (profile.ci or profile.places):
            tokens = [*(w for c in profile.ci for w in ("ci", c)), *profile.places]
        chosen = cls.targets(tokens, facts)
        firewall_url = args.firewall_url or (profile.firewall_url if profile else "")
        if chosen.firewall and not firewall_url:
            raise ConfigError(
                "`firewall` needs --firewall-url, the organisation's Cordon firewall address",
                hint="Control, Policy, Package installs in Cordon shows it",
            )
        mode, fail_on = args.mode, args.fail_on or (profile.fail_on if profile else "high")
        if profile is not None:
            mode, fail_on = profile.stricter(
                mode if args.mode != "watch" else profile.mode, fail_on
            )
        places = cls.places(root, facts, chosen, firewall_url)
        pin = ScannerPin.from_file(Path(args.pin_file)) if args.pin_file else ScannerPin.packaged()
        return Plan.build(
            facts,
            pin,
            ci=chosen.ci,
            ecosystems=chosen.ecosystems,
            mode=mode,
            upload=args.upload or chosen.cloud or bool(profile and profile.upload),
            organization=args.organization,
            force=args.force,
            places=places,
            firewall=bool(chosen.firewall and chosen.ci),
            fail_on=fail_on,
            pip_index=args.pip_index or (profile.pip_index if profile else ""),
            intel_bundle=args.intel_bundle or "",
            runner=args.runner or (profile.runner if profile else "linux"),
        )

    @staticmethod
    def _profile(args: argparse.Namespace) -> Profile | None:
        from cordon_scanner.integrate.profile import Profiles

        if not args.profile:
            return None
        if args.profile != "org":
            try:
                document = Path(args.profile).read_bytes()
            except OSError as exc:
                raise ConfigError(f"cannot read the profile {args.profile}: {exc}") from exc
            return Profiles.verify(
                document, Profiles.keys(os.environ.get("CORDON_POLICY_KEYS", ""))
            )
        from cordon_scanner.cloud import CloudError
        from cordon_scanner.cloud.auth import CloudAuth
        from cordon_scanner.cloud.transport import CloudTransport

        try:
            credentials = CloudAuth.current()
            response = CloudTransport.request(
                "GET", f"{credentials.url}/v1/integrate/profile", token=credentials.access_token
            )
        except CloudError as exc:
            raise ConfigError(f"cannot fetch the organisation profile: {exc}") from exc
        keys = Profiles.keys(os.environ.get("CORDON_POLICY_KEYS", ""))
        if not keys and credentials.keys_from_customer:
            keys = dict(credentials.policy_keys)
        return Profiles.verify(
            json.dumps(response.body).encode(), keys, organisation=credentials.org
        )

    @classmethod
    def _check(cls, root: Path, args: argparse.Namespace) -> int:
        from cordon_scanner.integrate.check import Checks
        from cordon_scanner.integrate.plan import Plan

        results = Checks.run(root, Plan.managed_paths(), online=args.online)
        if not results:
            sys.stdout.write("  nothing of Cordon's set up here; run `cordon-scanner integrate`\n")
            return int(ExitCode.FINDINGS)
        for result in results:
            sys.stdout.write(
                f"  {'ok  ' if result.ok else 'FAIL'}  {result.name}: {result.detail}\n"
            )
            if not result.ok and result.fix:
                sys.stdout.write(f"        fix: {result.fix}\n")
        return int(ExitCode.CLEAN if all(r.ok for r in results) else ExitCode.FINDINGS)

    @classmethod
    def _many(cls, args: argparse.Namespace, profile: Profile | None) -> int:
        from cordon_scanner.integrate.codehost import CodeHost, Remote
        from cordon_scanner.integrate.rollout import Rollout

        spec = args.repos
        kind = "gitlab" if spec.startswith("group:") else "github"
        host_name = os.environ.get(
            "CORDON_CODE_HOST", "gitlab.com" if kind == "gitlab" else "github.com"
        )
        host = CodeHost.for_remote(Remote(kind, host_name, "-"))
        if spec.startswith(("org:", "group:")):
            repositories = host.repositories(spec.split(":", 1)[1])
        elif spec.startswith("@"):
            try:
                lines = Path(spec[1:]).read_text(encoding="utf-8").splitlines()
            except OSError as exc:
                raise ConfigError(f"cannot read {spec[1:]}: {exc}") from exc
            repositories = [
                line.strip() for line in lines if line.strip() and not line.startswith("#")
            ]
        else:
            repositories = [r.strip() for r in spec.split(",") if r.strip()]
        rollout = Rollout(lambda r: cls._plan(r, args, profile), Path(args.state_file))
        outcomes = rollout.run_many(host, repositories)
        counts = {
            k: sum(1 for o in outcomes if o.result == k) for k in ("opened", "skipped", "failed")
        }
        for outcome in outcomes:
            sys.stdout.write(f"  {outcome.result:<8}{outcome.repository}  {outcome.detail}\n")
        sys.stdout.write(
            f"  {counts['opened']} opened, {counts['skipped']} skipped, {counts['failed']} failed "
            f"(progress in {args.state_file}; run again to resume)\n"
        )
        return int(ExitCode.CLEAN if not counts["failed"] else ExitCode.FINDINGS)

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
