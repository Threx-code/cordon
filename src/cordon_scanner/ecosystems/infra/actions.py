"""GitHub Actions: the actions and reusable workflows a repository's CI runs, as dependencies.

```
  .github/workflows/*.yml   steps' `uses: owner/repo[/path]@ref`, jobs' `uses:` of a reusable
                            workflow (`owner/repo/.github/workflows/x.yml@ref`), local actions
                            (`./path`), and container images (`docker://image:tag`)
  action.yml                an action: composite (its steps' `uses:`), docker (`runs.image`), or
                            JavaScript (`runs.main`, with `pre` and `post`)
```

`uses: owner/repo@ref` fetches and runs that repository's code with the job's token and secrets.
The version is only what the ref pins exactly: a full `vX.Y.Z` tag, or the `# vX.Y.Z` comment
Dependabot and Renovate keep beside a commit SHA. A moving major tag (`@v4`) is left unresolved --
read as version 4 it would match every advisory fixed in 4.x, though the tag has long since moved
past the fix. A commit SHA is the record's integrity: the registry check compares it with the
commit the commented tag names, so a comment that does not match its commit is caught.

Workflow misconfiguration (expression injection, permissions, secrets) is the CI detectors' job;
this module reads dependencies only.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.ecosystems.archive_shapes import ActionArchive
from cordon_scanner.ecosystems.base import (
    BaseEcosystem,
    DeclaredDependency,
    LockGraph,
    Manifest,
)
from cordon_scanner.ecosystems.install_marks import ConsumerHooks, NoPrivateMark
from cordon_scanner.ecosystems.launchers import NoLauncher
from cordon_scanner.ecosystems.own_names import NoOwnName
from cordon_scanner.foundation.models import Hook, Scope

if TYPE_CHECKING:
    from typing import Any

    from cordon_scanner.foundation.content import FileContent


class ActionReference:
    """One `uses:` value, classified."""

    FULL_VERSION: ClassVar[re.Pattern[str]] = re.compile(
        r"^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)$"
    )
    SHA: ClassVar[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")
    WORKFLOW: ClassVar[re.Pattern[str]] = re.compile(
        r"^[^/]+/[^/]+/\.github/workflows/[^/@]+\.ya?ml$"
    )

    @staticmethod
    def spec(pin: str, comment: str | None) -> tuple[str, str | None]:
        """`(spec, commit)`: an exact version when the ref pins one, else a spec no version
        reading accepts; the commit when the ref is a SHA."""
        exact = ActionReference.FULL_VERSION.match(pin)
        if exact:
            return exact.group(1), None
        if ActionReference.SHA.match(pin.lower()):
            stated = ActionReference.FULL_VERSION.match(comment or "")
            return (stated.group(1) if stated else f"sha:{pin.lower()}"), pin.lower()
        # A moving tag or a branch: whatever it points at today.
        return f"ref:{pin}", None

    @staticmethod
    def declare(ref: str, comment: str | None, field_name: str) -> DeclaredDependency | None:
        if "${{" in ref:
            # Chosen at run time from an expression: nothing to resolve here.
            return None
        if ref.startswith(("./", "../")):
            return DeclaredDependency(
                name=ref.rstrip("/"),
                spec=f"path:{ref}",
                scope=Scope.BUILD,
                field_name=f"{field_name} (local action)",
            )
        if ref.startswith("docker://"):
            from cordon_scanner.ecosystems.infra.image import ImageReference

            # An image the job runs: read as the Docker client reads the reference, its digest the
            # pin it is.
            return ImageReference.declare(
                ref.removeprefix("docker://"),
                scope=Scope.BUILD,
                field_name=f"{field_name} (container)",
            )
        if "@" not in ref:
            return None
        target, _, pin = ref.rpartition("@")
        parts = [part for part in target.split("/") if part]
        if len(parts) < 2:
            return None
        repository = f"{parts[0]}/{parts[1]}"
        spec, commit = ActionReference.spec(pin, comment)
        reusable = bool(ActionReference.WORKFLOW.match(target))
        return DeclaredDependency(
            name=repository,
            spec=spec,
            scope=Scope.BUILD,
            field_name=f"{field_name} (reusable workflow)" if reusable else field_name,
            # An action in a subdirectory (`github/codeql-action/init`) or a reusable workflow is
            # the repository's code: advisories name the repository, the manifest names the path.
            alias=target if len(parts) > 2 else None,
            source=f"git+https://github.com/{repository}#{commit}" if commit else None,
            integrity=commit,
        )


class ActionsFile:
    USES: ClassVar[re.Pattern[str]] = re.compile(
        r"""(?m)^[ \t]*(?:-[ \t]+)?uses[ \t]*:[ \t]*["']?(?P<ref>[^\s"'#]+)["']?[ \t]*(?:#[ \t]*(?P<comment>\S+))?"""
    )
    RUNS_USING: ClassVar[re.Pattern[str]] = re.compile(
        r"""(?m)^[ \t]+using[ \t]*:[ \t]*["']?(?P<using>[A-Za-z0-9_\-]+)"""
    )
    IMAGE_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"""(?m)^[ \t]+(?P<key>container|image)[ \t]*:[ \t]*["']?(?P<image>(?!\$\{\{)[A-Za-z0-9][^\s"'#]*)["']?[ \t]*(?:#.*)?$"""
    )
    RUNS_IMAGE: ClassVar[re.Pattern[str]] = re.compile(
        r"""(?m)^[ \t]+image[ \t]*:[ \t]*["']?(?P<image>[^\s"'#]+)"""
    )

    JOB_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"""^(?P<indent>[ \t]+)["']?[A-Za-z_][\w-]*["']?[ \t]*:[ \t]*(?:#.*)?$"""
    )

    _RUN_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?P<indent>[ \t]*)(?:-[ \t]+)?run[ \t]*:[ \t]*(?P<style>[|>][-+]?)?[ \t]*(?P<inline>.*)$"
    )

    @staticmethod
    def run_blocks(text: str) -> list[str]:
        """Each step's `run:` command: an inline value, or a `|`/`>` block scalar's lines."""
        lines = text.splitlines()
        out: list[str] = []
        index = 0
        while index < len(lines) and len(out) < 200:
            found = ActionsFile._RUN_KEY.match(lines[index])
            index += 1
            if found is None:
                continue
            if not found["style"]:
                inline = found["inline"].strip().strip("'\"")
                if inline:
                    out.append(inline)
                continue
            key_indent = len(found["indent"]) + (
                2 if lines[index - 1].lstrip().startswith("-") else 0
            )
            body: list[str] = []
            while index < len(lines):
                line = lines[index]
                if line.strip() and len(line) - len(line.lstrip()) <= key_indent:
                    break
                body.append(line.strip())
                index += 1
            if any(body):
                out.append("\n".join(body))
        return out

    @staticmethod
    def block_scalar_lines(text: str) -> set[int]:
        """Line numbers inside a YAML block scalar (`run: |`, `script: >-`): text, not keys."""
        inside: set[int] = set()
        opener: int | None = None
        for number, line in enumerate(text.splitlines()):
            indent = len(line) - len(line.lstrip())
            if opener is not None:
                if not line.strip() or indent > opener:
                    inside.add(number)
                    continue
                opener = None
            if re.search(r":[ \t]*[|>][+-]?[0-9]?[ \t]*(?:#.*)?$", line):
                opener = indent
        return inside

    @staticmethod
    def incomplete_job(text: str) -> str | None:
        """A job GitHub would refuse: one with neither `steps` nor `uses` (a reusable workflow) --
        what a workflow cut short ends with. Read from the text's indentation rather than through
        a YAML reader: a strict reader refuses valid workflows a lenient one would read, and
        neither is GitHub's."""
        lines = text.splitlines()
        start = next(
            (i for i, line in enumerate(lines) if re.match(r"^jobs[ \t]*:[ \t]*(?:#.*)?$", line)),
            None,
        )
        if start is None:
            return None
        body: list[str] = []
        for line in lines[start + 1 :]:
            if line.strip() and not line.startswith((" ", "\t", "#")):
                break  # the next top-level key
            body.append(line)
        keys = [
            i for i, line in enumerate(body) if line.strip() and not line.lstrip().startswith("#")
        ]
        if not keys:
            return "a workflow whose `jobs` holds no job"
        indent = len(body[keys[0]]) - len(body[keys[0]].lstrip())
        jobs: list[list[str]] = []
        for line in body:
            found = ActionsFile.JOB_KEY.match(line)
            if found and len(found.group("indent")) == indent:
                jobs.append([])
            elif jobs:
                jobs[-1].append(line)
        if not jobs:
            return None  # written in a form this reading does not follow; not judged
        for job in jobs:
            if not any(re.match(r"^[ \t]+(?:steps|uses)[ \t]*:", line) for line in job):
                return "a job with neither steps nor uses"
            if ActionsFile.incomplete_step(job):
                return "a step with neither uses nor run"
        return None

    @staticmethod
    def incomplete_step(job: list[str]) -> bool:
        """A step GitHub would refuse: every item under `steps:` is a mapping (`- name: ...`). A
        bare word (`- na`) is what a file cut inside a step's first key leaves. Which keys a step
        has is not judged -- GitHub keeps adding kinds of step (`wait`, `background`)."""
        start = next(
            (
                i
                for i, line in enumerate(job)
                if re.match(r"^[ \t]+steps[ \t]*:[ \t]*(?:#.*)?$", line)
            ),
            None,
        )
        if start is None:
            return False
        steps: list[list[str]] = []
        indent: int | None = None
        for line in job[start + 1 :]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            current = len(line) - len(line.lstrip())
            item = re.match(r"^([ \t]*)-(?:[ \t]+|$)", line)
            if indent is None and item:
                indent = len(item.group(1))
            if indent is not None and current < indent:
                break
            if item and len(item.group(1)) == indent:
                steps.append([line])
            elif steps:
                steps[-1].append(line)
        # A YAML anchor may open a step (`- &CHECKOUT`, its keys below or after it) and an alias
        # may be one (`- *CHECKOUT`): koreader reuses its checkout step that way, and GitHub reads
        # anchors and aliases.
        mapping = re.compile(
            r"""^[ \t]*-(?:[ \t]*$"""
            r"""|[ \t]+[*&][\w-]+[ \t]*(?:#.*)?$"""
            r"""|[ \t]+(?:&[\w-]+[ \t]+)?(?:["'][^"']+["']|[\w-]+)[ \t]*:(?:[ \t]|$))"""
        )
        return any(not mapping.match(step[0]) for step in steps)

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> Manifest:
        # A Windows checkout's `\r\n`. The block-scalar and `steps:` patterns below are written
        # against `\n`, and with CRLF a local action's steps and a job's container went unread.
        # Only line ends change: line numbers are counted, never columns.
        text = content.text.replace("\r\n", "\n")
        # A workflow is a file directly in `.github/workflows/`: GitHub runs no file in a folder
        # below it, and elixir keeps composite actions there (`.github/workflows/ort/action.yml`),
        # which were refused as workflows without `jobs`. Inside an archive the member follows a `!`
        # (`JSON-1.13.4.tar.gz!.github/workflows/CI.yml`), and was read as an action.yml without `runs`.
        workflow = re.search(r"(?:^|[/!])\.github/workflows/[^/]+$", content.path) is not None
        if workflow and not re.search(r"(?m)^jobs[ \t]*:", text):
            return BaseEcosystem._err(content, ecosystem, "a workflow without `jobs`")
        if not workflow and not re.search(r"(?m)^runs[ \t]*:", text):
            return BaseEcosystem._err(content, ecosystem, "an action.yml without `runs`")
        if workflow and (incomplete := ActionsFile.incomplete_job(text)):
            return BaseEcosystem._err(content, ecosystem, incomplete)
        declared: list[DeclaredDependency] = []
        seen: set[tuple[str, str, str | None]] = set()
        scalars = ActionsFile.block_scalar_lines(text)
        # The line of each match, counted on from the last one rather than from the top: counting
        # from the top for every `uses:` made a long workflow's cost grow with its square.
        line, counted = 0, 0
        for match in ActionsFile.USES.finditer(text):
            line += text.count("\n", counted, match.start())
            counted = match.start()
            if line in scalars:
                # Text inside a `run: |` script (one that writes a workflow, say), not a step.
                continue
            # A job's `uses:` (a reusable workflow) and a step's are both read; the reference itself
            # says which kind it is.
            dependency = ActionReference.declare(match.group("ref"), match.group("comment"), "uses")
            if dependency is None:
                continue
            key = (dependency.name.lower(), dependency.spec, dependency.alias)
            if key in seen:
                continue
            seen.add(key)
            declared.append(dependency)
        if workflow:
            ActionsFile._job_images(text, scalars, declared)
        sources: list[str] = []
        hooks: list[Hook] = []
        if not workflow:
            using = ActionsFile.RUNS_USING.search(text)
            kind = using.group("using") if using else "unknown"
            required = {"docker": "image", "composite": "steps"}.get(
                kind, "main" if kind.startswith("node") else None
            )
            if required and not re.search(rf"(?m)^[ \t]+{required}[ \t]*:", text):
                # GitHub refuses an action without what its kind runs: what a file cut short is.
                return BaseEcosystem._err(
                    content, ecosystem, f"a {kind} action without `{required}`"
                )
            if kind == "composite" and not re.search(
                r"(?ms)^[ \t]+steps[ \t]*:[ \t]*(?:\[[ \t]*\S|(?:#[^\n]*)?\n(?:[ \t]*(?:#[^\n]*)?\n)*[ \t]+-)",
                text,
            ):
                return BaseEcosystem._err(
                    content, ecosystem, "a composite action whose steps hold no step"
                )
            ActionsFile._action_hooks(content, kind, text, hooks, ecosystem, sources)
            image = ActionsFile.RUNS_IMAGE.search(text) if kind == "docker" else None
            if image is not None:
                value = image.group("image")
                if value.startswith("docker://"):
                    container = ActionReference.declare(value, None, "runs.image")
                    if container is not None:
                        declared.append(container)
                elif value.rpartition("/")[2] == "Dockerfile":
                    # Built from a Dockerfile in the action's repository: read as source.
                    sources.append(f"container built from {value}")
                else:
                    # GitHub takes `docker://<image>` or a path to a file named Dockerfile, nothing
                    # else: a value that is neither is a file cut short, or not an action GitHub runs.
                    return BaseEcosystem._err(
                        content,
                        ecosystem,
                        "a container action image that is neither docker:// nor a Dockerfile",
                    )
        return Manifest(
            path=content.path,
            ecosystem=ecosystem,
            dependencies=tuple(declared),
            hooks=tuple(hooks),
            sources=tuple(sources),
        )

    @staticmethod
    def _job_images(text: str, scalars: set[int], declared: list[DeclaredDependency]) -> None:
        """A job's container and services: the images it runs on the runner, once each."""
        # A job's `container:` and its `services:` run as images on the runner.
        line, counted = 0, 0
        for found in ActionsFile.IMAGE_KEY.finditer(text):
            line += text.count("\n", counted, found.start())
            counted = found.start()
            if line in scalars:
                continue
            value = found.group("image")
            reference = value if value.startswith("docker://") else f"docker://{value}"
            container = ActionReference.declare(reference, None, found.group("key"))
            if container is not None and (container.name, container.spec) not in {
                (d.name, d.spec) for d in declared
            }:
                declared.append(container)

    @staticmethod
    def _action_hooks(
        content: FileContent,
        kind: str | Any,
        text: str,
        hooks: list[Hook],
        ecosystem: str,
        sources: list[str],
    ) -> None:
        """What an action runs: its pre, main and post steps and entrypoints as hooks, and how it runs as a source."""
        # A published action -- `action.yml` at the root of what was scanned, not a local
        # action under `.github/` -- runs on the runner of every workflow that uses it, with
        # that job's token and secrets: install-time code for its consumers, not its author's
        # CI. The reviewdog and Trivy action compromises (2025, 2026) ran their payload from
        # a composite step's `run:` and the script it named (review 98).
        # Inside a downloaded action archive the action sits under one wrapper directory
        # (`owner-repo-sha/action.yml`); in a checkout, a subdirectory's action.yml is the
        # repository's own local action, run by its own CI.
        member = content.path.rpartition("!")[2]
        depth = 1 if "!" in content.path else 0
        published = member.count("/") <= depth and "/.github/" not in f"/{member}"
        # Graded as CI, not as install-time code: running a tool it downloads and sending
        # results to a service is what a published action is for (review 98: marked as
        # consumer install, 305 of 2,978 benign actions blocked). What is read is the act
        # every compromised action measured shared -- a program decoded into an interpreter.
        kind_of_hook = "ci"
        if kind == "composite" and published:
            for index, run in enumerate(ActionsFile.run_blocks(text)):
                hooks.append(
                    Hook(
                        kind=kind_of_hook,
                        path=content.path,
                        name=f"steps-{index}",
                        command=run,
                        ecosystem=ecosystem,
                    )
                )
        # A JavaScript action's main, pre and post scripts (and a container action's
        # entrypoint) run in every job that uses the action, with that job's token.
        for stage in ("pre", "main", "post", "entrypoint", "pre-entrypoint", "post-entrypoint"):
            script = re.search(
                rf"""(?m)^[ \t]+{stage}[ \t]*:[ \t]*["']?(?P<script>[^\s"'#]+)""", text
            )
            if script and (kind.startswith("node") or kind == "docker"):
                hooks.append(
                    Hook(
                        kind=kind_of_hook,
                        path=content.path,
                        name=f"runs.{stage}",
                        command=script.group("script"),
                        ecosystem=ecosystem,
                    )
                )
        sources.append(
            f"{'composite' if kind == 'composite' else 'container' if kind == 'docker' else 'JavaScript' if kind.startswith('node') else kind} action ({kind})"
        )


class GitHubActionsEcosystem(BaseEcosystem):
    """The actions and reusable workflows a repository's CI runs."""

    id = "actions"
    consumer_hooks = ConsumerHooks(("steps-*",))
    private_mark = NoPrivateMark(
        "an action is published by pushing its repository; no field of action.yml marks it unpublishable"
    )
    own_name = NoOwnName(
        "an action is named by the repository it is published from (`owner/repo`), which no file of the action states; the `name:` in action.yml is a display title (captured: actions/checkout action.yml)"
    )

    def release_unnamed(self) -> str:
        """Why no member of this ecosystem's published archive names the release it is."""
        return "An action is a repository read at a ref: its archive holds `action.yml`, which names the action and no release, and the ref the workflow pins is the only version there is."

    def namespace(self, name: str, alias: str | None = None) -> str | None:
        return name.split("/", 1)[0] if "/" in name else None

    def is_ci_step(self, name: str) -> bool:
        return name.startswith("steps-")

    purl_type = "githubactions"
    published_archive = (ActionArchive(),)
    shipped_locks = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
    mcp_launch = NoLauncher(
        "an action runs only inside a workflow job on a GitHub runner (`uses:` in a workflow file); no command on a machine downloads one and runs it (https://docs.github.com/en/actions/sharing-automations/creating-actions/about-custom-actions)"
    )
    manifest_globs: tuple[str, ...] = (
        "**/.github/workflows/*.yml",
        "**/.github/workflows/*.yaml",
        "**/action.yml",
        "**/action.yaml",
    )
    lockfile_globs: tuple[str, ...] = ()
    registry_hosts: frozenset[str] = frozenset({"github.com"})
    records_integrity = False
    """A tag records no hash; a commit SHA pins one, and is kept as the record's integrity."""

    # -- the projects mcp writes for a package check (EcosystemProjects) ------------

    def pinned_project(self, pins: Sequence[tuple[str, str]]) -> dict[str, str] | None:
        """A workflow using these actions at these refs: `{path: content}`."""
        steps = "".join(f"      - uses: {name}@{version}\n" for name, version in pins)
        return {
            ".github/workflows/check.yml": (
                f"on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"
            )
        }

    def loose_project(self, names: Sequence[str]) -> dict[str, str] | None:
        """An action is used at a ref, so a name alone is no project."""
        raise ValueError("an action is used at a version: a tag, a branch or a commit")

    def normalize_name(self, name: str) -> str:
        return name.strip().lower()

    def is_registry_host(self, url: str | None) -> bool:
        """An action's repository on github.com is where actions come from: the registry."""
        if url and re.match(r"^(?:git\+)?https://github\.com/", url):
            return True
        return super().is_registry_host(url)

    def parse_manifest(self, content: FileContent) -> Manifest:
        return ActionsFile.parse(content, self.id)

    def parse_lockfile(self, content: FileContent) -> LockGraph:
        return LockGraph(path=content.path, ecosystem=self.id)


__all__ = ["ActionReference", "ActionsFile", "GitHubActionsEcosystem"]
