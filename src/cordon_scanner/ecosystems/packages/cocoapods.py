"""CocoaPods.

```
  Podfile        source, platform, target/abstract_target, pod "Name" (version, :git/:tag/:commit/
                 :branch, :path, :podspec, :subspecs, :configurations), plugin, pre/post_install
  *.podspec      dependency (and per subspec), deployment targets, prepare_command, script_phases,
                 vendored_frameworks
  Podfile.lock   PODS (subspecs folded into their pod), DEPENDENCIES, SPEC REPOS, EXTERNAL SOURCES,
                 CHECKOUT OPTIONS, SPEC CHECKSUMS, COCOAPODS
```

The Podfile and podspecs are Ruby, read statically like a Gemfile (`ecosystems/rubygems.py`).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.ecosystems.archive_shapes import NoArchive
from cordon_scanner.ecosystems.base import (
    BaseEcosystem,
    DeclaredDependency,
    LockEntry,
    LockGraph,
    Manifest,
)
from cordon_scanner.ecosystems.install_marks import ConsumerHooks, NoPrivateMark
from cordon_scanner.ecosystems.launchers import NoLauncher
from cordon_scanner.ecosystems.own_names import OwnName
from cordon_scanner.ecosystems.packages.rubygems import RubySource
from cordon_scanner.foundation.formats.scanned_json import ScannedJson
from cordon_scanner.foundation.models import Hook, Scope

if TYPE_CHECKING:
    from cordon_scanner.foundation.content import FileContent


class PodName:
    @staticmethod
    def root(name: str) -> str:
        """`SDWebImage/Core` -> `SDWebImage`: a subspec is part of its pod."""
        return name.split("/", 1)[0].strip()


class Podfile:
    OPENS: ClassVar[re.Pattern[str]] = re.compile(r"\bdo(?:\s*\|[^|]*\|)?\s*$")

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> Manifest:
        try:
            lines = RubySource.lines(content.text)
        except ValueError as exc:
            return BaseEcosystem._err(content, ecosystem, f"not a readable Podfile: {exc}")
        declared: dict[str, DeclaredDependency] = {}
        sources: list[str] = []
        hooks: list[Hook] = []
        depth = 0
        targets: list[str] = []
        test_targets: set[str] = set()
        for number, line in lines:
            if line == "end":
                depth -= 1
                if targets and len(targets) > depth:
                    targets.pop()
                if depth < 0:
                    return BaseEcosystem._err(
                        content, ecosystem, f"line {number}: `end` with no block open"
                    )
                continue
            head = re.match(r"^(\w+!?)", line)
            word = head.group(0) if head else ""
            opens = bool(Podfile.OPENS.search(line))
            if RubySource.opens_keyword_block(line) and not opens:
                # `def`, `if`, `unless` ...: a block, not a target; inside one, it is the target's.
                depth += 1
                if targets:
                    targets.append(targets[-1])
                continue
            if opens:
                depth += 1
                if word in ("target", "abstract_target"):
                    targets.append((RubySource.strings(line) or ["?"])[0])
                elif targets:
                    targets.append(targets[-1])  # another block inside the target
                if word in ("post_install", "pre_install", "post_integrate", "pre_integrate"):
                    hooks.append(
                        Hook(
                            kind="build",
                            path=content.path,
                            name=word,
                            command="Podfile hook (Ruby run by pod install)",
                            ecosystem=ecosystem,
                        )
                    )
                continue
            if word == "inherit!" and ":search_paths" in line and targets:
                # A test target's idiom: it links against the host app and adds only test pods.
                test_targets.add(targets[-1])
                continue
            Podfile._statement(
                word, line, sources, declared, hooks, content, ecosystem, targets, test_targets
            )
        if depth > 0:
            return BaseEcosystem._err(
                content, ecosystem, f"{depth} block(s) never closed with `end`"
            )
        return Manifest(
            path=content.path,
            ecosystem=ecosystem,
            dependencies=tuple(declared.values()),
            hooks=tuple(hooks),
            sources=tuple(sources),
        )

    @staticmethod
    def _statement(
        word: str,
        line: str,
        sources: list[str],
        declared: dict[str, DeclaredDependency],
        hooks: list[Hook],
        content: FileContent,
        ecosystem: str,
        targets: list[str],
        test_targets: set[str],
    ) -> None:
        """A source, platform, pod or plugin line, and the hooks and conditions it adds."""
        if word == "source":
            url = (RubySource.strings(line) or [""])[0]
            if url:
                sources.append(f"source {url}")
        elif word == "platform":
            found = re.match(r"platform\s+:(\w+)\s*,\s*['\"]([\d.]+)['\"]", line)
            if found:
                declared[f"platform:{found.group(1)}"] = DeclaredDependency(
                    name=found.group(1),
                    spec=f">= {found.group(2)}",
                    scope=Scope.PLATFORM,
                    field_name="platform",
                )
        elif word == "plugin":
            name = (RubySource.strings(line) or [""])[0]
            if name:
                declared[name] = DeclaredDependency(
                    name=name, spec="*", scope=Scope.TOOL, field_name="plugin"
                )
                hooks.append(
                    Hook(
                        kind="build",
                        path=content.path,
                        name=f"plugin {name}",
                        command="a CocoaPods plugin gem, loaded by pod install",
                        ecosystem=ecosystem,
                    )
                )
        elif word == "pod":
            found_pod = Podfile._pod(line, targets)
            if (
                found_pod is not None
                and targets
                and (targets[-1] in test_targets or re.search(r"(?:UI)?Tests$", targets[-1]))
            ):
                found_pod = DeclaredDependency(
                    name=found_pod.name,
                    spec=found_pod.spec,
                    scope=Scope.TEST,
                    field_name=found_pod.field_name,
                    platform=found_pod.platform,
                )
            if found_pod is not None:
                key = PodName.root(found_pod.name)
                existing = declared.get(key)
                if existing is None:
                    declared[key] = found_pod
                else:
                    # Two subspecs of one pod: one dependency, both subspecs as conditions.
                    declared[key] = DeclaredDependency(
                        name=key,
                        spec=existing.spec,
                        scope=existing.scope,
                        field_name=existing.field_name,
                        platform=tuple(dict.fromkeys((*existing.platform, *found_pod.platform))),
                    )

    @staticmethod
    def _pod(line: str, targets: list[str]) -> DeclaredDependency | None:
        literals = RubySource.strings(line.split(",", 1)[0])
        if not literals:
            return None
        name = literals[0]
        rest = line.split(",", 1)[1] if "," in line else ""
        positional = re.split(r":\w+\s*=>|\b\w+:\s", rest, maxsplit=1)[0]
        requirements = RubySource.strings(positional)
        conditions: list[str] = []
        if "/" in name:
            conditions.append(f"subspec {name.split('/', 1)[1]}")
        subspecs = re.search(r":subspecs\s*=>\s*\[([^\]]*)\]|subspecs:\s*\[([^\]]*)\]", line)
        if subspecs:
            conditions.extend(
                f"subspec {s}"
                for s in RubySource.strings(subspecs.group(1) or subspecs.group(2) or "")
            )
        configurations = re.search(
            r":configurations?\s*=>\s*\[?([^\]\n]*)\]?|configurations?:\s*\[?([^\]\n]*)\]?", line
        )
        if configurations:
            for value in RubySource.strings(
                configurations.group(1) or configurations.group(2) or ""
            ):
                conditions.append(f"configuration {value}")
        git = RubySource.option(line, "git")
        path = RubySource.option(line, "path")
        podspec = RubySource.option(line, "podspec")
        if git:
            reference = (
                RubySource.option(line, "commit")
                or RubySource.option(line, "tag")
                or RubySource.option(line, "branch")
            )
            spec = f"git+{git}" + (f"#{reference}" if reference else "")
        elif path:
            spec = f"path:{path}"
        elif podspec:
            spec = podspec if "://" in podspec else f"path:{podspec}"
        else:
            spec = ", ".join(requirements) or "*"
        return DeclaredDependency(
            name=PodName.root(name),
            spec=spec,
            field_name="pod" + (f" (target {targets[-1]})" if targets else ""),
            platform=tuple(conditions),
        )


class Podspec:
    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> Manifest:
        try:
            lines = RubySource.lines(content.text)
        except ValueError as exc:
            return BaseEcosystem._err(content, ecosystem, f"not a readable podspec: {exc}")
        if content.basename.endswith(".podspec.json"):
            return BaseEcosystem._err(content, ecosystem, "a JSON podspec is not read")
        opened = sum(1 for _, line in lines if re.search(r"\bdo\s*(?:\|[^|]*\|\s*)?$", line))
        closed = sum(1 for _, line in lines if re.match(r"\s*end\b", line))
        if opened > closed:
            # A podspec is one `Pod::Spec.new do |s| ... end` block: a block left open is a file
            # cut short, whatever it had declared before the cut.
            return BaseEcosystem._err(
                content, ecosystem, "a block is never closed: the file is cut short"
            )
        name = None
        declared: dict[str, DeclaredDependency] = {}
        hooks: list[Hook] = []
        # `s.test_spec 'Tests' do |test_spec|` and `s.app_spec ... do |app_spec|`: the block's own
        # variable carries its dependencies, which a test or a demo app needs and the pod does not.
        scoped: dict[str, Scope] = {}
        for _, line in lines:
            block = re.search(r"\.(test_spec|app_spec)\b.*\bdo\s*\|\s*(\w+)\s*\|", line)
            if block:
                scoped[block.group(2)] = Scope.TEST if block.group(1) == "test_spec" else Scope.DEV
            found = re.search(r"\.name\s*=\s*['\"]([^'\"]+)['\"]", line)
            if found and name is None:
                name = found.group(1)
            dependency = re.search(
                r"(?<!\w)(\w+)\.dependency\s*(?:\(\s*)?['\"]([^'\"]+)['\"](.*)$", line
            )
            if dependency:
                pod = PodName.root(dependency.group(2))
                if name and pod == name:
                    continue  # a subspec depending on a sibling subspec of the same pod
                scope = scoped.get(dependency.group(1), Scope.RUNTIME)
                key = pod if scope is Scope.RUNTIME else f"{scope.value}:{pod}"
                declared[key] = DeclaredDependency(
                    name=pod,
                    spec=", ".join(RubySource.strings(dependency.group(3))) or "*",
                    scope=scope,
                    field_name="dependency"
                    if scope is Scope.RUNTIME
                    else f"{dependency.group(1)}.dependency",
                )
            target = re.search(
                r"\.(ios|osx|macos|tvos|watchos|visionos)\.deployment_target\s*=\s*['\"]([\d.]+)['\"]",
                line,
            )
            if target:
                declared[f"platform:{target.group(1)}"] = DeclaredDependency(
                    name=target.group(1),
                    spec=f">= {target.group(2)}",
                    scope=Scope.PLATFORM,
                    field_name="deployment_target",
                )
            if re.search(r"\.prepare_command\s*=", line):
                command = " ".join(RubySource.strings(line))[:200]
                # Run by `pod install` on the machine of whoever installs the pod.
                hooks.append(
                    Hook(
                        kind="preinstall",
                        path=content.path,
                        name="prepare_command",
                        command=command,
                        ecosystem=ecosystem,
                    )
                )
            if re.search(r"\.script_phases?\s*=", line):
                hooks.append(
                    Hook(kind="build", path=content.path, name="script_phases", ecosystem=ecosystem)
                )
            if re.search(r"\.vendored_frameworks?\s*=", line):
                for framework in RubySource.strings(line):
                    hooks.append(
                        Hook(
                            kind="build",
                            path=content.path,
                            name=f"vendored framework {framework}",
                            ecosystem=ecosystem,
                        )
                    )
        return Manifest(
            path=content.path,
            ecosystem=ecosystem,
            name=name,
            dependencies=tuple(declared.values()),
            hooks=tuple(hooks),
        )


class PodfileLock:
    POD: ClassVar[re.Pattern[str]] = re.compile(r'^  - "?([^\s"(]+)"? \(([^)]+)\)(:?)$')
    EDGE: ClassVar[re.Pattern[str]] = re.compile(r'^    - "?([^\s"(]+)"?')

    #: A podspec inside an npm package: `.../node_modules/<package or @scope/package>/<path>`.
    NPM_PODSPEC: ClassVar[re.Pattern[str]] = re.compile(
        r"(?:^|[/!])node_modules/((?:@[\w.-]+/)?[\w.-]+)/((?:[\w.+-]+/)*[\w.+-]+\.podspec(?:\.json)?)$"
    )

    @staticmethod
    def npm_note(
        podspec: str, external: dict[str, dict[str, str]], pods: dict[str, Any]
    ) -> str | None:
        """For a podspec inside an npm package (React Native's third-party podspecs): the
        package, the podspec's path in it, and the versions of the pods installed from that
        package's own directory -- React Native's `React-Core` is `:path`ed there and versioned
        as the package. What `intel/upstream_advisories` reads the podspec from the registry by,
        and checks the version it declares against the one locked."""
        found = PodfileLock.NPM_PODSPEC.search(podspec)
        if not found:
            return None
        package, inside = found.group(1), found.group(2)
        root = podspec[: found.start(2)].rstrip("/")
        versions = sorted(
            {
                str(pods[pod]["version"])
                for pod, options in external.items()
                if pod in pods and options.get("path", "").rstrip("/") == root
            }
        )
        if not versions:
            return None
        return f"the podspec {inside} of the npm package {package}, at {' or '.join(versions)}"

    @staticmethod
    def is_trunk(repository: str | None) -> bool:
        """CocoaPods' public spec repository, however a lockfile names it: `trunk` (its CDN,
        since 1.7.2), the CDN's address, or the git repository it was before -- written
        `CocoaPods/Specs` or `cocoapods/specs`, with or without `.git`. None: a lockfile from
        before SPEC REPOS, when trunk was the only source."""
        if repository is None or repository == "trunk":
            return True
        normal = repository.lower().rstrip("/").removesuffix(".git")
        return normal in ("https://github.com/cocoapods/specs", "https://cdn.cocoapods.org")

    @staticmethod
    def sections(text: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        current = ""
        for raw in text.splitlines():
            if not raw.strip():
                continue
            if not raw.startswith(" "):
                current = raw.rstrip(":").split(":", 1)[0]
                out.setdefault(current, [])
                if ":" in raw and raw.split(":", 1)[1].strip():
                    out[current].append(raw.split(":", 1)[1].strip())
                continue
            out.setdefault(current, []).append(raw)
        return out

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> LockGraph:
        sections = PodfileLock.sections(content.text)
        if "PODS" not in sections:
            return LockGraph(path=content.path, ecosystem=ecosystem, parse_error="no PODS section")
        pods: dict[str, dict[str, object]] = {}
        current: str | None = None
        unreadable = 0
        for line in sections["PODS"]:
            found = PodfileLock.POD.match(line)
            if found:
                full, version = found.group(1), found.group(2)
                root = PodName.root(full)
                slot = pods.setdefault(
                    root, {"version": version, "subspecs": set(), "edges": set()}
                )
                if "/" in full:
                    slot["subspecs"].add(full.split("/", 1)[1])  # type: ignore[attr-defined]
                current = root
                continue
            edge = PodfileLock.EDGE.match(line)
            if edge and current is not None:
                target = PodName.root(edge.group(1))
                if target != current:
                    pods[current]["edges"].add(target)  # type: ignore[attr-defined]
                continue
            unreadable += 1
        if unreadable and not pods:
            return LockGraph(
                path=content.path,
                ecosystem=ecosystem,
                parse_error=f"{unreadable} PODS line(s) could not be read",
            )
        direct = {
            PodName.root(m.group(1))
            for m in (
                re.match(r'^  - "?([^\s"(]+)', line) for line in sections.get("DEPENDENCIES", [])
            )
            if m
        }
        repositories: dict[str, str] = {}
        repository = ""
        for line in sections.get("SPEC REPOS", []):
            # `trunk:` or a repository URL, which has colons of its own.
            header = re.match(r'^  "?(\S+?)"?:$', line)
            if header:
                repository = header.group(1)
                continue
            listed = re.match(r'^    - "?([^\s"]+)"?', line)
            if listed:
                repositories[listed.group(1)] = repository
        external: dict[str, dict[str, str]] = {}
        for section in ("EXTERNAL SOURCES", "CHECKOUT OPTIONS"):
            pod = ""
            for line in sections.get(section, []):
                header = re.match(r"^  \"?([^\":]+)\"?:$", line)
                if header:
                    pod = header.group(1)
                    continue
                option = re.match(r'^    :(\w+): "?([^"]+)"?$', line)
                if option and pod:
                    external.setdefault(pod, {})[option.group(1)] = option.group(2)
        checksums = {}
        for line in sections.get("SPEC CHECKSUMS", []):
            found_sum = re.match(r'^  "?([^\s":]+)"?: (\S+)$', line)
            if found_sum:
                checksums[found_sum.group(1)] = found_sum.group(2)
        entries = PodfileLock._entries(pods, external, repositories, checksums, direct)
        version = (sections.get("COCOAPODS") or [""])[0].strip()
        if version:
            entries.append(
                LockEntry(name="cocoapods", version=version, scope=Scope.TOOL, direct=True)
            )
        return LockGraph(path=content.path, ecosystem=ecosystem, entries=tuple(entries))

    @staticmethod
    def _entries(
        pods: dict[str, dict[str, object]],
        external: dict[str, dict[str, str]],
        repositories: dict[str, str],
        checksums: dict[str | Any, str | Any],
        direct: set[str],
    ) -> list[LockEntry]:
        """One entry per pod: its source repository or external location, subspecs and checksum."""
        entries: list[LockEntry] = []
        for name, slot in sorted(pods.items()):
            options = external.get(name, {})
            local = "path" in options
            resolved_from = None
            note: str | None = None
            if "git" in options:
                reference = (
                    options.get("commit") or options.get("tag") or options.get("branch") or ""
                )
                resolved_from = f"git+{options['git']}#{reference}"
            elif "podspec" in options:
                resolved_from = options["podspec"]
                note = PodfileLock.npm_note(options["podspec"], external, pods)
            elif not PodfileLock.is_trunk(repositories.get(name)):
                resolved_from = f"registry:{repositories[name]}"
            subspecs = sorted(slot["subspecs"])  # type: ignore[call-overload]
            checksum = checksums.get(name)
            entries.append(
                LockEntry(
                    name=name,
                    version=str(slot["version"]),
                    # SPEC CHECKSUMS: the SHA-1 of the podspec CocoaPods installed from.
                    integrity=f"sha1:{checksum}" if checksum and not local else None,
                    resolved_from=resolved_from,
                    direct=name in direct,
                    local=local,
                    dependencies=tuple(sorted(slot["edges"])),  # type: ignore[call-overload]
                    platform=tuple(f"subspec {s}" for s in subspecs),
                    note=note,
                )
            )
        return entries


class CocoaPodsEcosystem(BaseEcosystem):
    id = "cocoapods"
    consumer_hooks = ConsumerHooks(("prepare_command",))
    private_mark = NoPrivateMark(
        "a pod is published only by `pod trunk push`; a podspec has no field that marks it unpublishable"
    )
    own_name = OwnName(
        ("*.podspec", "*.podspec.json"),
        readers=(("*.podspec.json", "podspec_json"),),
        parsers=(("*.podspec.json", "podspec_json_manifest"),),
    )

    def identity_in_metadata(self) -> bool:
        """The release names itself in the metadata every published archive's checks read."""
        return True

    def release_manifest(self) -> re.Pattern[str] | None:
        """A pod's own `<name>.podspec.json`."""
        return re.compile(r"!(?:[^/!]+/)?[^/!]+\.podspec\.json$")

    def release_identity(
        self, path: str, text: str, found: re.Match[str]
    ) -> tuple[str, str] | None:
        document = ScannedJson.loads(text)
        if not isinstance(document, dict):
            return None
        name, version = document.get("name"), document.get("version")
        return (
            (name, version)
            if isinstance(name, str) and isinstance(version, str) and name and version
            else None
        )

    purl_type = "cocoapods"
    published_archive = NoArchive(
        "a pod is a podspec whose `source` names a git repository or an upstream archive; the spec repository publishes no archive of the pod (captured: cocoapods/podspec)"
    )
    mcp_launch = NoLauncher(
        "a pod is a library linked into an app, and `pod` has no command that runs one (https://guides.cocoapods.org/terminal/commands.html)"
    )
    manifest_globs: tuple[str, ...] = ("**/Podfile", "**/*.podspec")
    lockfile_globs: tuple[str, ...] = ("**/Podfile.lock",)
    registry_hosts: frozenset[str] = frozenset(
        {"cdn.cocoapods.org", "trunk.cocoapods.org", "github.com/CocoaPods/Specs"}
    )

    # -- the projects mcp writes for a package check (EcosystemProjects) ------------

    def pinned_project(self, pins: Sequence[tuple[str, str]]) -> dict[str, str] | None:
        """A Podfile.lock resolving these pods: `{path: content}`."""
        pods = "".join(f"  - {name} ({version})\n" for name, version in pins)
        direct = "".join(f"  - {name}\n" for name, _ in pins)
        return {"Podfile.lock": f"PODS:\n{pods}\nDEPENDENCIES:\n{direct}\nCOCOAPODS: 1.15.2\n"}

    def loose_project(self, names: Sequence[str]) -> dict[str, str] | None:
        """A Podfile naming these pods with no version: `{path: content}`."""
        pods = "".join(f"  pod '{name}'\n" for name in names)
        return {"Podfile": f"target 'Check' do\n{pods}end\n"}

    def normalize_name(self, name: str) -> str:
        return name.strip().lower()

    def parse_manifest(self, content: FileContent) -> Manifest:
        if content.basename.endswith((".podspec", ".podspec.json")):
            return Podspec.parse(content, self.id)
        return Podfile.parse(content, self.id)

    def parse_lockfile(self, content: FileContent) -> LockGraph:
        return PodfileLock.parse(content, self.id)


__all__ = ["CocoaPodsEcosystem", "PodName", "Podfile", "PodfileLock", "Podspec"]
