"""A published package's own metadata, read for every ecosystem that has one (`PackageIdentities.READERS`).

Each ecosystem publishes a file that names the package and says what it is: `Cargo.toml` in a crate, `composer.json`,
`pubspec.yaml`, a Maven `pom.xml`, a conda `info/index.json`, a Hex `metadata.config`, a CRAN `DESCRIPTION`, and so on.
One row of `ROWS` says where that file sits in the published archive and how to read it; the reader of a row returns
the same few facts (name, version, description, whether a source is named, how many runtime dependencies, whether
something runs on the installing machine). `name_risk` turns those into a `PackageIdentity`.

A format with no field for a fact says so (`Row.carries_description`, `Row.source_implied`), so its absence is not counted as
evidence: `go.mod` has no description, and a Go module's path is its source.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from cordon_scanner.foundation.formats.datayaml import DataYaml, DataYamlError
from cordon_scanner.foundation.formats.scanned_json import ScannedJson

MAX_TEXT: Final = 400_000

OWN: Final = "own"
"""The `Row.reader` of an ecosystem whose identity `PackageIdentities` reads itself."""


@dataclass(frozen=True, slots=True)
class Facts:
    """What one published metadata file says."""

    name: str
    version: str = ""
    description: str = ""
    source: bool = False
    dependencies: int = 0
    runs: bool = False
    hooks: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class Row:
    """Where one ecosystem's metadata file sits in its published archive and how it is read."""

    member: re.Pattern[str]
    """Matches the file's path inside the archive (after the last `!`)."""
    reader: str
    """The name of the `Readers` method that reads it."""
    carries_description: bool
    """Whether the format has a description field. Where it has none, a missing description is not evidence."""
    source_implied: bool
    """Whether the package's identity is its source (a Go module path, a git-hosted Swift package, a registry
    entry that points at the repository), so naming no repository is not evidence."""
    code: tuple[str, ...] = ()
    """The suffixes of this ecosystem's own code files, counted beside the common ones."""


class Text:
    """Small, bounded readings shared by the readers."""

    QUOTED: ClassVar[str] = r"""["']([^"'\n]{1,300})["']"""

    @staticmethod
    def directory(member: str) -> str:
        """The archive member's directory with its trailing slash, or empty at the top."""
        head = member.rpartition("/")[0]
        return f"{head}/" if head else ""

    @staticmethod
    def first(pattern: str, text: str, flags: int = re.M) -> str:
        found = re.search(pattern, text, flags)
        return found.group(1).strip() if found else ""

    @staticmethod
    def tag(text: str, name: str) -> str:
        found = re.search(rf"<{name}>([^<]{{0,4000}})</{name}>", text)
        return found.group(1).strip() if found else ""

    @staticmethod
    def mapping(value: object) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    @staticmethod
    def string(value: object) -> str:
        return value.strip() if isinstance(value, str) else ""

    @staticmethod
    def count(value: object) -> int:
        return len(value) if isinstance(value, (dict, list)) else 0

    @staticmethod
    def blocks(text: str, tag: str, limit: int = 0) -> list[str]:
        """The text between each `<tag>` and its first `</tag>`, found by plain search (one pass). An
        opening with no closing ends the search; a block longer than `limit` (when given) is skipped."""
        found: list[str] = []
        opening, closing, at = f"<{tag}>", f"</{tag}>", 0
        while (start := text.find(opening, at)) >= 0:
            start += len(opening)
            end = text.find(closing, start)
            if end < 0:
                break
            if not limit or end - start <= limit:
                found.append(text[start:end])
            at = end + len(closing)
        return found

    @staticmethod
    def without(text: str, tags: tuple[str, ...]) -> str:
        """`text` with every `<tag>...</tag>` block of each of `tags` removed."""
        for tag in tags:
            opening, closing = f"<{tag}>", f"</{tag}>"
            kept: list[str] = []
            at = 0
            while (start := text.find(opening, at)) >= 0:
                end = text.find(closing, start + len(opening))
                if end < 0:
                    break
                kept.append(text[at:start])
                at = end + len(closing)
            kept.append(text[at:])
            text = "".join(kept)
        return text

    @staticmethod
    def unparen(text: str) -> str:
        """`text` without each `( ... )` span (an opening with no closing stays)."""
        kept: list[str] = []
        at = 0
        while (start := text.find("(", at)) >= 0:
            end = text.find(")", start + 1)
            if end < 0:
                break
            kept.append(text[at:start])
            at = end + 1
        kept.append(text[at:])
        return "".join(kept)

    @staticmethod
    def words(text: str) -> list[str]:
        """The pieces of a comma- or space-separated list."""
        return text.replace(",", " ").split()

    @staticmethod
    def fields(
        text: str,
        keys: frozenset[str],
        *,
        folded: bool = False,
        indented: bool = False,
        more: int = 0,
    ) -> list[str]:
        """The value of each `key:` line, joined with up to `more` indented lines that continue it; a
        key is matched in lower case when `folded`, and may itself be indented when `indented`."""
        lines = text.splitlines()
        found: list[str] = []
        for number, line in enumerate(lines):
            key, colon, value = (line.lstrip(" \t") if indented else line).partition(":")
            if not colon or (key.lower() if folded else key) not in keys:
                continue
            parts = [value.strip()[:2000]]
            for after in lines[number + 1 : number + 1 + more]:
                if after[:1] not in (" ", "\t"):
                    break
                parts.append(after.strip()[:2000])
            found.append(" ".join(parts))
        return found

    @staticmethod
    def call_arguments(text: str, name: str) -> str:
        """What a `name(...)` call holds, up to its first `)` (at most 2000 characters), or empty."""
        for found in re.finditer(rf"\b{name}\(", text):
            end = text.find(")", found.end())
            if end >= 0 and end - found.end() <= 2000:
                return text[found.end() : end]
        return ""

    @staticmethod
    def formula_dependencies(text: str) -> int:
        """The `depends_on` lines of a Homebrew formula that are not build- or test-only."""
        count = 0
        for line in text.splitlines():
            body = line.lstrip(" \t")
            if len(body) == len(line) or not body.startswith("depends_on"):
                continue
            rest = body[len("depends_on") :]
            if rest[:1] in (" ", "\t") and not re.search(r"=>[ \t]*:(?:build|test)", rest):
                count += 1
        return count

    @staticmethod
    def go_requirements(text: str) -> int:
        """The `module version` lines of a go.mod: `require`d (or inside a block), the module path
        holding a dot and the version starting `v` and a digit, nothing after."""
        count = 0
        for line in text.splitlines():
            words = line.split()
            if words[:1] == ["require"]:
                words = words[1:]
            if (
                len(words) == 2
                and "." in words[0][1:-1]
                and words[1][:1] == "v"
                and words[1][1:2].isascii()
                and words[1][1:2].isdigit()
            ):
                count += 1
        return count

    @staticmethod
    def json(text: str) -> dict[str, Any]:
        try:
            return Text.mapping(ScannedJson.loads(text))
        except ValueError:
            return {}

    @staticmethod
    def toml(text: str) -> dict[str, Any]:
        try:
            return tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError):
            # S2: a file too nested to parse reads as no metadata; it only removes name evidence, and
            # the scan's own findings on the file still stand.
            return {}

    @staticmethod
    def yaml(text: str) -> dict[str, Any]:
        try:
            return Text.mapping(DataYaml.load(text))
        except (DataYamlError, RecursionError):
            # S2: as for TOML: unreadable means no metadata, never a verdict.
            return {}


class Readers:
    """One reader per format: the text of the file and the archive's paths in, `Facts` out (None when unreadable)."""

    @staticmethod
    def cargo(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        package = Text.mapping(Text.toml(text).get("package"))
        name = Text.string(package.get("name"))
        if not name:
            return None
        return Facts(
            name=name,
            version=Text.string(package.get("version")),
            description=Text.string(package.get("description")),
            source=bool(package.get("repository") or package.get("homepage")),
            dependencies=Text.count(Text.toml(text).get("dependencies")),
            runs=bool(package.get("build")) or f"{Text.directory(member)}build.rs" in paths,
        )

    @staticmethod
    def composer(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.json(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        require = Text.mapping(data.get("require"))
        return Facts(
            name=name,
            version=Text.string(data.get("version")),
            description=Text.string(data.get("description")),
            source=bool(data.get("homepage") or Text.mapping(data.get("support")).get("source")),
            dependencies=len(
                [k for k in require if k != "php" and not k.startswith(("ext-", "lib-"))]
            ),
            runs=Text.string(data.get("type")) == "composer-plugin",
        )

    @staticmethod
    def gomod(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        module = Text.first(r"^module[ \t]+(\S{1,300})", text)
        if not module:
            return None
        return Facts(
            name=module.strip('"`'),
            dependencies=Text.go_requirements(text),
        )

    @staticmethod
    def maven(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        own = Text.without(text[:MAX_TEXT], ("parent", "dependencyManagement", "build", "profiles"))
        head = Text.without(
            own, ("dependencies", "licenses", "developers", "contributors", "modules", "properties")
        )
        artifact = Text.tag(head, "artifactId")
        if not artifact:
            return None
        parent = Text.first(r"(?s)<parent>(.{0,2000}?)</parent>", text[:MAX_TEXT], 0)
        group = Text.tag(head, "groupId") or Text.tag(parent, "groupId")
        version = Text.tag(head, "version") or Text.tag(parent, "version")
        blocks = Text.blocks(own, "dependency", limit=2000)
        return Facts(
            name=f"{group}:{artifact}" if group else artifact,
            version=version,
            description=Text.tag(head, "description") or Text.tag(head, "name"),
            source=bool(Text.tag(head, "url") or re.search(r"<scm>", head)),
            dependencies=len([b for b in blocks if "<scope>test</scope>" not in b]),
        )

    @staticmethod
    def hex(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = Text.first(r'\{<<"name">>,\s*<<"([^"]{1,200})"(?:/utf8)?>>\}', text)
        if not name:
            return None
        return Facts(
            name=name,
            version=Text.first(r'\{<<"version">>,\s*<<"([^"]{1,100})"(?:/utf8)?>>\}', text),
            description=Text.first(
                r'\{<<"description">>,\s*<<"([^"]{0,2000})"(?:/utf8)?>>\}', text
            ),
            source=bool(re.search(r'\{<<"links">>,\s*\[\s*\{', text)),
            dependencies=len(re.findall(r'<<"requirement">>', text)),
            runs=bool(re.search(r'<<"build_tools">>,\s*\[\s*<<"(?:rebar3?|make)"', text)),
        )

    @staticmethod
    def pub(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.yaml(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        return Facts(
            name=name,
            version=str(data.get("version", "")),
            description=Text.string(data.get("description")),
            source=bool(data.get("homepage") or data.get("repository")),
            dependencies=Text.count(data.get("dependencies")),
        )

    @staticmethod
    def cocoapods(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        if not member.endswith(".json"):
            return Readers.podspec(text)
        data = Text.json(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        prepare = Text.string(data.get("prepare_command"))
        return Facts(
            name=name,
            version=Text.string(data.get("version")),
            description=Text.string(data.get("summary")) or Text.string(data.get("description")),
            source=bool(data.get("homepage") or data.get("source")),
            dependencies=Text.count(data.get("dependencies")),
            hooks=(("prepare_command", prepare),) if prepare else (),
        )

    @staticmethod
    def podspec(text: str) -> Facts | None:
        """A podspec written in Ruby, as a pod's source repository carries it (`s.name = 'X'`)."""

        def field(key: str) -> str:
            return Text.first(rf"(?m)^[ \t]*\w{{1,30}}\.{key}[ \t]*=[ \t]*{Text.QUOTED}", text)

        name = field("name")
        if not name:
            return None
        prepare = field("prepare_command")
        return Facts(
            name=name,
            version=field("version"),
            description=field("summary") or field("description"),
            source=bool(re.search(r"(?m)^[ \t]*\w{1,30}\.(?:homepage|source)[ \t]*=", text)),
            dependencies=len(re.findall(r"(?m)^[ \t]*\w{1,30}\.dependency[ \t]", text)),
            hooks=(("prepare_command", prepare),) if prepare else (),
        )

    @staticmethod
    def conda(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.json(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        return Facts(
            name=name,
            version=Text.string(data.get("version")),
            dependencies=Text.count(data.get("depends")),
        )

    @staticmethod
    def cran(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = Text.first(r"^Package:[ \t]*(\S+)", text)
        if not name:
            return None
        imports = ",".join(Text.fields(text, frozenset({"Depends", "Imports"}), more=20))
        packages = [p for p in Text.words(Text.unparen(imports)) if p != "R"]
        return Facts(
            name=name,
            version=Text.first(r"^Version:[ \t]*(\S+)", text),
            description=Text.first(r"^Title:[ \t]*(\S[^\n]*)", text),
            source=bool(Text.first(r"^(?:URL|BugReports):[ \t]*(\S+)", text)),
            dependencies=len(packages),
            runs=bool(re.search(r"(?m)^NeedsCompilation:[ \t]*yes", text)),
        )

    @staticmethod
    def hackage(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = Text.first(r"(?mi)^name:[ \t]*(\S+)", text)
        if not name:
            return None
        build = " ".join(
            Text.fields(text, frozenset({"build-depends"}), folded=True, indented=True)
        )
        needed = [p for p in Text.words(re.sub(r"[<>=^&|()][^,]{0,100}", "", build)) if p != "base"]
        return Facts(
            name=name.lower(),
            version=Text.first(r"(?mi)^version:[ \t]*(\S+)", text),
            description=Text.first(r"(?mi)^synopsis:[ \t]*(\S[^\n]*)", text),
            source=bool(re.search(r"(?mi)^(?:homepage|source-repository)\b", text)),
            dependencies=len(needed),
            runs=bool(re.search(r"(?mi)^build-type:[ \t]*(?:custom|configure|make)\b", text)),
        )

    @staticmethod
    def helm(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.yaml(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        return Facts(
            name=name,
            version=str(data.get("version", "")),
            description=Text.string(data.get("description")),
            source=bool(data.get("home") or data.get("sources")),
            dependencies=Text.count(data.get("dependencies")),
        )

    @staticmethod
    def ansible(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        info = Text.mapping(Text.json(text).get("collection_info"))
        name = Text.string(info.get("name"))
        if not name:
            return None
        namespace = Text.string(info.get("namespace"))
        return Facts(
            name=f"{namespace}.{name}" if namespace else name,
            version=Text.string(info.get("version")),
            description=Text.string(info.get("description")),
            source=bool(info.get("repository") or info.get("homepage")),
            dependencies=Text.count(info.get("dependencies")),
        )

    @staticmethod
    def julia(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.toml(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        return Facts(
            name=name,
            version=Text.string(data.get("version")),
            dependencies=Text.count(data.get("deps")),
        )

    @staticmethod
    def opam(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = (
            Text.first(rf"(?m)^name:[ \t]*{Text.QUOTED}", text)
            or Text.directory(member).strip("/").split("/")[-1].partition(".")[0]
        )
        if not name:
            return None
        depends = re.search(r"(?ms)^depends:[ \t]*\[(.{0,6000}?)\n\]", text)
        packages = (
            re.findall(r'^[ \t]*"([^"\n]{1,100})"', depends.group(1), re.M) if depends else []
        )
        return Facts(
            name=name,
            version=Text.first(rf"(?m)^version:[ \t]*{Text.QUOTED}", text),
            description=Text.first(rf"(?m)^synopsis:[ \t]*{Text.QUOTED}", text),
            source=bool(re.search(r"(?m)^(?:homepage|dev-repo):", text)),
            dependencies=len([p for p in packages if p not in ("ocaml", "dune")]),
            runs=True,
        )

    @staticmethod
    def vcpkg(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.json(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        description = data.get("description")
        version = next(
            (
                str(data[k])
                for k in ("version", "version-semver", "version-string", "version-date")
                if data.get(k)
            ),
            "",
        )
        return Facts(
            name=name,
            version=version,
            description=" ".join(description)
            if isinstance(description, list)
            else Text.string(description),
            source=bool(data.get("homepage")),
            dependencies=Text.count(data.get("dependencies")),
            runs=True,
        )

    @staticmethod
    def conan(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = Text.first(rf"(?m)^[ \t]+name[ \t]*=[ \t]*{Text.QUOTED}", text)
        if not name:
            return None
        return Facts(
            name=name,
            version=Text.first(rf"(?m)^[ \t]+version[ \t]*=[ \t]*{Text.QUOTED}", text),
            description=Text.first(
                rf"(?m)^[ \t]+description[ \t]*=[ \t]*\(?\s*{Text.QUOTED}", text
            ),
            source=bool(re.search(r"(?m)^[ \t]+(?:url|homepage)[ \t]*=", text)),
            dependencies=len(re.findall(r"\.requires\(|^[ \t]+requires[ \t]*=", text, re.M)),
            runs=True,
        )

    @staticmethod
    def bazel(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        module = Text.call_arguments(text, "module")
        name = Text.first(rf"\bname[ \t]*=[ \t]*{Text.QUOTED}", module)
        if not name:
            return None
        return Facts(
            name=name,
            version=Text.first(rf"\bversion[ \t]*=[ \t]*{Text.QUOTED}", module),
            dependencies=len(re.findall(r"\bbazel_dep\(", text)),
        )

    @staticmethod
    def homebrew(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        klass = Text.first(r"^class[ \t]+(\w{1,100})[ \t]*<[ \t]*Formula\b", text)
        if not klass:
            return None
        return Facts(
            name=re.sub(r"(?<!^)(?=[A-Z])", "-", klass).lower(),
            version=Text.first(rf"(?m)^[ \t]+version[ \t]+{Text.QUOTED}", text),
            description=Text.first(rf"(?m)^[ \t]+desc[ \t]+{Text.QUOTED}", text),
            source=bool(re.search(r"(?m)^[ \t]+(?:homepage|head)[ \t]", text)),
            dependencies=Text.formula_dependencies(text),
            runs=bool(re.search(r"(?m)^[ \t]+def install\b", text)),
        )

    @staticmethod
    def nix(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = Text.first(rf"(?m)^[ \t]*pname[ \t]*=[ \t]*{Text.QUOTED}", text)
        if not name:
            return None
        inputs = re.findall(
            r"(?s)(?:buildInputs|propagatedBuildInputs)[ \t]*=[ \t]*\[([^\]]{0,4000})\]", text
        )
        return Facts(
            name=name,
            version=Text.first(rf"(?m)^[ \t]*version[ \t]*=[ \t]*{Text.QUOTED}", text),
            description=Text.first(rf"(?m)^[ \t]*description[ \t]*=[ \t]*{Text.QUOTED}", text),
            source=bool(re.search(r"(?m)^[ \t]*(?:homepage|src)[ \t]*=", text)),
            dependencies=sum(len(b.split()) for b in inputs),
            runs=bool(re.search(r"(?m)^[ \t]*(?:build|install|configure)Phase[ \t]*=", text)),
        )

    @staticmethod
    def swift(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        name = Text.first(r'Package\([^"]{0,200}name:[ \t]*"([^"\n]{1,200})"', text, re.S)
        if not name:
            return None
        return Facts(
            name=name,
            dependencies=len(re.findall(r"\.package\(", text)),
            runs=bool(re.search(r"\.plugin\(", text)),
        )

    @staticmethod
    def actions(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.yaml(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        runs = Text.mapping(data.get("runs"))
        return Facts(
            name=name,
            description=Text.string(data.get("description")),
            dependencies=Text.count(runs.get("steps")),
            runs=True,
        )

    @staticmethod
    def vscode(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.json(text)
        name = Text.string(data.get("name"))
        if not name:
            return None
        publisher = Text.string(data.get("publisher"))
        return Facts(
            name=f"{publisher}.{name}" if publisher else name,
            version=Text.string(data.get("version")),
            description=Text.string(data.get("description")),
            source=bool(data.get("repository") or data.get("homepage")),
            dependencies=Text.count(data.get("dependencies")),
            runs=bool(data.get("main") or data.get("browser")),
        )


class Labelled:
    """The labels an image configuration carries (OCI, and the label-schema ones before them)."""

    TITLE: ClassVar[tuple[str, ...]] = ("org.opencontainers.image.title", "org.label-schema.name")
    DESCRIPTION: ClassVar[tuple[str, ...]] = (
        "org.opencontainers.image.description",
        "org.label-schema.description",
    )
    SOURCE: ClassVar[tuple[str, ...]] = (
        "org.opencontainers.image.source",
        "org.opencontainers.image.url",
        "org.opencontainers.image.documentation",
        "org.label-schema.vcs-url",
        "org.label-schema.url",
    )
    VENDOR: ClassVar[tuple[str, ...]] = (
        "org.opencontainers.image.vendor",
        "org.label-schema.vendor",
    )

    @staticmethod
    def pick(labels: dict[str, Any], keys: tuple[str, ...]) -> str:
        return next((Text.string(labels[k]) for k in keys if Text.string(labels.get(k))), "")


class ImageReaders:
    """The two readers whose subject is not a manifest file."""

    @staticmethod
    def image(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        data = Text.json(text)
        if "rootfs" not in data:
            return None
        labels = Text.mapping(Text.mapping(data.get("config")).get("Labels"))
        name = Labelled.pick(labels, Labelled.TITLE)
        if not name:
            return None
        return Facts(
            name=name,
            description=Labelled.pick(labels, Labelled.DESCRIPTION),
            source=bool(Labelled.pick(labels, Labelled.SOURCE)),
            runs=True,
        )

    @staticmethod
    def terraform(text: str, member: str, paths: frozenset[str]) -> Facts | None:
        """A provider's release zip holds one binary whose own name carries the provider and its version."""
        found = re.match(
            r"^terraform-provider-([a-z0-9][a-z0-9-]{0,100})(?:_v?(\d[^_/]{0,50}?)(?:_x\d{1,2})?)?(?:\.exe)?$",
            member,
        )
        if not found:
            return None
        return Facts(name=found.group(1), version=found.group(2) or "", runs=True)


class PublishedMetadata:
    """Where each ecosystem's own metadata file is, and how it is read."""

    ROWS: ClassVar[dict[str, Row]] = {
        "cargo": Row(re.compile(r"^[^/]+/Cargo\.toml$"), "cargo", True, False, (".rs",)),
        "composer": Row(re.compile(r"^(?:[^/]+/)?composer\.json$"), "composer", True, False),
        "gomod": Row(re.compile(r"^[^@]+@v[^/]+/go\.mod$"), "gomod", False, True),
        "maven": Row(
            re.compile(r"^(?:[^/]+\.pom|META-INF/maven/[^/]+/[^/]+/pom\.xml)$"),
            "maven",
            True,
            False,
            (".kt", ".scala", ".groovy"),
        ),
        "gradle": Row(
            re.compile(r"^(?:[^/]+\.pom|META-INF/maven/[^/]+/[^/]+/pom\.xml)$"),
            "maven",
            True,
            False,
            (".kt", ".scala", ".groovy"),
        ),
        "hex": Row(re.compile(r"^metadata\.config$"), "hex", True, False, (".ex", ".exs", ".erl")),
        "pub": Row(re.compile(r"^(?:[^/]+/)?pubspec\.yaml$"), "pub", True, False, (".dart",)),
        "cocoapods": Row(
            re.compile(r"^(?:[^/]+/)?[^/]+\.podspec(?:\.json)?$"),
            "cocoapods",
            True,
            False,
            (".m", ".swift", ".c"),
        ),
        "conda": Row(re.compile(r"^info/index\.json$"), "conda", False, True),
        "cran": Row(re.compile(r"^[^/]+/DESCRIPTION$"), "cran", True, False, (".r", ".c")),
        "hackage": Row(re.compile(r"^[^/]+/[^/]+\.cabal$"), "hackage", True, False, (".hs", ".c")),
        "helm": Row(re.compile(r"^[^/]+/Chart\.yaml$"), "helm", True, False),
        "ansible": Row(re.compile(r"^MANIFEST\.json$"), "ansible", True, False),
        "julia": Row(re.compile(r"^(?:[^/]+/)?Project\.toml$"), "julia", False, True, (".jl",)),
        "opam": Row(
            re.compile(r"^(?:.+/)?(?:opam|[^/]+\.opam)$"), "opam", True, False, (".ml", ".mli")
        ),
        "vcpkg": Row(
            re.compile(r"^(?:[^/]+/)?vcpkg\.json$"), "vcpkg", True, False, (".cpp", ".c", ".cmake")
        ),
        "conan": Row(
            re.compile(r"^(?:[^/]+/)?conanfile\.py$"), "conan", True, False, (".cpp", ".c")
        ),
        "bazel": Row(re.compile(r"^(?:[^/]+/)?MODULE\.bazel$"), "bazel", False, True, (".bzl",)),
        "homebrew": Row(re.compile(r"^(?:.+/)?[^/]+\.rb$"), "homebrew", True, False),
        "nix": Row(
            re.compile(r"^(?:[^/]+/)?(?:default|package)\.nix$"), "nix", True, False, (".nix",)
        ),
        "swift": Row(re.compile(r"^(?:[^/]+/)?Package\.swift$"), "swift", False, True, (".swift",)),
        "actions": Row(re.compile(r"^(?:[^/]+/){0,4}action\.ya?ml$"), "actions", True, True),
        "vscode": Row(re.compile(r"^extension/package\.json$"), "vscode", True, False),
        "image": Row(
            re.compile(r"^(?:blobs/sha256/[0-9a-f]{64}|[0-9a-f]{64}\.json)$"), "image", True, False
        ),
        "terraform": Row(
            re.compile(r"^terraform-provider-[^/.]+(?:_v?\d[^/]*)?(?:\.exe)?$"),
            "terraform",
            False,
            True,
        ),
        # These four are read by `PackageIdentities` itself (hooks, code bytes and install messages the generic
        # reader does not carry); they are listed so the table names where every ecosystem's identity comes from.
        "npm": Row(re.compile(r"^package/package\.json$"), OWN, True, False),
        "pypi": Row(
            re.compile(r"^(?:[^/]+/PKG-INFO|[^/]+\.dist-info/METADATA)$"), OWN, True, False
        ),
        "nuget": Row(re.compile(r"^[^/]+\.nuspec$"), OWN, True, False),
        "rubygems": Row(re.compile(r"^metadata\.gz$"), OWN, True, False),
    }
    """The ecosystems whose published archive carries one metadata file naming the package."""

    READ: ClassVar[tuple[str, ...]] = tuple(e for e, row in ROWS.items() if row.reader != OWN)
    """The ecosystems this module's readers read (the others name `OWN`)."""

    MODULE_REASON: ClassVar[str] = (
        "A Terraform module's archive is its `.tf` files, none of which names the module: the name is the registry "
        "address (namespace/name/provider) it is held under. A provider's release names itself and is read."
    )
    """Why a Terraform module, unlike a provider, has no metadata to read (the thing itself does not exist)."""

    @classmethod
    def kind(cls, member: str) -> str | None:
        """The ecosystem whose metadata file this archive member is, or None."""
        for ecosystem in cls.READ:
            if cls.ROWS[ecosystem].member.match(member):
                return ecosystem
        return None

    @classmethod
    def read(cls, ecosystem: str, text: str, member: str, paths: frozenset[str]) -> Facts | None:
        row = cls.ROWS[ecosystem]
        if row.reader == OWN:
            raise KeyError(f"{ecosystem} is read by PackageIdentities, not by this module")
        reader: Callable[[str, str, frozenset[str]], Facts | None] = getattr(
            ImageReaders if hasattr(ImageReaders, row.reader) else Readers, row.reader
        )
        try:
            return reader(text[:MAX_TEXT], member, paths)
        except (ValueError, RecursionError, KeyError, TypeError):
            # S2: a metadata file the reader cannot make sense of is no facts; name risk then has
            # less evidence to block on, never more.
            return None
