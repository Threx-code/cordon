"""Homebrew: Brewfiles, and the formulae and casks a tap is made of.

```
  Brewfile            tap (with a custom remote), brew (with args and options, tap-qualified
                      names), cask, mas (with its App Store id), vscode, whalebrew -- what
                      `brew bundle` installs, at whatever version is current: a Brewfile pins
                      nothing
  Brewfile.lock.json  the versions (and bottle checksums) `brew bundle` recorded, in releases
                      that wrote one
  Formula/*.rb        a formula: its source url and sha256 (in `stable do` or at the top), head,
                      depends_on (with => :build / :test / :optional / :recommended), on_macos /
                      on_linux / on_arm / on_intel blocks, uses_from_macos, resources and patches
                      with their checksums, bottle checksums, and `def install`
  Cellar/<name>/<version>/INSTALL_RECEIPT.json
                      an installed keg: whether it was installed on request or as a dependency,
                      its tap, and its runtime dependencies at the versions installed (the
                      closure; `declared_directly` marks the formula's own)
  Casks/*.rb          a cask: version, sha256 (or :no_check), url, depends_on formula / cask,
                      and the preflight / postflight / installer scripts it runs
```

Formulae and casks are Ruby; nothing here evaluates them. They are read line by line for the
declarations above, which is the form Homebrew's own style requires them to be written in.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.ecosystems.archive_shapes import BottleArchive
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
from cordon_scanner.foundation.models import Hook, Scope

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping
    from re import Match
    from typing import Any

    from cordon_scanner.foundation.content import FileContent


STRING = r'"((?:[^"\\]|\\.)*)"'


class Ruby:
    """The few Ruby forms Homebrew's DSL is written in."""

    BLOCK_OPEN: ClassVar[re.Pattern[str]] = re.compile(r"\bdo(?:\s*\|[^|]*\|)?\s*(?:#.*)?$")
    #: A keyword that opens a block `end` closes: at the start of a statement, or where Ruby reads
    #: an expression -- after `=`, `<<`, `||`, `&&`, an opening bracket or a comma (curl's formula:
    #: `args << if OS.mac?` ... `end`). After a statement, or after `return`, it is a modifier:
    #: git's `return unless OS.mac?`.
    KEYWORD_OPEN: ClassVar[re.Pattern[str]] = re.compile(
        r"(?:^|(?:[=(\[{,]|<<|\|\||&&)\s*)"
        r"(?:class|module|def|if|unless|case|begin|while|until)\b"
    )

    @staticmethod
    def opens_block(stripped: str) -> bool:
        """Whether a line opens a block a later `end` closes: a `do` block, or a keyword one not
        closed on the same line and not Ruby 3's endless `def name = expr`."""
        if Ruby.BLOCK_OPEN.search(stripped):
            return True
        # A keyword inside a string is not code: aws-sso-util's desc says "..., until AWS ...".
        # (`do` is read on the line as written: a regex literal may hold a quote, bash's
        # `scan(/["' >]/).each do |match|`.)
        if not Ruby.KEYWORD_OPEN.search(Ruby.unquoted(stripped)) or re.search(
            r"(?:^|[\s;])end\s*$", stripped
        ):
            return False
        return not re.match(r"^def\s+[\w.?!]+(?:\([^)]*\)\s*|\s+)=(?![=~>])", stripped)

    @staticmethod
    def lines(text: str) -> Iterator[tuple[int, str]]:
        """`(number, code)`, comments dropped -- a `#` outside a string -- and a single-quoted
        literal written as the double-quoted one it equals (`brew 'jq'` is `brew "jq"`). A
        heredoc's body (`<<~EOS` to `EOS`) is text, not code: python's formula writes Python in
        one, whose `if ...:` lines are no Ruby block. Nor is anything after `__END__`."""
        pending: list[tuple[bool, str]] = []
        for number, raw in enumerate(text.splitlines(), start=1):
            if raw.rstrip() == "__END__" and not pending:
                # The rest is the file's DATA (`patch :DATA`'s diff), not code.
                return
            if pending:
                indented, terminator = pending[0]
                if (raw.strip() if indented else raw.rstrip()) == terminator:
                    pending.pop(0)
                continue
            code = Ruby.strip_comment(raw).rstrip()
            if code.strip():
                pending = Ruby.heredocs(code) if "<<" in code else []
                yield number, Ruby.double_quoted(code)

    #: `<<~EOS`, `<<-EOS`, `<<EOS`: an uppercase identifier, which `args << "x"` never is.
    HEREDOC: ClassVar[re.Pattern[str]] = re.compile(r"<<([~-]?)([A-Z_][A-Z0-9_]*)\b")
    #: `<<~'EOS'`, `<<~"EOS"`: the quoted forms.
    HEREDOC_QUOTED: ClassVar[re.Pattern[str]] = re.compile(r"<<([~-]?)(['\"])([A-Z_][A-Z0-9_]*)\2")

    @staticmethod
    def heredocs(code: str) -> list[tuple[bool, str]]:
        """`(indented terminator, terminator)` of each heredoc a line opens, in order. A bare
        marker counts only outside string literals (`"<<EOS"` in a string opens none)."""
        found = [
            (match.start(), match.group(1) != "", match.group(2))
            for match in Ruby.HEREDOC.finditer(Ruby.unquoted(code))
        ]
        found += [
            (match.start(), match.group(1) != "", match.group(3))
            for match in Ruby.HEREDOC_QUOTED.finditer(code)
        ]
        return [(indented, name) for _, indented, name in sorted(found)]

    @staticmethod
    def unquoted(code: str) -> str:
        """The code outside string literals (each literal emptied), so that `"<<EOS"` written in a
        string opens no heredoc."""
        out: list[str] = []
        quote = ""
        for index, char in enumerate(code):
            if quote:
                if char == quote and code[index - 1] != "\\":
                    quote = ""
                    out.append(char)
                continue
            if char in "\"'":
                quote = char
            out.append(char)
        return "".join(out)

    @staticmethod
    def double_quoted(code: str) -> str:
        """Each single-quoted literal outside a double-quoted one, double-quoted."""
        out: list[str] = []
        quote = ""
        for char in code:
            if quote == '"':
                if char == '"' and not (out and out[-1] == "\\"):
                    quote = ""
            elif quote == "'":
                if char == "'":
                    quote, char = "", '"'
                elif char == '"':
                    char = '\\"'
            elif char == '"':
                quote = '"'
            elif char == "'":
                quote, char = "'", '"'
            out.append(char)
        return "".join(out)

    @staticmethod
    def strip_comment(line: str) -> str:
        quote = ""
        for index, char in enumerate(line):
            if quote:
                if char == "\\":
                    continue
                if char == quote:
                    quote = ""
            elif char in "\"'":
                quote = char
            elif char == "#" and not line[index:].startswith("#{"):
                return line[:index]
        return line

    @staticmethod
    def balanced(text: str) -> bool:
        """`do` / `end` (and `class` / `def` / `if` openers ending with `end`) close: a Ruby file
        cut short does not."""
        depth = 0
        for _number, line in Ruby.lines(text):
            stripped = line.strip()
            if Ruby.opens_block(stripped):
                depth += 1
            if re.match(r"^end\b", stripped):
                depth -= 1
        return depth == 0


class Formula:
    """Formula/<name>.rb."""

    DEPENDS: ClassVar[re.Pattern[str]] = re.compile(
        rf"^\s*depends_on\s+{STRING}(?:\s*=>\s*(?P<tags>\[[^\]]*\]|:\w+))?"
    )
    USES: ClassVar[re.Pattern[str]] = re.compile(
        rf"^\s*uses_from_macos\s+{STRING}(?:\s*=>\s*(?P<tags>\[[^\]]*\]|:\w+))?"
    )
    FIELD: ClassVar[re.Pattern[str]] = re.compile(rf"^\s*(url|sha256|version|mirror)\s+{STRING}")
    SCOPES: ClassVar[dict[str, Scope]] = {
        ":build": Scope.BUILD,
        ":test": Scope.TEST,
        ":optional": Scope.OPTIONAL,
        ":recommended": Scope.RUNTIME,
    }
    CONDITIONS: ClassVar[dict[str, str]] = {
        "on_macos": "macos",
        "on_linux": "linux",
        "on_arm": "arm",
        "on_intel": "intel",
        "head": "head build",
    }

    @staticmethod
    def _def_hook(name: str, path: str, ecosystem: str) -> Hook:
        """The `def install` / `def post_install` a formula runs when it is built."""
        return Hook(
            kind="build",
            path=path,
            name=f"formula {name}",
            command=f"def {name}",
            ecosystem=ecosystem,
        )

    @staticmethod
    def _system_hook(
        stripped: str, stack: list[str], last_def: str, path: str, ecosystem: str
    ) -> Hook | None:
        """A `system "cmd", args` call inside `def install` or `def post_install`: what `brew install` runs on the machine of
        whoever installs the formula."""
        call = re.match(r"^system\s(.*)", stripped)
        if not call or "def" not in stack or last_def not in ("install", "post_install"):
            return None
        words = re.findall(r'"([^"\n]*)"', call.group(1))
        return Hook(
            kind="build",
            path=path,
            name="system",
            command=" ".join(words)[:400],
            ecosystem=ecosystem,
        )

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> Manifest:
        text = content.text
        declared_class = re.search(
            r"^class\s+(\w+)\s*<\s*(?:Portable)?Formula\b", text, re.MULTILINE
        )
        if declared_class is None:
            return BaseEcosystem._err(
                content, ecosystem, "a formula without its `class ... < Formula`"
            )
        if not Ruby.balanced(text):
            return BaseEcosystem._err(content, ecosystem, "a formula whose blocks do not close")
        declared: list[DeclaredDependency] = []
        sources: list[str] = []
        hooks: list[Hook] = []
        stack: list[str] = []
        pending: dict[str, str] = {}
        version: str | None = None
        last_def = ""
        for _number, line in Ruby.lines(text):
            stripped = line.strip()
            opener = re.match(
                r"^(on_\w+|head|stable|resource|patch|bottle|livecheck|test|def|service)\b(?:\s+(?:\"([^\"]*)\"|:?\w+))?",
                stripped,
            )
            if opener and (Ruby.BLOCK_OPEN.search(stripped) or stripped.startswith("def ")):
                kind = opener.group(1)
                stack.append(
                    f"{kind}:{opener.group(2) or ''}" if kind in ("resource", "patch") else kind
                )
                if kind == "def":
                    last_def = stripped.split()[1].split("(")[0]
                    if last_def in ("install", "post_install"):
                        hooks.append(Formula._def_hook(last_def, content.path, ecosystem))
                pending = {}
                continue
            if Ruby.opens_block(stripped) and not stripped.startswith("class "):
                # Any other block -- `if` ... `end`, `Dir.glob do` -- so that its `end` closes it
                # and not the named block around it. The class itself is the top level.
                stack.append("block")
                continue
            if re.match(r"^end\b", stripped):
                if stack:
                    Formula._close_block(stack, pending, declared)
                    pending = {}
                continue
            if any(s in ("test", "livecheck", "def", "service") for s in stack):
                hook = Formula._system_hook(stripped, stack, last_def, content.path, ecosystem)
                if hook is not None:
                    hooks.append(hook)
                continue
            head = re.match(rf"^head\s+{STRING}", stripped) if not stack else None
            if head:
                # The one-line form of `head do ... end`.
                branch = re.search(r'branch:\s*"([^"]+)"', stripped)
                sources.append(
                    f"head {head.group(1)}" + (f" ({branch.group(1)})" if branch else "")
                )
                continue
            field = Formula.FIELD.match(stripped)
            if field and stack and stack[-1].startswith(("resource:", "patch:")):
                pending[field.group(1)] = field.group(2)
                continue
            if field and "bottle" not in stack:
                if "head" in stack and field.group(1) == "url":
                    branch = re.search(r'branch:\s*"([^"]+)"', stripped)
                    sources.append(
                        f"head {field.group(2)}" + (f" ({branch.group(1)})" if branch else "")
                    )
                elif field.group(1) == "url":
                    sources.append(f"source {field.group(2)}")
                elif field.group(1) == "sha256":
                    sources.append(f"source sha256 {field.group(2)}")
                elif field.group(1) == "version":
                    version = field.group(2)
                continue
            depends = Formula.DEPENDS.match(stripped) or Formula.USES.match(stripped)
            Formula._depends(depends, stack, stripped, declared)
        name, version = Formula._bottles_and_version(text, sources, content, version)
        return Manifest(
            path=content.path,
            ecosystem=ecosystem,
            name=name,
            version=version,
            dependencies=tuple(declared),
            hooks=tuple(hooks),
            sources=tuple(sources),
        )

    @staticmethod
    def _close_block(
        stack: list[str], pending: dict[str, str], declared: list[DeclaredDependency]
    ) -> None:
        """An end line: the block it closes, and what a closed resource or patch block declares."""
        closed = stack.pop()
        if closed.startswith(("resource:", "patch:")) and pending.get("url"):
            kind, _, name = closed.partition(":")
            # A resource by its name; a patch, which has none, by the file it fetches.
            label = name or pending["url"].rstrip("/").rsplit("/", 1)[-1]
            declared.append(
                DeclaredDependency(
                    name=label,
                    spec=pending["url"],
                    scope=Scope.BUILD,
                    field_name=kind,
                    integrity=f"sha256:{pending['sha256']}" if pending.get("sha256") else None,
                    platform=Formula.conditions(stack),
                )
            )

    @staticmethod
    def _depends(
        depends: Match[str] | None,
        stack: list[str],
        stripped: str,
        declared: list[DeclaredDependency],
    ) -> None:
        """A depends_on or uses_from_macos line: the dependency, in its scope, under its conditions."""
        if depends:
            tags = depends.group("tags") or ""
            scope = next((s for t, s in Formula.SCOPES.items() if t in tags), Scope.RUNTIME)
            conditions = Formula.conditions(stack)
            if stripped.lstrip().startswith("uses_from_macos"):
                # On macOS the system provides it; elsewhere Homebrew installs it.
                conditions = (*conditions, "linux (macOS provides it)")
            trailing = re.search(r"\bif\s+(.+)$", stripped)
            if trailing:
                conditions = (*conditions, trailing.group(1).strip())
            declared.append(
                DeclaredDependency(
                    name=depends.group(1),
                    spec="*",
                    scope=scope,
                    field_name="uses_from_macos"
                    if stripped.lstrip().startswith("uses_from_macos")
                    else "depends_on",
                    platform=conditions,
                    note="Homebrew installs the formula's current version: a formula pins nothing it depends on",
                )
            )

    @staticmethod
    def _bottles_and_version(
        text: str, sources: list[str], content: FileContent, version: str | None
    ) -> tuple[str, str | None]:
        """The bottles the formula pours, and its version, from the url when no version line gives it."""
        bottles = len(
            re.findall(
                r'^\s*sha256\s+(?:cellar:\s*\S+\s*,?\s*)?\w+:\s*"[0-9a-f]{64}"', text, re.MULTILINE
            )
        )
        if bottles:
            sources.append(f"bottles for {bottles} platform(s), each with its sha256")
        name = content.basename.removesuffix(".rb")
        if not version:
            found = re.search(
                r'^[^\S\n]*url\s+"(?=[^"]*")(?:[^"]*(?=/[^"/]*"))?[^"/]*?[-_/](?:v)?(\d+(?:\.\d+)+)[^"/]*"',
                text,
                re.MULTILINE,
            )
            version = found.group(1) if found else None
        return name, version

    @staticmethod
    def conditions(stack: list[str]) -> tuple[str, ...]:
        return tuple(Formula.CONDITIONS[s] for s in stack if s in Formula.CONDITIONS)


class NotRunAtInstall:
    """The parts of a formula or cask that `brew install` never runs (review 98, FP-13).

    The whole file is an install hook, because `install` and `post_install` -- and a cask's
    `preflight` and `postflight` -- run at install time. These do not: `service` is started later,
    by `brew services`, if the user asks; `test` runs under `brew test`; `livecheck` and `bottle`
    are metadata, as are `desc`, `homepage` and `license`, strings brew shows and never fetches
    (`homepage "https://github.com/xmrig/xmrig"` is not mining); `caveats` is text printed to the user; a cask's `uninstall`, `zap` and
    `uninstall_*flight` run at removal. `liquidprompt`'s caveats telling the user to add a line to
    `~/.bash_profile` read as an install script planting persistence, and blocked it.
    """

    BLOCKS: ClassVar[re.Pattern[str]] = re.compile(
        r"^(service|test|livecheck|bottle|caveats|uninstall|zap|uninstall_preflight|"
        r"uninstall_postflight|desc|homepage|license)\b"
    )
    CAVEATS_HEREDOC: ClassVar[re.Pattern[str]] = re.compile(
        r"^\s*(?:def\s+)?caveats\s*(?:\(\s*\)\s*)?(?:=\s*)?<<[~-]?['\"]?([A-Z_][A-Z0-9_]*)"
    )

    @staticmethod
    def spans(text: str) -> list[tuple[int, int]]:
        """`(first line, last line)` of each such block."""
        out: list[tuple[int, int]] = []
        stack: list[tuple[str | None, int]] = []
        raw = text.splitlines()
        for number, line in Ruby.lines(text):
            stripped = line.strip()
            heredoc = NotRunAtInstall.CAVEATS_HEREDOC.match(line)
            if heredoc is not None and not stripped.startswith("def "):
                # `caveats <<~EOS` in a cask: the statement runs to the heredoc's terminator.
                terminator = heredoc.group(1)
                last = next(
                    (i for i in range(number, len(raw)) if raw[i].strip() == terminator), number - 1
                )
                out.append((number, last + 1))
                continue
            named = NotRunAtInstall.BLOCKS.match(stripped)
            if stripped.startswith("def "):
                # The method's name alone: `def caveats; <<~EOS` is how most formulas write it, and
                # read as `caveats;` the text it prints was taken for install code (review 98: 26
                # formulas in one tap, each "add this line to your ~/.zshrc").
                head = re.match(r"[A-Za-z_]\w*[?!]?", stripped[4:].lstrip())
                name = head.group(0) if head else ""
                stack.append(("caveats" if name == "caveats" else None, number))
                continue
            if named and Ruby.BLOCK_OPEN.search(stripped):
                stack.append((named.group(1), number))
                continue
            if named and named.group(1) != "test":
                # The statement form, `zap trash: [...]` or `uninstall launchctl: "..."`: one
                # call whose arguments run until its brackets close. The paths in it are what
                # removal deletes (review 98: a cask's `~/Library/LaunchAgents/*.plist`).
                depth, last = 0, number - 1
                for index in range(number - 1, len(raw)):
                    depth += sum(raw[index].count(c) for c in "([{")
                    depth -= sum(raw[index].count(c) for c in ")]}")
                    last = index
                    if depth <= 0:
                        break
                out.append((number, last + 1))
                continue
            if Ruby.opens_block(stripped) and not stripped.startswith("class "):
                stack.append((None, number))
                continue
            if re.match(r"^end\b", stripped) and stack:
                kind, first = stack.pop()
                if kind is not None:
                    out.append((first, number))
        return out


class Cask:
    """Casks/<token>.rb."""

    SCRIPTS: ClassVar[tuple[str, ...]] = (
        "preflight",
        "postflight",
        "uninstall_preflight",
        "uninstall_postflight",
    )

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> Manifest:
        text = content.text
        token = re.search(rf"^cask\s+{STRING}\s+do\b", text, re.MULTILINE)
        if token is None:
            return BaseEcosystem._err(content, ecosystem, 'a cask without its `cask "..." do`')
        if not Ruby.balanced(text):
            return BaseEcosystem._err(content, ecosystem, "a cask whose blocks do not close")
        version = re.search(rf"^\s*version\s+(?:{STRING}|:latest)", text, re.MULTILINE)
        url = re.search(rf"^\s*url\s+{STRING}", text, re.MULTILINE)
        sources: list[str] = []
        if url:
            shown = (
                url.group(1).replace("#{version}", version.group(1))
                if version and version.group(1)
                else url.group(1)
            )
            sources.append(f"download {shown}")
        checksums = re.findall(r'^\s*sha256\s+(?:"([0-9a-f]{64})"|(:no_check))', text, re.MULTILINE)
        if any(no_check for _digest, no_check in checksums):
            sources.append(
                "download with no checksum (sha256 :no_check): whatever the URL serves is installed"
            )
        elif checksums:
            sources.append(f"download sha256 for {len(checksums)} variant(s)")
        declared: list[DeclaredDependency] = []
        for kind, names in re.findall(
            r"^\s*depends_on\s+(formula|cask):\s*(.+)$", text, re.MULTILINE
        ):
            for name in re.findall(STRING, names):
                declared.append(
                    DeclaredDependency(
                        name=name,
                        spec="*",
                        field_name=f"depends_on {kind}",
                        note=f"Homebrew installs the {kind}'s current version: a cask pins nothing it depends on",
                    )
                )
        # `depends_on macos: ">= :sonoma"`, or `depends_on :macos` for any release of it.
        macos = re.search(
            r'^\s*depends_on\s+(?:macos:\s*"?([^"\n]+)"?|:macos\b)', text, re.MULTILINE
        )
        if macos:
            declared.append(
                DeclaredDependency(
                    name="macos",
                    spec=(macos.group(1) or "*").strip(),
                    scope=Scope.PLATFORM,
                    field_name="depends_on macos",
                )
            )
        hooks = [
            Hook(
                kind="postinstall" if "post" in script else "preinstall",
                path=content.path,
                name=f"cask {script}",
                command=script,
                ecosystem=ecosystem,
            )
            for script in Cask.SCRIPTS
            if re.search(rf"^\s*{script}\s+do\b", text, re.MULTILINE)
        ]
        installer = re.search(r"^\s*installer\s+script:", text, re.MULTILINE)
        if installer:
            hooks.append(
                Hook(
                    kind="postinstall",
                    path=content.path,
                    name="cask installer script",
                    command="installer script",
                    ecosystem=ecosystem,
                )
            )
        return Manifest(
            path=content.path,
            ecosystem=ecosystem,
            name=token.group(1),
            version=version.group(1)
            if version and version.group(1)
            else ("latest" if version else None),
            dependencies=tuple(declared),
            hooks=tuple(hooks),
            sources=tuple(sources),
        )


class Brewfile:
    ENTRY: ClassVar[re.Pattern[str]] = re.compile(
        # `brew "x"`, or the same call with its parentheses: `brew("swiftformat")` (fastlane).
        rf"^\s*(tap|brew|cask|mas|vscode|whalebrew|cargo|go|npm|uv|krew|flatpak|winget)(?:\s+|\s*\(\s*){STRING}(?P<rest>.*)$"
    )
    CORE_TAPS: ClassVar[frozenset[str]] = frozenset(
        {
            "homebrew/core",
            "homebrew/cask",
            "homebrew/bundle",
            "homebrew/services",
            "homebrew/cask-fonts",
            "homebrew/cask-versions",
        }
    )

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> Manifest:
        declared: list[DeclaredDependency] = []
        sources: list[str] = []
        unread = 0
        # `if OS.mac?` ... `else` ... `end` around entries: each entry keeps the conditions it is
        # under, as a trailing `if` / `unless` on its own line does.
        blocks: list[str] = []
        for _number, line in Ruby.lines(content.text):
            entry = Brewfile.ENTRY.match(line)
            if entry is None:
                block = re.match(r"^\s*(if|unless|elsif)\s+(.+)$", line)
                if block:
                    if block.group(1) == "elsif" and blocks:
                        blocks[-1] = f"when {block.group(2).strip()}"
                    else:
                        blocks.append(
                            f"{'when' if block.group(1) == 'if' else 'unless'} {block.group(2).strip()}"
                        )
                elif re.match(r"^\s*else\b", line) and blocks:
                    blocks[-1] = f"not {blocks[-1]}"
                elif re.match(r"^\s*end\b", line) and blocks:
                    blocks.pop()
                elif not re.match(r"^\s*(?:cask_args|require|else|end)\b", line):
                    unread += 1
                continue
            kind, value, rest = entry.group(1), entry.group(2), entry.group("rest")
            trailing = re.search(r"\b(if|unless)\s+(.+)$", rest)
            conditions = (
                *blocks,
                *(
                    [
                        f"{'when' if trailing.group(1) == 'if' else 'unless'} {trailing.group(2).strip()}"
                    ]
                    if trailing
                    else []
                ),
            )
            Brewfile._entry(kind, rest, value, declared, conditions, sources)
        if unread and not declared and not sources:
            return BaseEcosystem._err(
                content, ecosystem, "a Brewfile with no line brew bundle reads"
            )
        return Manifest(
            path=content.path,
            ecosystem=ecosystem,
            dependencies=tuple(declared),
            sources=tuple(sources),
        )

    #: Bundle extensions whose packages no ecosystem here holds: named in the report's sources, never dropped.
    UNCHECKED: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            "krew": "krew plugin (kubectl)",
            "flatpak": "flatpak application",
            "winget": "winget package (Windows)",
        }
    )

    #: Brewfile keyword -> the adapter whose packages it installs: each adapter Homebrew Bundle has an extension for
    #: declares `bundle_keyword` (`cargo "ripgrep"`). Filled by the ecosystem registry as it builds, so this
    #: module never imports the registry that imports it.
    BUNDLE_KEYWORDS: ClassVar[Mapping[str, Any]] = MappingProxyType({})

    @staticmethod
    def other_ecosystems() -> Mapping[str, str]:
        """Brewfile keyword -> the ecosystem id whose packages it installs."""
        return {keyword: adapter.id for keyword, adapter in Brewfile.BUNDLE_KEYWORDS.items()}

    @staticmethod
    def other_name(kind: str, value: str) -> str:
        """The package's name as its own ecosystem spells it (an extension id in lower case)."""
        return str(Brewfile.BUNDLE_KEYWORDS[kind].normalize_name(value.strip()))

    @staticmethod
    def _entry(
        kind: str | Any,
        rest: str | Any,
        value: str | Any,
        declared: list[DeclaredDependency],
        conditions: tuple[str, ...],
        sources: list[str],
    ) -> None:
        """One Brewfile entry: a tap and the source it adds, a brew or cask, or a package another manager installs."""
        if kind == "tap":
            custom = re.match(rf"\s*,\s*{STRING}", rest)
            tap = Brewfile.tap_name(value)
            owner, _, repo = tap.partition("/")
            url = custom.group(1) if custom else f"https://github.com/{owner}/homebrew-{repo}"
            if tap.lower() not in Brewfile.CORE_TAPS:
                declared.append(
                    DeclaredDependency(
                        name=tap,
                        spec=url,
                        scope=Scope.DEV,
                        field_name="tap",
                        platform=conditions,
                        note="a tap: the repository of formulae brew follows at its default branch",
                    )
                )
        elif kind in Brewfile.BUNDLE_KEYWORDS:
            # Installed by another package manager: its package, in its own ecosystem, at the latest
            # version (go installs `name@latest`; the others take none).
            declared.append(
                DeclaredDependency(
                    name=Brewfile.other_name(kind, value),
                    spec="*",
                    scope=Scope.DEV,
                    field_name=kind,
                    ecosystem=Brewfile.BUNDLE_KEYWORDS[kind].id,
                    platform=conditions,
                    note="brew bundle installs the current version: a Brewfile pins nothing",
                )
            )
        elif kind in Brewfile.UNCHECKED:
            sources.append(f"{Brewfile.UNCHECKED[kind]} {value}")
        elif kind == "whalebrew":
            from cordon_scanner.ecosystems.infra.image import ImageReference

            image = ImageReference.declare(
                value, scope=Scope.DEV, field_name="whalebrew", platform=conditions
            )
            if image is not None:
                declared.append(image)
        elif kind == "mas":
            # An App Store app, which `mas` installs: Apple's store, not a Homebrew registry.
            mas_id = re.search(r"id:\s*(\d+)", rest)
            sources.append(
                f"mas app {value}" + (f" (App Store id {mas_id.group(1)})" if mas_id else "")
            )
        else:
            args = re.search(r"args:\s*\[([^\]]*)\]", rest)
            from_tap, name = Brewfile.qualified(value)
            declared.append(
                DeclaredDependency(
                    # Formula names are lower case, matched by brew in any case; the spelling
                    # and the tap written stay as the alias.
                    name=name.lower(),
                    spec="*",
                    scope=Scope.DEV,
                    field_name=kind,
                    extras=tuple(re.findall(r'"([^"]+)"', args.group(1))) if args else (),
                    platform=(*conditions, "cask") if kind == "cask" else conditions,
                    source=f"registry:{from_tap}" if from_tap else None,
                    alias=value if value != name.lower() else None,
                    note="brew bundle installs the current version: a Brewfile pins nothing",
                )
            )

    @staticmethod
    def tap_name(value: str) -> str:
        """A tap as brew names it: `user/homebrew-repo` and `user/repo` are the same tap, the
        repository github.com/user/homebrew-repo, and brew calls it `user/repo`."""
        owner, slash, repo = value.partition("/")
        return f"{owner}/{repo.removeprefix('homebrew-')}" if slash else value

    @staticmethod
    def qualified(value: str) -> tuple[str | None, str]:
        """`user/repo/name` -> (`user/repo`, `name`): a formula from a named tap. Homebrew's own
        taps are the registry, so theirs is no source."""
        if value.count("/") != 2:
            return None, value
        tap, _, name = value.rpartition("/")
        tap = Brewfile.tap_name(tap)
        return (None if tap.lower() in Brewfile.CORE_TAPS else tap), name


class BrewfileLock:
    """Brewfile.lock.json, as `brew bundle` wrote it before Homebrew 4.4."""

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> LockGraph:
        try:
            data = BaseEcosystem._json_object(content.text)
        except (json.JSONDecodeError, ValueError) as exc:
            return LockGraph(
                path=content.path, ecosystem=ecosystem, parse_error=f"invalid JSON: {exc}"
            )
        groups = data.get("entries")
        if not isinstance(groups, dict):
            return LockGraph(
                path=content.path,
                ecosystem=ecosystem,
                parse_error="a Brewfile.lock.json without its entries",
            )
        entries: list[LockEntry] = []
        # The commit each tap was at: what its formulae were read from.
        taps = groups.get("tap")
        for name, entry in sorted(taps.items()) if isinstance(taps, dict) else []:
            revision = entry.get("revision") if isinstance(entry, dict) else None
            if (
                isinstance(revision, str)
                and re.fullmatch(r"[0-9a-f]{40}", revision)
                and name.lower() not in Brewfile.CORE_TAPS
            ):
                entries.append(LockEntry(name=name, version=revision, scope=Scope.DEV, direct=True))
        # App Store apps, editor extensions and whalebrew images are not Homebrew packages.
        for kind in ("brew", "cask"):
            group = groups.get(kind)
            for name, entry in sorted(group.items()) if isinstance(group, dict) else []:
                if not isinstance(entry, dict):
                    continue
                version = entry.get("version")
                bottle = entry.get("bottle") if isinstance(entry.get("bottle"), dict) else {}
                files = (
                    (bottle or {}).get("files")
                    if isinstance((bottle or {}).get("files"), dict)
                    else {}
                )
                digest = next(
                    (
                        f.get("sha256")
                        for f in (files or {}).values()
                        if isinstance(f, dict) and isinstance(f.get("sha256"), str)
                    ),
                    None,
                )
                tap, short = Brewfile.qualified(name)
                entries.append(
                    LockEntry(
                        name=short,
                        resolved_from=f"registry:{tap}" if tap else None,
                        version=str(version) if version is not None else "",
                        integrity=f"sha256:{digest}" if digest else None,
                        scope=Scope.DEV,
                        direct=True,
                        # A cask is an application, not a formula: one name can be both (docker).
                        platform=("cask",) if kind == "cask" else (),
                    )
                )
        return LockGraph(path=content.path, ecosystem=ecosystem, entries=tuple(entries))


class InstallReceipt:
    """Cellar/<name>/<version>/INSTALL_RECEIPT.json: one installed keg, owned by the Homebrew
    prefix the Cellar is in."""

    OWNER_LEVELS: ClassVar[int] = 3

    @staticmethod
    def parse(content: FileContent, ecosystem: str) -> LockGraph:
        levels = InstallReceipt.OWNER_LEVELS
        parts = content.path.split("/")
        if len(parts) < 4 or parts[-4] != "Cellar":
            return LockGraph(
                path=content.path,
                ecosystem=ecosystem,
                parse_error="an install receipt outside a Cellar/<name>/<version>/ keg",
                owner_levels=levels,
            )
        name, keg = parts[-3], parts[-2]
        try:
            data = BaseEcosystem._json_object(content.text)
        except (json.JSONDecodeError, ValueError) as exc:
            return LockGraph(
                path=content.path,
                ecosystem=ecosystem,
                parse_error=f"invalid JSON: {exc}",
                owner_levels=levels,
            )
        source = data.get("source")
        if not isinstance(source, dict) or "installed_on_request" not in data:
            return LockGraph(
                path=content.path,
                ecosystem=ecosystem,
                parse_error="an install receipt without its source and how it was installed",
                owner_levels=levels,
            )
        edges = tuple(
            f"{dependency['full_name'].rsplit('/', 1)[-1]}@{dependency.get('pkg_version') or dependency.get('version')}"
            for dependency in data.get("runtime_dependencies") or []
            if isinstance(dependency, dict)
            and isinstance(dependency.get("full_name"), str)
            and dependency.get("declared_directly", True)
        )
        tap = source.get("tap")
        third_party = isinstance(tap, str) and not tap.lower().startswith("homebrew/")
        entry = LockEntry(
            name=name,
            # The keg's directory is the installed version, with its revision (`1.25.0_2`).
            version=keg,
            resolved_from=f"registry:{tap}" if third_party else None,
            scope=Scope.RUNTIME,
            dependencies=edges,
            direct=data.get("installed_on_request") is True,
        )
        return LockGraph(
            path=content.path,
            ecosystem=ecosystem,
            entries=(entry,),
            owner_levels=levels,
            fragment=True,
        )


class HomebrewEcosystem(BaseEcosystem):
    """Homebrew bundles, formulae and casks."""

    def not_run_at_install(self, path: str, text: str) -> list[tuple[int, int]]:
        """A formula's or cask's `service`, `test`, `caveats` and metadata blocks
        (`NotRunAtInstall`). A Brewfile is no hook, so it has none."""
        return NotRunAtInstall.spans(text) if path.endswith(".rb") else []

    id = "homebrew"
    consumer_hooks = ConsumerHooks(("system",))
    private_mark = NoPrivateMark(
        "a formula is published by a pull request to its tap; the formula has no field that marks it unpublishable"
    )
    own_name = OwnName(
        ("Formula/*.rb", "Formula/*/*.rb", ".brew/*.rb"),
        readers=(("*.rb", "formula_stem"),),
        parsers=(("*.rb", "formula_manifest"),),
    )

    def release_unnamed(self) -> str:
        """Why no member of this ecosystem's published archive names the release it is."""
        return "A Homebrew formula is a Ruby file named for its formula with the version derived from its source URL, so a member of an archive does not state both."

    def namespace(self, name: str, alias: str | None = None) -> str | None:
        # A formula from a named tap is recorded by its own name; its tap is the namespace its
        # full name (`user/repo/name`, kept as the alias) carries.
        full = alias or name
        return full.rsplit("/", 1)[0] if full.count("/") >= 2 else None

    purl_type = "brew"
    published_archive = (BottleArchive(),)
    mcp_launch = NoLauncher(
        "`brew install` installs a formula and a later command runs it; brew has no command that runs a formula (https://docs.brew.sh/Manpage)"
    )
    manifest_globs: tuple[str, ...] = (
        "**/Brewfile",
        # The names Brewfiles go by in real dotfiles: `brew bundle --global` reads ~/.Brewfile, and
        # dotfile managers keep one as Brewfile.symlink or Brewfile.txt, or one per machine as
        # work.Brewfile. (Brewfile.lock.json is the lock, below.)
        "**/.Brewfile",
        "**/Brewfile.txt",
        "**/Brewfile.local",
        "**/Brewfile.symlink",
        "**/*.Brewfile",
        "**/Formula/*.rb",
        "**/Casks/*.rb",
        "**/Formula/*/*.rb",
        "**/Casks/*/*.rb",
    )
    lockfile_globs: tuple[str, ...] = (
        "**/Brewfile.lock.json",
        "**/Cellar/*/*/INSTALL_RECEIPT.json",
    )
    registry_hosts: frozenset[str] = frozenset({"github.com/homebrew", "formulae.brew.sh"})
    records_integrity = False

    # A tap is the index `brew` reads formulae from, following its default branch by design, as a
    # Helm repository or a Conan remote is: a third-party tap is reported as a source, not as a
    # mutable reference.
    index_fields: tuple[str, ...] = ("tap",)
    # A formula or cask in the tree does not take the place of the one a Brewfile names: an
    # unqualified name resolves from Homebrew's own taps first.
    defines_members = False

    # -- the projects mcp writes for a package check (EcosystemProjects) ------------

    def pinned_project(self, pins: Sequence[tuple[str, str]]) -> dict[str, str] | None:
        """A Brewfile.lock.json recording these formulae at these versions: `{path: content}`."""
        entries = {name: {"version": version} for name, version in pins}
        return {"Brewfile.lock.json": json.dumps({"entries": {"brew": entries}})}

    def loose_project(self, names: Sequence[str]) -> dict[str, str] | None:
        """A Brewfile naming these formulae: `{path: content}`."""
        return {"Brewfile": "".join(f'brew "{name}"\n' for name in names)}

    def normalize_name(self, name: str) -> str:
        return name.strip().lower()

    def parse_manifest(self, content: FileContent) -> Manifest:
        # a member of an archive follows a `!`, and is as much a path as one after a `/`
        path = "/" + content.path.replace("!", "/")
        if "/Casks/" in path:
            return Cask.parse(content, self.id)
        if "/Formula/" in path:
            return Formula.parse(content, self.id)
        return Brewfile.parse(content, self.id)

    def parse_lockfile(self, content: FileContent) -> LockGraph:
        if content.basename == "INSTALL_RECEIPT.json":
            return InstallReceipt.parse(content, self.id)
        return BrewfileLock.parse(content, self.id)


__all__ = [
    "Brewfile",
    "BrewfileLock",
    "Cask",
    "Formula",
    "HomebrewEcosystem",
    "InstallReceipt",
    "Ruby",
]
