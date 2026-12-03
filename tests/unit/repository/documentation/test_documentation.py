"""Whether the documentation describes this program.

Documentation drifts silently. Nothing fails when a command is renamed and the
guide is not, and the reader who tries the old name is the one who finds out.
Three things here had drifted: a git-hook command renamed to `cordon guard
install` while two documents still said `cordon install-hooks`, a detector whose
id is `advisory` written throughout as `malware_intel`, and `from cordon_scanner import
*` raising `AttributeError` because `__all__` listed a name the module does not
have.

These are cheap to check and the checks are precise, so they are checks rather
than a habit of proofreading. What is deliberately *not* checked is prose
accuracy, which no test can reach; the documents carry explicit
"designed, not yet implemented" labels for that, and the label is what the last
test here defends.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

import cordon_scanner
from cordon_scanner.cli.main import CommandLine
from cordon_scanner.cli.parser import CommandParser
from support import ROOT as REPO
from support import requires_workflows

PROGRAM = CommandLine.PROGRAM

ROOT = REPO
DOCUMENTS = [*sorted((ROOT / "docs").glob("*.md")), ROOT / "README.md"]

# Words that follow "cordon" in ordinary prose rather than naming a command.
PROSE = {
    "cannot",
    "can",
    "does",
    "did",
    "is",
    "was",
    "will",
    "would",
    "has",
    "and",
    "the",
    # `from cordon_scanner import Scanner` -- Python, not a subcommand.
    "import",
    # `rev-parse` in a git invocation quoted next to the tool's name.
    "rev",
}


INVOCATION = re.compile(rf"(?<![\w.-]){re.escape(PROGRAM)}[ \t]+([a-z][a-z-]{{2,}})\b")
r"""A command line in the documentation.

Built from the program name rather than spelled out, so that renaming the
command cannot quietly turn this sweep into one that matches nothing. That is
exactly what happened when `cordon` became `cordon-scanner`: the hard-coded
pattern wanted whitespace after `cordon`, met a hyphen, matched nothing in any
document, and every test below went green while checking no documentation at
all.

Spaces and tabs, not `\s`: a subcommand is on the same line as the program. `\s`
spans the newline in

    pip install cordon-scanner
    cordon-scanner scan .

and reads the package name on one line as a subcommand of the other."""


class DocumentationHelpers:
    """Helpers for test_documentation.py."""

    @staticmethod
    def documented_commands() -> set[str]:
        found: set[str] = set()
        for document in DOCUMENTS:
            for match in INVOCATION.finditer(document.read_text(encoding="utf-8")):
                found.add(match.group(1))
        return found - PROSE


class TestCommands:
    def real(self) -> set[str]:
        parser = CommandParser.build()
        return {name for action in parser._actions if action.choices for name in action.choices}

    def test_every_documented_command_exists_or_is_labelled(self) -> None:
        """A command named in the documentation either works, or the document
        says plainly that it does not exist yet."""
        unimplemented = {"deps", "suppress", "completion"}
        unknown = DocumentationHelpers.documented_commands() - self.real() - unimplemented
        assert not unknown, sorted(unknown)

    @pytest.mark.parametrize("command", sorted({"deps", "suppress", "completion"}))
    def test_an_unimplemented_command_is_marked_as_such(self, command: str) -> None:
        """The label is the whole defence. Without it these read as features,
        and a reader who trusts the document is misled by it."""
        for document in DOCUMENTS:
            text = document.read_text(encoding="utf-8")
            if not re.search(rf"\bcordon\s+{command}\b", text):
                continue
            assert "not yet implemented" in text, document.name

    def test_the_check_sees_real_commands(self) -> None:
        """A parser that yielded nothing would make the test above vacuous."""
        assert {"scan", "guard", "rules"} <= self.real()

    def test_the_documentation_sweep_finds_command_lines(self) -> None:
        """So does a document sweep that matches nothing, which is the failure
        this test exists for: the sweep was anchored on the program name, the
        program was renamed, and the pattern silently stopped matching."""
        found = DocumentationHelpers.documented_commands()
        assert {"scan", "rules"} <= found, sorted(found)


class TestExtras:
    """An extra named in the documentation must exist, or be roadmap.

    This drifted twice. `[intel]` was described in the architecture document
    and declared nowhere, and `[ast]` was declared and implemented nowhere --
    two packages added to every installation for a feature that did not exist,
    with a comment promising a degradation finding that could not be produced.
    Checked rather than reviewed, because the failure is invisible: nothing
    breaks when an extra is named that no longer exists.
    """

    ROADMAP = ("04-OPERATIONS.md",)
    """Documents with an explicit phase plan, where naming a future extra is
    the point rather than a mistake."""

    def declared(self) -> set[str]:
        import tomllib

        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        return set(data["project"].get("optional-dependencies", {}))

    def test_every_named_extra_exists_or_is_roadmap(self) -> None:
        declared = self.declared()
        unknown: list[str] = []
        for document in [*DOCUMENTS, ROOT / "CONTRIBUTING.md"]:
            if not document.exists() or document.name in self.ROADMAP:
                continue
            text = document.read_text(encoding="utf-8")
            for match in re.finditer(r"`\[([a-z][a-z0-9_-]*)\]`", text):
                name = match.group(1)
                if name in declared:
                    continue
                # Named while explaining that it does not exist is fine; that
                # is what the architecture document now does.
                window = text[max(0, match.start() - 400) : match.end() + 400]
                if "never" in window or "not exist" in window or "Phase" in window:
                    continue
                unknown.append(f"{document.name}: [{name}]")
        assert not unknown, unknown

    def test_the_check_sees_the_real_extras(self) -> None:
        assert self.declared() == set(), self.declared()


class TestPublicApi:
    def test_a_star_import_works(self) -> None:
        """`__all__` listed `resolve`, which is a method on `ConfigResolver` and
        not a name in this module, so `from cordon_scanner import *` raised
        `AttributeError` on a clean install."""
        missing = [name for name in cordon_scanner.__all__ if not hasattr(cordon_scanner, name)]
        assert not missing, missing

    def test_every_exported_name_is_public(self) -> None:
        assert not [
            name
            for name in cordon_scanner.__all__
            if name.startswith("_") and name != "__version__"
        ]


class TestPackaging:
    def test_the_readme_has_no_repository_relative_links(self) -> None:
        """The README is the PyPI project page, where a link relative to the
        repository resolves to nothing."""
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        relative = re.findall(r"\]\((?!https?://|#)([^)]+)\)", text)
        assert not relative, relative

    def test_the_changelog_names_the_current_version(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        assert f"[{cordon_scanner.__version__}]" in text

    #: Every place the documentation and the CI templates tell somebody which
    #: version to install, with the pattern that finds the version in it. The
    #: pre-commit `rev` is a git tag; the other two are PyPI pins.
    INSTALL_PINS = (
        # The pre-commit block moved out of the README when that file was cut
        # from 693 lines to a landing page; the pin went with it, and a pin is
        # only guarded where it actually lives.
        ("docs/09-INTEGRATIONS.md", r"rev: v(\d+\.\d+\.\d+)"),
        ("ci/gitlab/cordon.gitlab-ci.yml", r'CORDON_VERSION: "(\d+\.\d+\.\d+)"'),
        (
            "ci/azure/cordon-task.yml",
            r'name: version\n\s+type: string\n\s+default: "(\d+\.\d+\.\d+)"',
        ),
        ("ci/circleci/orb.yml", r'default: "(\d+\.\d+\.\d+)"'),
        ("ci/jenkins/vars/cordonScan.groovy", r"options\.get\('version', '(\d+\.\d+\.\d+)'\)"),
    )

    @pytest.mark.parametrize(("path", "pattern"), INSTALL_PINS)
    def test_every_documented_install_pin_names_this_version(self, path: str, pattern: str) -> None:
        """A pin left behind installs the version the release was cut to replace.

        Found while cutting 0.1.1, whose entire content is a false-positive fix:
        three of the four documented ways to install the tool still named 0.1.0,
        so every GitLab and Azure pipeline set up from these templates, and
        every repository using the pre-commit hook, would have kept running the
        build with the noise in it and had no way to know a fix existed. The
        changelog is already guarded this way; these are the same class of
        statement and were not.
        """
        file = ROOT / path
        if not file.exists():
            pytest.skip(f"{path} is not shipped in the sdist")
        found = re.findall(pattern, file.read_text(encoding="utf-8"))
        assert found, f"no install pin matched {pattern!r} in {path}"
        assert set(found) == {cordon_scanner.__version__}, found

    def test_the_action_does_not_hard_code_a_version(self) -> None:
        """The version the Action installs comes from its hash pin, so a
        hard-coded default is a second place to update and a second place to
        get wrong. It used to name a version that was not on PyPI, which failed
        every workflow that did not override it."""
        action = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
        assert "CORDON_VERSION: ${{ env.CORDON_VERSION || '' }}" in action


@requires_workflows
class TestWorkflowPinning:
    """Every action this project runs is pinned to a commit digest.

    A tag is mutable. `uses: some/action@v3` runs whatever that tag points at
    today, which makes every workflow -- including the release workflow that
    builds and signs the artefacts -- trust an upstream repository's ability to
    move a tag. For a security scanner that is not a theoretical concern: the
    scanner's own build is the highest-value target it has.

    Checked rather than reviewed because a pin is exactly the kind of thing a
    routine "bump the action version" commit silently undoes.
    """

    FILES = (
        ROOT / "action" / "action.yml",
        *sorted((ROOT / ".github" / "workflows").glob("*.yml")),
    )
    DIGEST = re.compile(r"uses:\s*\S+@([0-9a-f]{40})\b")
    USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)", re.M)
    """`uses:` as a YAML key, not the word anywhere on a line.

    The looser form matched `echo "Point uses: at a release tag"` inside a
    shell block and reported the prose as an unpinned action."""

    def test_every_uses_is_a_digest(self) -> None:
        unpinned: list[str] = []
        for path in self.FILES:
            for line in path.read_text(encoding="utf-8").splitlines():
                match = self.USES.search(line)
                if match and not self.DIGEST.search(line) and not match.group(1).startswith("./"):
                    unpinned.append(f"{path.name}: {line.strip()}")
        assert not unpinned, unpinned

    def test_the_check_sees_some_actions(self) -> None:
        """A pattern that matched nothing would pass this file forever."""
        total = sum(len(self.USES.findall(path.read_text(encoding="utf-8"))) for path in self.FILES)
        assert total >= 3, total


@requires_workflows
class TestActionInstallIsVerified:
    """How the Action gets the scanner onto the runner.

    Pinning the Action to a commit SHA -- which its callers are told to do, and
    which `TestWorkflowPinning` enforces for the Actions this project itself
    runs -- covers `action.yml` and nothing else. It says nothing about what pip
    then downloads, so a compromised index or release account replaces the
    scanner in every workflow using the Action and no pin detects it.

    `--require-hashes` against a pin generated at release time closes that, and
    the absence of a pin is refused rather than installed, because the scanner
    is the one dependency a supply-chain scan cannot take on trust.
    """

    ACTION = ROOT / "action" / "action.yml"
    PIN = ROOT / "action" / "requirements.txt"

    def body(self) -> str:
        return self.ACTION.read_text(encoding="utf-8")

    def test_the_install_requires_hashes(self) -> None:
        assert "--require-hashes" in self.body()

    def test_a_missing_pin_is_refused_by_default(self) -> None:
        text = self.body()
        assert 'if [ "$ALLOW_UNVERIFIED" != "true" ]' in text
        assert "carries no hash pin" in text

    def test_the_escape_hatch_is_an_input_and_says_what_it_costs(self) -> None:
        """An unverified install has to be asked for in the workflow file, where
        it is reviewable, rather than happening because a file was absent."""
        text = self.body()
        assert "allow-unverified-install:" in text
        assert 'default: "false"' in text.split("allow-unverified-install:", 1)[1][:600]

    def test_an_unverified_install_announces_itself(self) -> None:
        assert "::warning::Installing Cordon without verifying it" in self.body()

    def test_a_version_override_cannot_disagree_with_the_pin(self) -> None:
        """A pin for one version and a request for another verifies nothing, so
        the two disagreeing is an error rather than a silent preference."""
        assert "does not match" in self.body() or "pins a different version" in self.body()

    def test_the_release_workflow_generates_the_pin(self) -> None:
        release = ROOT / ".github" / "workflows" / "release.yml"
        text = release.read_text(encoding="utf-8")
        assert "pin_action_requirements.py" in text
        assert "--from-dist" in text, "the pin must come from the artefacts being published"
        assert "--from-pypi --check" in text, "and be confirmed against what the index serves"

    #: Every file that shows somebody how to reference the Action.
    USES = ("README.md", "action/README.md")

    @pytest.mark.parametrize("path", USES)
    def test_every_documented_uses_points_at_an_action(self, path: str) -> None:
        """The README is the PyPI project page and it named a path with no
        `action.yml` at it.

        The Action lives in `action/`, so the reference is
        `Threx-code/cordon/action@<ref>`. The README said
        `Threx-code/cordon@<ref>` in both places it showed one, which GitHub
        resolves to the repository root and fails with "Can't find 'action.yml'"
        -- before any of the pinning this project does for a living has a chance
        to matter. `action/README.md` had it right the whole time, which is the
        shape of the mistake: the document nearest the code is correct and the
        one people read is not.
        """
        text = (ROOT / path).read_text(encoding="utf-8")
        for reference in re.findall(r"uses: Threx-code/cordon(\S*)@", text):
            subdirectory = reference.lstrip("/")
            manifest = ROOT / subdirectory / "action.yml" if subdirectory else ROOT / "action.yml"
            assert manifest.exists(), (
                f"{path} points at {reference or '<root>'}, which has no action.yml"
            )

    def test_the_pin_matches_this_version(self, tmp_path) -> None:
        """The pin the Action installs from names this version and a digest for both artefacts. A pin naming an
        older version pins the wrong artefact and the Action installs nothing at all. Before a release has written
        `action/requirements.txt`, the pin the release would write is checked instead: the release script's own
        `from_dist` and `render`, run on a wheel and an sdist of this version."""
        import importlib.util

        if self.PIN.exists():
            text = self.PIN.read_text(encoding="utf-8")
        else:
            spec = importlib.util.spec_from_file_location(
                "pin_action_requirements",
                ROOT / "scripts" / "release" / "pin_action_requirements.py",
            )
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            version = cordon_scanner.__version__
            (tmp_path / f"cordon_scanner-{version}-py3-none-any.whl").write_bytes(b"wheel")
            (tmp_path / f"cordon_scanner-{version}.tar.gz").write_bytes(b"sdist")
            digests = module.ActionRequirements.from_dist(tmp_path, version)
            text = module.ActionRequirements.render(version, digests)
        assert f"cordon-scanner=={cordon_scanner.__version__} " in text
        assert text.count("--hash=sha256:") >= 2, "wheel and sdist both need a digest"


class TestConfigurationFilename:
    """The name a user writes their configuration into.

    A data filename, not an installed name, and it moved by accident. The
    rename from `cordon` to `cordon_scanner` was applied with a pattern that
    matched module paths in strings, and `"cordon.yaml"` in `CONFIG_FILENAMES`
    looks exactly like one. Discovery started looking for `cordon_scanner.yaml`
    while every document still said `cordon.yaml`, and the tests were rewritten
    by the same pattern, so the suite agreed with the break and stayed green.

    The consequence for a user is the quiet kind: the configuration file the
    README told them to write is simply never read, and the scan runs on
    defaults while appearing to honour their settings.

    So the accepted names are pinned here against the documentation rather than
    against another copy of themselves.
    """

    def documented(self) -> set[str]:
        names: set[str] = set()
        for document in [*DOCUMENTS, ROOT / "README.md"]:
            if not document.exists():
                continue
            names.update(re.findall(r"\b\.?cordon\.ya?ml\b", document.read_text(encoding="utf-8")))
        return names

    def test_every_documented_name_is_accepted(self) -> None:
        from cordon_scanner.foundation.config.settings import CONFIG_FILENAMES

        unknown = self.documented() - set(CONFIG_FILENAMES)
        assert not unknown, unknown

    def test_the_documented_names_are_not_empty(self) -> None:
        """A sweep that found nothing would let the names move again."""
        assert "cordon.yaml" in self.documented()

    def test_the_accepted_names_are_what_they_should_be(self) -> None:
        from cordon_scanner.foundation.config.settings import CONFIG_FILENAMES

        assert set(CONFIG_FILENAMES) == {
            "cordon.yaml",
            "cordon.yml",
            ".cordon.yaml",
            ".cordon.yml",
        }

    def test_a_documented_config_is_actually_discovered(self, tmp_path) -> None:
        """The end-to-end form. The names agreeing is not the same as discovery
        working."""
        from cordon_scanner.foundation.config.resolver import ConfigResolver

        (tmp_path / "cordon.yaml").write_text(
            "scan:\n  severity_threshold: critical\n", encoding="utf-8"
        )
        config = ConfigResolver.resolve(root=tmp_path)
        assert str(config.severity_threshold) == "critical"
        assert config.from_untrusted_source


class TestWorkflowShellParses:
    """A `run:` block is shell, and nothing was checking that it is valid shell.

    `release.yml` shipped an `if` with no `fi`. The YAML parsed, the workflow
    loaded, the job started, and the step died with "unexpected end of file" --
    after a successful publish, in the run whose purpose is to say whether the
    release worked. The syntax error was introduced while editing the block and
    survived a YAML validity check, because YAML has no opinion about shell.

    `bash -n` reads a script without executing anything, which is the same
    property that makes it safe to run over every workflow in the repository.
    """

    WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.yml"))

    @staticmethod
    def _step_shell(lines: list[str], at: int, indent: int) -> str:
        """The `shell:` of the step holding line `at` (keys at `indent`), or "bash"."""
        start = at
        while start > 0 and not re.match(rf"^\s{{{indent - 2}}}- ", lines[start]):
            start -= 1
        end = at + 1
        while end < len(lines) and not re.match(rf"^\s{{0,{indent - 2}}}- ", lines[end]):
            end += 1
        for line in lines[start:end]:
            found = re.match(rf"^(?:\s{{{indent}}}|\s{{{indent - 2}}}- )shell: (\S+)", line)
            if found:
                return found.group(1)
        return "bash"

    @staticmethod
    def _run_blocks(text: str) -> list[str]:
        """Every `run: |` body a POSIX shell runs, dedented. A small parser rather than a YAML
        one, because the point is to read the file the way the runner does. A step with
        `shell: cmd` or `pwsh` (a Windows build) is not bash, so `bash -n` has nothing to say."""
        blocks: list[str] = []
        lines = text.splitlines()
        index = 0
        while index < len(lines):
            # `run:` as a step's own key or as its first (`- run: |`); both are the step's script.
            match = re.match(r"^(\s*)(- )?run: \|\s*$", lines[index])
            if not match:
                index += 1
                continue
            key = len(match.group(1)) + (2 if match.group(2) else 0)
            if TestWorkflowShellParses._step_shell(lines, index, key) not in {"bash", "sh"}:
                index += 1
                continue
            indent = key + 2
            body: list[str] = []
            index += 1
            while index < len(lines) and (
                not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) >= indent
            ):
                body.append(lines[index][indent:] if lines[index].strip() else "")
                index += 1
            blocks.append("\n".join(body))
        return blocks

    @staticmethod
    def _usable_shell() -> str | None:
        """A `bash` on this machine that actually runs a script, or None.

        On Windows `bash.exe` on the PATH is ordinarily the WSL launcher, which exits 1 with no output when no distribution is
        installed -- indistinguishable, to a caller checking a return code, from a syntax error. Git for Windows ships a real one,
        which every Windows runner has, so its own folders are tried too. Probed rather than keyed to `sys.platform`: a machine
        with a genuine bash anywhere should run it.
        """
        import os
        import shutil
        import subprocess

        candidates = [shutil.which("bash")]
        for variable in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
            base = os.environ.get(variable)
            if base:
                candidates += [
                    str(Path(base) / "Git" / "bin" / "bash.exe"),
                    str(Path(base) / "Git" / "usr" / "bin" / "bash.exe"),
                ]
        for candidate in candidates:
            if not candidate or not Path(candidate).is_file():
                continue
            try:
                probe = subprocess.run(
                    [candidate, "-c", "exit 0"], capture_output=True, check=False, timeout=30
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if probe.returncode == 0:
                return candidate
        return None

    @pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
    def test_every_run_block_is_valid_shell(self, workflow: Path) -> None:
        import subprocess

        shell = self._usable_shell()
        if shell is None:
            if os.environ.get("CI"):
                pytest.fail(
                    "this runner has no usable bash (Git for Windows ships one): the workflow blocks cannot be checked"
                )
            pytest.skip("no usable POSIX shell here; the file is the same on every platform")

        blocks = self._run_blocks(workflow.read_text(encoding="utf-8"))
        for number, block in enumerate(blocks, start=1):
            # `${{ ... }}` is GitHub's, not the shell's, and is substituted for a
            # word so the surrounding syntax can be judged on its own.
            script = re.sub(r"\$\{\{[^}]*\}\}", "X", block)
            result = subprocess.run(
                [shell, "-n"], input=script, text=True, capture_output=True, check=False
            )
            assert result.returncode == 0, (
                f"{workflow.name} run block {number} is not valid shell: {result.stderr.strip()}"
            )

    def test_only_a_cmd_or_pwsh_step_is_left_out(self) -> None:
        workflow = (
            "jobs:\n  w:\n    steps:\n"
            "      - name: build\n        shell: cmd\n        run: |\n          for /f %%i in (x) do y\n"
            "      - name: test\n        shell: bash\n        run: |\n          echo bash\n"
            "      - run: |\n          echo default\n"
            "      - shell: pwsh\n        run: |\n          Write-Host x\n"
        )
        assert self._run_blocks(workflow) == ["echo bash", "echo default"]


class TestEveryDocumentLinkResolves:
    """A link into this repository has to name a file that is in it.

    The README was 693 lines and became a landing page pointing at eleven
    reference documents, which turns a long file into a graph -- and a graph
    rots differently: a section moves, the file it moved to is renamed, and the
    link reads as authority right up until somebody follows it.

    Both spellings are checked, because both are used: a relative path from one
    document to another, and the absolute `github.com/.../blob/main/...` form
    the README needs so the links work on PyPI, where relative paths do not.
    """

    BLOB = re.compile(r"https://github\.com/Threx-code/cordon/(?:blob|tree)/main/([^)\s]+)")
    RELATIVE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")

    def documents(self) -> list:
        return [
            path
            for path in [
                ROOT / "README.md",
                ROOT / "SUPPORT.md",
                ROOT / "GOVERNANCE.md",
                ROOT / "CODE_OF_CONDUCT.md",
                ROOT / "CONTRIBUTING.md",
                ROOT / "SECURITY.md",
                *sorted((ROOT / "docs").glob("*.md")),
                *sorted((ROOT / "tutorials").glob("*.md")),
            ]
            if path.exists()
        ]

    def test_there_are_documents_to_check(self) -> None:
        assert len(self.documents()) > 15

    def test_no_relative_link_is_broken(self) -> None:
        broken = []
        for document in self.documents():
            text = document.read_text(encoding="utf-8")
            for label, target in self.RELATIVE.findall(text):
                if target.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                if not (document.parent / target.split("#")[0]).resolve().exists():
                    broken.append(f"{document.name}: [{label}]({target})")
        assert not broken, "links to files that do not exist: " + "; ".join(broken[:10])

    def test_no_link_into_this_repository_is_broken(self) -> None:
        broken = []
        for document in self.documents():
            for target in self.BLOB.findall(document.read_text(encoding="utf-8")):
                if not (ROOT / target.rstrip("/")).exists():
                    broken.append(f"{document.name} -> {target}")
        assert not broken, "blob links to files that do not exist: " + "; ".join(broken[:10])


class TestTheBadgesCountWhatShips:
    """A number written into a badge is a claim, and nothing was checking it.

    The rules badge said 1,188 while the tool shipped 1,239 reportable rules --
    it was written once and never moved again, which is the same failure the
    coverage matrix exists to prevent one level up. A badge is the first number
    a reader sees and the last one anybody thinks to verify.
    """

    BADGE = re.compile(r"img\.shields\.io/badge/rules-([\d%C,]+)-")
    ECOSYSTEMS = re.compile(r"img\.shields\.io/badge/ecosystems-(\d+)-")

    def shipped_rules(self) -> int:
        from cordon_scanner.detect.catalogue import RuleCatalogue
        from cordon_scanner.engine.registry import Registry
        from cordon_scanner.rules.loader import RuleLoader

        declared = {rule.id for rule in RuleCatalogue.from_detectors(Registry().detectors())}
        declared |= {rule.id for pack in RuleLoader.load_builtin() for rule in pack.rules}
        # Capability primitives are inputs to composites, not findings a reader
        # can be shown; `test_taxonomy.py` skips them for the same reason.
        return len({r for r in declared if not r.startswith(("CAP.", "AST.", "INTEL."))})

    def test_the_rules_badge_names_the_shipped_count(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        match = self.BADGE.search(text)
        assert match, "no rules badge in the README"
        claimed = int(match.group(1).replace("%2C", "").replace(",", ""))
        assert claimed == self.shipped_rules(), (
            f"the badge claims {claimed} rules and the tool ships "
            f"{self.shipped_rules()}. Regenerate the badge, or explain the gap."
        )

    def test_the_ecosystems_badge_names_the_documented_count(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        match = self.ECOSYSTEMS.search(text)
        assert match, "no ecosystems badge in the README"
        rows = len(
            [
                line
                for line in (ROOT / "docs" / "07-ECOSYSTEMS.md")
                .read_text(encoding="utf-8")
                .splitlines()
                if line.startswith("| `")
            ]
        )
        assert int(match.group(1)) == rows, (
            f"the badge claims {match.group(1)} ecosystems and docs/07-ECOSYSTEMS.md lists {rows}"
        )


class TestDocumentationIsPinnedToThisVersion:
    """Links and tutorials describe the release they ship with, never a moving branch."""

    def test_every_repository_link_names_this_release(self) -> None:
        import re
        import subprocess
        import sys

        root = REPO
        result = subprocess.run(
            [sys.executable, str(root / "scripts" / "release" / "pin_doc_links.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert re.search(r"/(?:blob|tree)/main/", (root / "README.md").read_text("utf-8")) is None

    def test_the_readme_s_images_are_pinned_to_the_tag_at_release(self) -> None:
        """In the repository the README names its images by relative path, so they render on every
        branch and pull request; PyPI resolves no relative path, so the release pins each to the raw
        file at its tag, as it does a raw URL naming a branch. An image from elsewhere is left be."""
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "pin_doc_links", REPO / "scripts" / "release" / "pin_doc_links.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        raw = "https://raw.githubusercontent.com/Threx-code/cordon"
        text = (
            '<source srcset="docs/assets/logo-dark.svg"><img src="docs/assets/logo-light.svg">'
            f'<img src="{raw}/release/0.7.0/docs/assets/terminal.svg">'
            '<img src="https://img.shields.io/badge/rules-1-blue">'
        )
        pinned = module.DocLinks.pinned(text, "v9.9.9", images=True)
        assert pinned == (
            f'<source srcset="{raw}/v9.9.9/docs/assets/logo-dark.svg">'
            f'<img src="{raw}/v9.9.9/docs/assets/logo-light.svg">'
            f'<img src="{raw}/v9.9.9/docs/assets/terminal.svg">'
            '<img src="https://img.shields.io/badge/rules-1-blue">'
        )
        assert module.DocLinks.pinned(text, "v9.9.9", images=False) == text
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        for path in re.findall(r'(?:src|srcset)="(docs/assets/[^"]+)"', readme):
            assert (REPO / path).is_file(), (
                f"the README shows {path}, which is not in the repository"
            )

    def test_every_tutorial_says_which_version_it_is_for(self) -> None:

        from cordon_scanner.version import __version__

        for page in sorted((REPO / "tutorials").glob("*.md")):
            text = page.read_text("utf-8")
            assert (
                f"**For Cordon {__version__}.**" in text.split("\n\n", 2)[1]
                if text.startswith("# ")
                else text[:300]
            ), page.name

    def test_the_help_links_this_versions_tutorials(self) -> None:
        from cordon_scanner.version import __version__

        assert f"/tree/v{__version__}/tutorials" in CommandParser.EPILOG


class TestRuleIdentifiers:
    """Every rule id a document cites is one the scanner can report.

    Found by trying the documents' own examples: `suppress add`'s help, and the suppression in
    three documents, named `SUSPECT.SPAWN.001`, which no rule has ever been -- and `suppress add`
    refuses it -- and a tutorial named the dependency-confusion family
    `SUSPECT.DEPENDENCYCONFUSION`, a spelling no finding carries. The ids the scanner can report
    are the ones written in its source and its rule packs; a document may cite one, or a family by
    a prefix of one (`SUSPECT.TYPOSQUAT.*`).
    """

    ID = re.compile(
        r"\b(?:MALWARE|SUSPECT|VULNERABLE|POLICY|OPERATIONAL|CAP)\.[A-Z0-9_]+(?:\.[A-Z0-9_]+)*"
    )

    @staticmethod
    def known() -> set[str]:
        """What `rules list` lists -- the packs' rules and the detectors' declared ones -- and the
        ids written in the source, which is where the engine's own notices are."""
        from cordon_scanner.detect.catalogue import RuleCatalogue
        from cordon_scanner.engine.registry import Registry
        from cordon_scanner.rules.loader import RuleLoader

        found = {compiled.rule.id for pack in RuleLoader.load_builtin() for compiled in pack}
        found.update(rule.id for rule in RuleCatalogue.from_detectors(Registry().detectors()))
        for path in (ROOT / "src" / "cordon_scanner").rglob("*.py"):
            found.update(TestRuleIdentifiers.ID.findall(path.read_text(encoding="utf-8")))
        return found

    @staticmethod
    def cited() -> dict[str, set[str]]:
        documents = [*DOCUMENTS, *sorted((ROOT / "tutorials").glob("*.md"))]
        cited: dict[str, set[str]] = {}
        for document in documents:
            for rule_id in TestRuleIdentifiers.ID.findall(document.read_text(encoding="utf-8")):
                cited.setdefault(rule_id, set()).add(document.name)
        return cited

    def test_every_cited_rule_id_is_one_the_scanner_reports(self) -> None:
        known = self.known()
        unknown = {
            rule_id: sorted(where)
            for rule_id, where in self.cited().items()
            if rule_id not in known and not any(k.startswith(rule_id + ".") for k in known)
        }
        assert not unknown, f"documents cite rule ids no rule has: {unknown}"

    def test_the_check_sees_rule_ids(self) -> None:
        assert len(self.known()) > 500 and len(self.cited()) > 100


class DocumentedCommandKit:
    """Every `cordon-scanner` line in a code block of the README, docs/, tutorials/ and the action's
    README, as the CLI would read it: a document that shows `sbom . --format cyclonedx` (no `generate`)
    or `config --config x` taught a command that does not run (both were in the tutorials, 4 Nov)."""

    DIAGRAM = frozenset("─│┌┐└┘├┤┬┴┼►▼▶◀")

    @staticmethod
    def documents() -> list[Path]:
        return [
            REPO / "README.md",
            *sorted((REPO / "docs").glob("*.md")),
            *sorted((REPO / "tutorials").glob("*.md")),
            REPO / "action" / "README.md",
        ]

    @staticmethod
    def commands(text: str) -> list[list[str]]:
        """Each command line's arguments, alternatives (`list|show`) expanded, a trailing description
        column, a pipe or a redirect cut off; lines with placeholders are not commands."""
        import itertools
        import shlex

        found: list[list[str]] = []
        for block in re.findall(r"```[a-z]*\n(.*?)```", text, re.S):
            for line in block.replace("\\\n", " ").split("\n"):
                s = line.strip().removeprefix("$ ")
                if not s.startswith("cordon-scanner ") or DocumentedCommandKit.DIAGRAM & set(s):
                    continue
                s = re.split(r"\s(?:\||&&|;|>|2>|\|\|)\s", s)[0].split(" #")[0]
                s = re.split(r"\s{2,}(?=[A-Za-z(])", s)[0].rstrip(" \\")
                if any(mark in s for mark in ("<", "...", "…", "[")):
                    continue
                try:
                    words = shlex.split(s)[1:]
                except ValueError:
                    continue
                found.extend(
                    list(c)
                    for c in itertools.product(
                        *([w] if "|" not in w else w.split("|") for w in words)
                    )
                )
        return found

    @staticmethod
    def refusal(argv: list[str]) -> str | None:
        """Why the CLI refuses these arguments, or None. A summary table that leaves out a required
        argument is a listing, not a command, and is not refused here."""
        import contextlib
        import io

        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                args = CommandParser.build().parse_args(argv)
        except SystemExit as exit_:
            said = err.getvalue().strip().splitlines()
            if exit_.code in (0, None) or (said and "arguments are required" in said[-1]):
                return None
            return said[-1] if said else f"exit {exit_.code}"
        from cordon_scanner.engine.registry import BUILTIN_REPORTERS

        # A configuration or policy file the scanner cannot read: both are YAML, and tutorial 14
        # named `cordon.toml` for months; a policy may also be a digest-pinned https URL.
        named = [
            argv[i + 1] for i, word in enumerate(argv[:-1]) if word in ("--config", "--policy")
        ]
        if argv[:2] in (["config", "validate"], ["config", "explain"]) and len(argv) > 2:
            named.append(argv[2])
        for value in named:
            if not value.startswith("https://") and not value.endswith((".yaml", ".yml")):
                return f"{value}: configuration and policy files are YAML (.yaml or .yml)"

        if getattr(args, "command", None) in ("scan", "report"):
            for value in getattr(args, "format", None) or []:
                name = str(value).split(":", 1)[0]
                if name not in BUILTIN_REPORTERS:
                    return (
                        f"--format {name}: no such output format ({', '.join(BUILTIN_REPORTERS)})"
                    )
        return None


class TestEveryDocumentedCommandRuns:
    def test_every_command_in_a_code_block_is_one_the_cli_reads(self) -> None:
        refused = [
            f"{path.relative_to(REPO)}: cordon-scanner {' '.join(argv)} -> {why}"
            for path in DocumentedCommandKit.documents()
            for argv in DocumentedCommandKit.commands(path.read_text(encoding="utf-8"))
            if (why := DocumentedCommandKit.refusal(argv))
        ]
        assert refused == []

    def test_the_check_reads_commands_and_refuses_a_wrong_one(self) -> None:
        sample = (
            "```\ncordon-scanner sbom . --format cyclonedx\ncordon-scanner scan . --format html\n"
            "cordon-scanner config validate cordon.toml\n```\n"
        )
        argvs = DocumentedCommandKit.commands(sample)
        assert len(argvs) == 3
        assert all(DocumentedCommandKit.refusal(a) for a in argvs)
        assert (
            len(
                DocumentedCommandKit.commands(
                    Path(REPO / "tutorials" / "01-first-scan.md").read_text("utf-8")
                )
            )
            > 3
        )


class TestThePublicApiTableIsTheContract:
    """docs/03 §2.1 listed `Scanner.scan_many`, `Scanner.dependencies`, `Config.merge`,
    `ScanResult.inventory` and `ScanResult.violates()`, none of which exist, and its first example
    called `violates()`: a caller following it got an AttributeError. The table now names
    `cordon_scanner.__all__` exactly, and every method it names exists."""

    @staticmethod
    def _table() -> str:
        text = (REPO / "docs" / "03-INTERFACES.md").read_text(encoding="utf-8")
        start = text.index("| Object | Purpose |")
        return text[start : text.index("### 2.2", start)]

    def test_every_exported_name_is_in_the_table_and_nothing_else(self) -> None:
        named = set(re.findall(r"`([A-Za-z_][A-Za-z0-9_]*)`", self._table()))
        exported = set(cordon_scanner.__all__)
        methods = {
            "for_target",
            "scan",
            "inventory",
            "default",
            "from_file",
            "from_dict",
            "with_overrides",
            "explain",
            "evaluate",
            "passed",
            "exit_code",
            "reason",
            "triggering",
            "findings",
            "dependencies",
            "stats",
            "complete",
            "content_complete",
            "advisory_complete",
            "scan_host",
            "discover",
            "config",
            "rules",
            "repository",
        }
        assert exported - named == set()
        assert named - exported - methods == set()

    def test_every_method_the_table_names_exists(self) -> None:
        from cordon_scanner import Config, PolicyGate, Scanner, ScanResult, Verdict

        for owner, names in (
            (Scanner, ("for_target", "scan", "inventory")),
            (Config, ("default", "from_file", "from_dict", "with_overrides", "explain")),
            (PolicyGate, ("evaluate",)),
            (Verdict, ("passed",)),
        ):
            for name in names:
                assert hasattr(owner, name), f"{owner.__name__}.{name}"
        fields = {f.name for f in __import__("dataclasses").fields(ScanResult)} | set(
            dir(ScanResult)
        )
        for name in ("findings", "dependencies", "stats", "complete", "content_complete"):
            assert name in fields, f"ScanResult.{name}"


class TestEveryDocumentedConfigurationLoads:
    """Every YAML block in the README, docs/ and tutorials/ that is a configuration or policy
    (`version: 1` at its top level) is loaded as the scanner loads it: a key the parser does not
    know, or a value it refuses, fails here instead of in a reader's pipeline. docs/03 said
    `evidence: none | masked | full` for months; the modes are none, masked and hash_only."""

    @staticmethod
    def examples() -> list[tuple[str, str, bool]]:
        found = []
        for path in [
            REPO / "README.md",
            *sorted((REPO / "docs").glob("*.md")),
            *sorted((REPO / "tutorials").glob("*.md")),
        ]:
            for body in re.findall(r"```ya?ml\n(.*?)```", path.read_text(encoding="utf-8"), re.S):
                if re.search(r"^version: 1\s*$", body, re.M):
                    policy = bool(re.search(r"^(enforce|issuer|issued):", body, re.M))
                    found.append((path.relative_to(REPO).as_posix(), body, policy))
        return found

    def test_there_are_examples_to_check(self) -> None:
        assert len(self.examples()) >= 8

    def test_each_one_loads(self, tmp_path) -> None:
        from cordon_scanner.foundation.config.resolver import ConfigResolver
        from cordon_scanner.foundation.config.settings import Config

        refused = []
        for i, (where, body, policy) in enumerate(self.examples()):
            file = tmp_path / f"example-{i}.yaml"
            file.write_text(body, encoding="utf-8")
            try:
                if policy:
                    ConfigResolver.load_org_policy(str(file), allow_network=False)
                else:
                    Config.from_file(file)
            except Exception as error:  # noqa: BLE001 - every refusal is reported, by document
                refused.append(f"{where}: {type(error).__name__}: {error}")
        assert refused == []


class TestTheCommandIsCordonScanner:
    """The package installs `cordon-scanner` (and `cordon-sandbox`), never `cordon`. docs/09 showed
    nine commands as `cordon login`, `cordon scan . --upload` and the like, which fail where copied
    (4 Nov). A code-block line that starts `cordon <subcommand>` is refused."""

    def test_no_document_shows_a_bare_cordon_command(self) -> None:
        subcommands = set(CommandParser.build()._subparsers._group_actions[0].choices)
        bare = re.compile(rf"^\s*(?:\$\s+)?cordon\s+({'|'.join(sorted(subcommands))})\b")
        found = []
        for path in DocumentedCommandKit.documents():
            for block in re.findall(r"```[a-z]*\n(.*?)```", path.read_text(encoding="utf-8"), re.S):
                for line in block.split("\n"):
                    if bare.search(line) and not set(line) & DocumentedCommandKit.DIAGRAM:
                        found.append(f"{path.relative_to(REPO).as_posix()}: {line.strip()}")
        assert found == []
