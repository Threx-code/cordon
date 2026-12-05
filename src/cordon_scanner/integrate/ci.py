"""The scan job for each CI system, written line by line with the reason for each line.

Every job does the same four things, in each CI's own words:

1. installs the scanner from `.cordon/scanner-pin.txt`, refusing any file whose hash is not listed
   there (so a compromised package index cannot swap the scanner);
2. scans the repository, failing closed when the scan could not read everything;
3. sends each install the project makes through Cordon's install guard, so every package is checked
   before it lands;
4. keeps the results where that CI shows them (code scanning, test reports, artifacts).

How strictly it fails is the mode: `watch` reports and never fails the pipeline, `warn` fails the
job without it being a required check, `block` fails it and asks for it to be required.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.integrate.explained import Line

if TYPE_CHECKING:
    from cordon_scanner.integrate.installers import InstallStep


@dataclass(frozen=True, slots=True)
class JobSettings:
    mode: str = "watch"
    upload: bool = False
    default_branch: str = "main"
    steps: tuple[InstallStep, ...] = ()
    pin_path: str = ".cordon/scanner-pin.txt"
    #: The Cordon organisation id; CircleCI, Buildkite and Azure jobs must name it to upload.
    organization: str = ""
    #: Install steps load `.cordon/firewall/env.sh`, which points the package managers at the firewall.
    firewall: bool = False
    #: The severity that fails the job.
    fail_on: str = "high"
    #: An organisation's mirror of PyPI to install the scanner from (air-gapped and proxied networks).
    pip_index: str = ""
    #: A carried, signed advisory bundle to sync from instead of the network; the scan runs offline.
    intel_bundle: str = ""
    #: The runner's operating system: linux, windows or macos.
    runner: str = "linux"


@dataclass(frozen=True, slots=True)
class CiFile:
    """Where a CI system's job goes and how Cordon may write it there.

    `owned`: the whole file is Cordon's (a separate workflow or pipeline file).
    `shared`: the job is appended as Cordon's block to a file the project also writes.
    `single`: the CI reads one file whose structure the job must join; Cordon writes the whole file
    when there is none, and otherwise writes the job beside it for a person to add.
    """

    path: str
    comment: str
    placement: str
    snippet_path: str = ""
    extra: tuple[str, ...] = field(default=())


class CiJobs:
    MODES: ClassVar[tuple[str, ...]] = ("watch", "warn", "block")

    INSTALL: ClassVar[str] = (
        "python -m pip install --disable-pip-version-check --quiet --require-hashes --no-deps "
        "--only-binary :all: -r {pin}"
    )
    WHY_INSTALL: ClassVar[str] = (
        "Installs the scanner from the hash pin: pip refuses any file whose sha256 is not listed, "
        "so a compromised index cannot swap it. Wheels only, so nothing is built from source."
    )
    SYNC: ClassVar[str] = "cordon-scanner advisories sync"
    WHY_SYNC: ClassVar[str] = (
        "Refreshes the advisory database first: the scanner's own copy is as old as its release, "
        "and a scan on intel past its age limit is incomplete and fails. The requests name nothing "
        "in this repository."
    )
    WHY_SCAN: ClassVar[str] = (
        "Scans the whole repository. --fail-on-incomplete fails closed: a scan that could not "
        "read everything has not passed."
    )
    WHY_UPLOAD: ClassVar[str] = (
        "Sends the result to Cordon Cloud with a short-lived token made from this job's own "
        "identity; no secret is stored."
    )

    FILES: ClassVar[dict[str, CiFile]] = {
        "github": CiFile(".github/workflows/cordon.yml", "#", "owned"),
        "gitlab": CiFile(".gitlab-ci.yml", "#", "shared"),
        "azure": CiFile(".azure-pipelines/cordon.yml", "#", "owned"),
        "bitbucket": CiFile(
            "bitbucket-pipelines.yml", "#", "single", ".cordon/ci/bitbucket-step.yml"
        ),
        "circleci": CiFile(".circleci/config.yml", "#", "single", ".cordon/ci/circleci-job.yml"),
        "buildkite": CiFile(".buildkite/cordon.yml", "#", "owned"),
        "jenkins": CiFile("Jenkinsfile.cordon", "//", "owned"),
    }

    @classmethod
    def systems(cls) -> tuple[str, ...]:
        return tuple(cls.FILES)

    @classmethod
    def lines(cls, system: str, settings: JobSettings) -> list[Line]:
        if settings.mode not in cls.MODES:
            raise ValueError(f"mode is one of {', '.join(cls.MODES)}, not {settings.mode!r}")
        if settings.runner not in cls.RUNNERS:
            raise ValueError(f"runner is one of {', '.join(cls.RUNNERS)}, not {settings.runner!r}")
        if settings.fail_on not in cls.SEVERITIES:
            raise ValueError(
                f"fail_on is one of {', '.join(cls.SEVERITIES)}, not {settings.fail_on!r}"
            )
        lines: list[Line] = getattr(cls, f"_{system}")(settings)
        return lines

    # -- shared pieces --------------------------------------------------------------------------

    RUNNERS: ClassVar[tuple[str, ...]] = ("linux", "windows", "macos")
    GITHUB_RUNNERS: ClassVar[dict[str, str]] = {
        "linux": "ubuntu-latest",
        "windows": "windows-latest",
        "macos": "macos-latest",
    }
    AZURE_IMAGES: ClassVar[dict[str, str]] = {
        "linux": "ubuntu-latest",
        "windows": "windows-latest",
        "macos": "macOS-latest",
    }
    SEVERITIES: ClassVar[tuple[str, ...]] = ("critical", "high", "medium", "low")

    @classmethod
    def _install(cls, s: JobSettings) -> str:
        command = cls.INSTALL.format(pin=s.pin_path)
        if s.pip_index:
            command += f" --index-url {s.pip_index}"
        return command

    @classmethod
    def _sync(cls, s: JobSettings) -> str:
        if s.intel_bundle:
            return f"cordon-scanner advisories sync --bundle {s.intel_bundle}"
        return cls.SYNC

    @classmethod
    def _scan(cls, settings: JobSettings, formats: tuple[str, ...]) -> str:
        parts = [
            f"cordon-scanner scan . --fail-on {settings.fail_on} --fail-on-incomplete --no-color",
            *(f"--format {f}" for f in formats),
        ]
        if settings.intel_bundle:
            parts.append("--offline")
        if settings.upload:
            parts.append("--upload")
        return " ".join(parts)

    FIREWALL_ENV: ClassVar[str] = ".cordon/firewall/env.sh"
    WHY_FIREWALL_ACCESS: ClassVar[str] = (
        "The firewall client token, from this CI's secret store; it is never written to a file."
    )

    @classmethod
    def _cd(cls, step: InstallStep, settings: JobSettings | None = None) -> str:
        command = step.command
        if settings is not None and settings.firewall:
            depth = 0 if step.directory == "." else step.directory.count("/") + 1
            command = f". {'../' * depth}{cls.FIREWALL_ENV} && {command}"
        return command if step.directory == "." else f"cd {step.directory} && {command}"

    FAILED_MARK: ClassVar[str] = ".cordon-scan-failed"
    WHY_DEFERRED: ClassVar[str] = (
        "Fails the job here if the scan failed above. The installs ran first, so every install "
        "is still checked and its result is in the log."
    )

    @classmethod
    def _deferred(cls, s: JobSettings) -> tuple[str, str]:
        """(what follows the scan command, the closing command): with install steps after it, a
        failing scan is recorded and the job fails at the end, not before the installs run."""
        if s.mode == "watch" or not s.steps:
            return "", ""
        return f" || touch {cls.FAILED_MARK}", f"test ! -f {cls.FAILED_MARK}"

    @staticmethod
    def _mode_why(settings: JobSettings) -> str:
        return {
            "watch": (
                "Watch mode: findings are reported but never fail the pipeline. Run "
                "`cordon-scanner integrate --mode warn --write` when the team is ready."
            ),
            "warn": (
                "Warn mode: the job fails on a finding, but it is not a required check yet. Run "
                "`cordon-scanner integrate --mode block --write` to require it."
            ),
            "block": (
                "Block mode: the job fails on a finding. Make it a required status check so a "
                "failing change cannot merge."
            ),
        }[settings.mode]

    # -- each CI system -------------------------------------------------------------------------

    @classmethod
    def _github(cls, s: JobSettings) -> list[Line]:
        return cls._github_job(s) + cls._github_steps(s)

    @classmethod
    def _github_job(cls, s: JobSettings) -> list[Line]:
        lines = [
            Line("name: cordon", "Cordon's supply-chain scan for this repository."),
            Line(
                "on:",
                "Runs on every pull request, on pushes to the default branch, and by hand.",
            ),
            Line(
                "  pull_request:",
                "pull_request, never pull_request_target: a fork's code must not run with this "
                "repository's token or secrets.",
            ),
            Line("  push:"),
            Line(f"    branches: [{s.default_branch}]"),
            Line("  workflow_dispatch:"),
            Line(
                "permissions:",
                "Nothing in this workflow can write unless a job below asks for it.",
            ),
            Line("  contents: read"),
            Line("jobs:"),
            Line("  cordon:"),
            Line(
                f"    runs-on: {cls.GITHUB_RUNNERS[s.runner]}",
                ""
                if s.runner == "linux"
                else "Every step below runs in bash, which this runner has.",
            ),
            *(
                [Line("    defaults:"), Line("      run:"), Line("        shell: bash")]
                if s.runner != "linux"
                else []
            ),
            Line("    timeout-minutes: 30", "A hung scan fails instead of holding a runner."),
            Line("    permissions:", "Only what this job needs."),
            Line("      contents: read", "To check out the code."),
            Line("      security-events: write", "To publish findings to code scanning."),
        ]
        if s.upload:
            lines.append(
                Line(
                    "      id-token: write",
                    "To mint this job's identity token, exchanged for a short-lived Cordon token.",
                )
            )
        if s.mode == "watch":
            lines.append(Line("    continue-on-error: true", cls._mode_why(s)))
        else:
            lines.append(Line(f"    # {s.mode} mode", cls._mode_why(s)))
        return lines

    @classmethod
    def _github_steps(cls, s: JobSettings) -> list[Line]:
        lines = [
            Line("    steps:"),
            Line(
                "      - uses: actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8 # v5.0.0",
                "Every action is pinned to a commit, so a moved tag cannot change what runs.",
            ),
            Line("        with:"),
            Line(
                "          persist-credentials: false",
                "The checkout leaves no token behind for later steps to find.",
            ),
            Line(
                "      - uses: actions/setup-python@e797f83bcb11b83ae66e0230d6156d7c80228e7c # v6.0.0"
            ),
            Line("        with:"),
            Line('          python-version: "3.12"'),
            Line("      - name: Install Cordon", cls.WHY_INSTALL),
            Line(f"        run: {cls._install(s)}"),
            Line("      - name: Refresh the advisory database", cls.WHY_SYNC),
            Line(f"        run: {cls._sync(s)}"),
            Line("      - name: Scan", cls.WHY_SCAN + (" " + cls.WHY_UPLOAD if s.upload else "")),
            Line(
                "        run: "
                + cls._scan(s, ("text", "github", "sarif:cordon.sarif", "json:cordon-result.json"))
            ),
        ]
        for step in s.steps:
            lines += [
                Line(
                    f"      - name: Install through Cordon ({step.tool} in {step.directory})",
                    f"`{step.command}` {step.why}; nothing is installed if a package is malicious.",
                ),
                Line(
                    "        if: ${{ !cancelled() }}",
                    "Runs even when the scan found something, so every install is still checked.",
                ),
                Line(f"        run: {cls._cd(step, s)}"),
            ]
            if s.firewall:
                lines += [
                    Line("        env:"),
                    Line(
                        "          CORDON_FIREWALL_TOKEN: ${{ secrets.CORDON_FIREWALL_TOKEN }}",
                        cls.WHY_FIREWALL_ACCESS,
                    ),
                ]
        lines += [
            Line(
                "      - name: Publish to code scanning",
                "Runs even when the scan fails, so findings are visible exactly when there are some.",
            ),
            Line("        if: always() && hashFiles('cordon.sarif') != ''"),
            Line(
                "        uses: github/codeql-action/upload-sarif@"
                "b1bff81932f5cdfc8695c7752dcee935dcd061c8 # v4.33.0"
            ),
            Line("        with:"),
            Line("          sarif_file: cordon.sarif"),
            Line("          category: cordon"),
        ]
        return lines

    @classmethod
    def _gitlab(cls, s: JobSettings) -> list[Line]:
        lines = [
            Line("cordon:scan:", "Cordon's supply-chain scan, as a job in this pipeline."),
            Line("  stage: test"),
            Line("  image: python:3.12-slim"),
            Line("  timeout: 30m", "A hung scan fails instead of holding a runner."),
        ]
        if s.mode == "watch":
            lines.append(Line("  allow_failure: true", cls._mode_why(s)))
        else:
            lines.append(Line("  allow_failure: false", cls._mode_why(s)))
        if s.upload:
            lines += [
                Line(
                    "  id_tokens:",
                    "This job's own identity token, exchanged for a short-lived Cordon token.",
                ),
                Line("    CORDON_ID_TOKEN:"),
                Line("      aud: cordon"),
            ]
        lines += [
            Line("  script:"),
            Line(f"    - {cls._install(s)}", cls.WHY_INSTALL),
            Line(f"    - {cls._sync(s)}", cls.WHY_SYNC),
            Line(
                "    - "
                + cls._scan(
                    s,
                    (
                        "text",
                        "sarif:cordon.sarif",
                        "json:cordon-result.json",
                        "junit:cordon-junit.xml",
                        "codeclimate:gl-code-quality-report.json",
                    ),
                )
                + cls._deferred(s)[0],
                cls.WHY_SCAN,
            ),
        ]
        for step in s.steps:
            lines.append(
                Line(
                    f"    - {cls._cd(step, s)}",
                    f"`{step.command}` {step.why}; nothing is installed if a package is malicious.",
                )
            )
        if cls._deferred(s)[1]:
            lines.append(Line(f"    - {cls._deferred(s)[1]}", cls.WHY_DEFERRED))
        lines += [
            Line(
                "  artifacts:",
                "Kept even when the job fails; findings show in merge requests as test results "
                "and code quality.",
            ),
            Line("    when: always"),
            Line("    expire_in: 30 days"),
            Line("    paths: [cordon.sarif, cordon-result.json]"),
            Line("    reports:"),
            Line("      junit: cordon-junit.xml"),
            Line("      codequality: gl-code-quality-report.json"),
            Line("  rules:", "Merge requests and the default branch."),
            Line('    - if: $CI_PIPELINE_SOURCE == "merge_request_event"'),
            Line("    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"),
        ]
        return lines

    @classmethod
    def _azure(cls, s: JobSettings) -> list[Line]:
        lines = [
            Line(
                "trigger:",
                "A pipeline of its own: in Azure DevOps, add it with New pipeline, Existing YAML "
                "file, and this path.",
            ),
            Line(f"  - {s.default_branch}"),
            Line("pr:", "Runs on pull requests to any branch."),
            Line("  - '*'"),
            Line("pool:"),
            Line(f"  vmImage: {cls.AZURE_IMAGES[s.runner]}"),
            Line("jobs:"),
            Line("  - job: cordon"),
            Line("    timeoutInMinutes: 30", "A hung scan fails instead of holding an agent."),
            Line(
                f"    continueOnError: {'true' if s.mode == 'watch' else 'false'}",
                cls._mode_why(s),
            ),
            Line("    steps:"),
            Line("      - checkout: self"),
            Line(
                "        persistCredentials: false",
                "The checkout leaves no token behind for later steps to find.",
            ),
            Line("      - task: UsePythonVersion@0"),
            Line("        inputs:"),
            Line("          versionSpec: '3.12'"),
            Line(f"      - bash: {cls._install(s)}", cls.WHY_INSTALL),
            Line("        displayName: Install Cordon"),
            Line(f"      - bash: {cls._sync(s)}", cls.WHY_SYNC),
            Line("        displayName: Refresh the advisory database"),
            Line(
                "      - bash: "
                + cls._scan(s, ("text", "sarif:cordon.sarif", "junit:cordon-junit.xml")),
                cls.WHY_SCAN,
            ),
            Line("        displayName: Scan"),
        ]
        if s.upload:
            lines += [
                Line(
                    "        env:",
                    "The upload exchanges this run's identity token for a short-lived Cordon "
                    "token. CORDON_ID_TOKEN is the service connection's OIDC token (INTEGRATION.md "
                    "shows how to expose it); no Cordon key is stored.",
                ),
                Line("          CORDON_ID_TOKEN: $(CORDON_ID_TOKEN)"),
                Line(
                    f"          CORDON_ORGANIZATION: {s.organization}",
                    "Names the Cordon organisation this pipeline uploads to.",
                ),
            ]
        for step in s.steps:
            lines += [
                Line(
                    f"      - bash: {cls._cd(step, s)}",
                    f"`{step.command}` {step.why}; nothing is installed if a package is malicious.",
                ),
                Line(f"        displayName: Install through Cordon ({step.tool})"),
                Line(
                    "        condition: succeededOrFailed()",
                    "Runs even when the scan found something, so every install is still checked.",
                ),
            ]
            if s.firewall:
                lines += [
                    Line("        env:"),
                    Line(
                        "          CORDON_FIREWALL_TOKEN: $(CORDON_FIREWALL_TOKEN)",
                        cls.WHY_FIREWALL_ACCESS,
                    ),
                ]
        lines += [
            Line(
                "      - task: PublishTestResults@2",
                "Findings show as test results on the run, even when the scan fails.",
            ),
            Line("        condition: always()"),
            Line("        inputs:"),
            Line("          testResultsFiles: cordon-junit.xml"),
        ]
        return lines

    @classmethod
    def _script_lines(cls, s: JobSettings, indent: str, identity: str = "") -> list[Line]:
        """The install, scan and guarded installs as plain shell lines, for CIs whose job is a
        list of commands. `identity` is the environment the upload needs, set on the scan line
        itself because some CIs run every line in a fresh shell. Watch mode keeps the job green
        with `|| true`."""
        tail = " || true" if s.mode == "watch" else ""
        scan = cls._scan(s, ("text", "junit:cordon-junit.xml"))
        why = cls.WHY_SCAN
        if s.upload and identity:
            scan = f"{identity} {scan}"
            why += " " + cls.WHY_UPLOAD
        if s.mode == "watch":
            why += " " + cls._mode_why(s)
        lines = [
            Line(f"{indent}- {cls._install(s)}", cls.WHY_INSTALL),
            Line(f"{indent}- {cls._sync(s)}", cls.WHY_SYNC),
            Line(f"{indent}- {scan}{tail}{cls._deferred(s)[0]}", why),
        ]
        for step in s.steps:
            lines.append(
                Line(
                    f"{indent}- {cls._cd(step, s)}{tail}",
                    f"`{step.command}` {step.why}; nothing is installed if a package is malicious.",
                )
            )
        if cls._deferred(s)[1]:
            lines.append(Line(f"{indent}- {cls._deferred(s)[1]}", cls.WHY_DEFERRED))
        return lines

    @classmethod
    def _bitbucket(cls, s: JobSettings) -> list[Line]:
        def step(note: str) -> list[Line]:
            return [
                Line("      - step:", note),
                Line("          name: cordon"),
                Line("          max-time: 30", "A hung scan fails instead of holding a runner."),
                *(
                    [
                        Line(
                            "          oidc: true",
                            "Gives the step its identity token for the upload.",
                        )
                    ]
                    if s.upload
                    else []
                ),
                Line("          script:"),
                *cls._script_lines(s, "            "),
            ]

        return [
            Line("image: python:3.12-slim"),
            Line("pipelines:"),
            Line("  pull-requests:"),
            Line("    '**':"),
            *step("Runs on every pull request."),
            Line("  branches:"),
            Line(f"    {s.default_branch}:"),
            *step("And on the default branch (the same step; Bitbucket has no shared job)."),
        ]

    @classmethod
    def _circleci(cls, s: JobSettings) -> list[Line]:
        script = cls._script_lines(
            s,
            "            ",
            'CORDON_ID_TOKEN="$(circleci run oidc get --claims \'{\\"aud\\":\\"cordon\\"}\')" '
            f"CORDON_ORGANIZATION={s.organization}",
        )
        runs = [
            Line(line.text.replace("            - ", "      - run: ", 1), line.why)
            for line in script
        ]
        return [
            Line("version: 2.1"),
            Line("jobs:"),
            Line("  cordon:"),
            Line("    docker:"),
            Line("      - image: cimg/python:3.12"),
            Line("    steps:"),
            Line("      - checkout"),
            *runs,
            Line("      - store_test_results:", "Findings show as test results on the run."),
            Line("          path: cordon-junit.xml"),
            Line("workflows:"),
            Line("  cordon:"),
            Line("    jobs: [cordon]"),
        ]

    @classmethod
    def _buildkite(cls, s: JobSettings) -> list[Line]:
        return [
            Line(
                "steps:",
                "A pipeline file of its own: add `buildkite-agent pipeline upload "
                ".buildkite/cordon.yml` as a step of the main pipeline.",
            ),
            Line("  - label: cordon"),
            Line("    timeout_in_minutes: 30", "A hung scan fails instead of holding an agent."),
            Line(
                f"    soft_fail: {'true' if s.mode == 'watch' else 'false'}",
                cls._mode_why(s),
            ),
            Line("    command:"),
            *(
                Line(line.text.replace(" || true", ""), line.why)
                for line in cls._script_lines(
                    s,
                    "      ",
                    'CORDON_ID_TOKEN="$(buildkite-agent oidc request-token --audience cordon)" '
                    f"CORDON_ORGANIZATION={s.organization}",
                )
            ),
            Line("    artifact_paths: cordon-junit.xml"),
        ]

    @classmethod
    def _jenkins(cls, s: JobSettings) -> list[Line]:
        catch = s.mode == "watch"
        lines = [
            Line(
                "pipeline {",
                "A pipeline of its own: create a Pipeline job that reads this file "
                "(Script Path: Jenkinsfile.cordon).",
            ),
            Line("  agent { docker { image 'python:3.12-slim' } }"),
            Line(
                "  options { timeout(time: 30, unit: 'MINUTES') }",
                "A hung scan fails instead of holding an executor.",
            ),
            Line("  stages {"),
            Line("    stage('cordon') {"),
            Line("      steps {"),
        ]
        if catch:
            lines.append(
                Line(
                    "        catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {",
                    cls._mode_why(s),
                )
            )
        inner = "          " if catch else "        "
        lines += [
            Line(f"{inner}sh '{cls._install(s)}'", cls.WHY_INSTALL),
            Line(f"{inner}sh '{cls._sync(s)}'", cls.WHY_SYNC),
            Line(
                f"{inner}sh '"
                + cls._scan(s, ("text", "junit:cordon-junit.xml"))
                + cls._deferred(s)[0]
                + "'",
                cls.WHY_SCAN,
            ),
        ]
        wrap = s.firewall and bool(s.steps)
        if wrap:
            lines.append(
                Line(
                    f"{inner}withCredentials([string(credentialsId: 'cordon-firewall-token', "
                    "variable: 'CORDON_FIREWALL_TOKEN')]) {",
                    cls.WHY_FIREWALL_ACCESS,
                )
            )
        step_indent = inner + ("  " if wrap else "")
        for step in s.steps:
            lines.append(
                Line(
                    f"{step_indent}sh '{cls._cd(step, s)}'",
                    f"`{step.command}` {step.why}; nothing is installed if a package is malicious.",
                )
            )
        if wrap:
            lines.append(Line(f"{inner}}}"))
        if cls._deferred(s)[1]:
            lines.append(Line(f"{inner}sh '{cls._deferred(s)[1]}'", cls.WHY_DEFERRED))
        if catch:
            lines.append(Line("        }"))
        lines += [
            Line("      }"),
            Line(
                "      post { always { junit allowEmptyResults: true, testResults: 'cordon-junit.xml' } }",
                "Findings show as test results, even when the scan fails.",
            ),
            Line("    }"),
            Line("  }"),
            Line("}"),
        ]
        return lines


__all__ = ["CiFile", "CiJobs", "JobSettings"]
