"""The places beyond the CI job where Cordon can sit, each as files to write or steps for a person.

- `hooks`: git hooks that scan what is committed and pushed (`.pre-commit-config.yaml`).
- `agent`: an AI coding agent's pre-tool hook, so it asks Cordon before it installs a package, runs a
  command or loads a skill.
- `firewall`: package managers pointed at the organisation's Cordon firewall, the only source.
- `deploy`: a deploy step that asks the deploy gate before anything goes out, and the cluster gates.
- `organisation`: the scan required on every repository, not one repository at a time.
- install lines in Dockerfiles, dev containers, Makefiles and package scripts, found and rewritten to go
  through Cordon's install guard.

A file in a format with comments gets Cordon's managed block. A file in a format without them (JSON) is
written only when it does not exist yet; when it does, the exact text to add is given as a step for a
person, never merged by guesswork.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar
from urllib.parse import urlsplit

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.explained import Line

if TYPE_CHECKING:
    from pathlib import Path

    from cordon_scanner.integrate.project import ProjectFacts


@dataclass(frozen=True, slots=True)
class Write:
    """One file Cordon writes: its path, comment marker, lines, and what it is for."""

    path: str
    comment: str
    lines: tuple[Line, ...]
    purpose: str
    #: `json`: no comment syntax, so written only when absent, as a whole file.
    whole_file_only: bool = False


@dataclass(slots=True)
class Placement:
    writes: list[Write] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)

    def extend(self, other: Placement) -> None:
        self.writes += other.writes
        self.manual += other.manual
        self.notes += other.notes
        self.env.update(other.env)


TOKEN = "CORDON_FIREWALL_TOKEN"  # noqa: S105 - the variable's name, never a value


class Hooks:
    PATH = ".pre-commit-config.yaml"

    @classmethod
    def place(cls, root: Path) -> Placement:
        lines = [
            Line(
                "repos:",
                "Cordon's git hooks, run by pre-commit (`pre-commit install --hook-type pre-commit --hook-type pre-push`).",
            ),
            Line(
                "  - repo: local",
                "Runs the cordon-scanner already installed from the hash pin; nothing is fetched.",
            ),
            Line("    hooks:"),
            Line("      - id: cordon-staged"),
            Line("        name: cordon (staged content)"),
            Line(
                "        entry: cordon-scanner scan --staged --fail-on critical --quiet",
                "Reads what is staged in the index, not the working tree, so a poisoned file "
                "staged and then restored on disk is still caught. Only critical findings stop a "
                "commit, so the hook is not worth bypassing.",
            ),
            Line("        language: system"),
            Line("        pass_filenames: false"),
            Line("        always_run: true"),
            Line("        stages: [pre-commit]"),
            Line("      - id: cordon-push"),
            Line("        name: cordon (whole tree)"),
            Line(
                "        entry: cordon-scanner scan --fail-on high --quiet",
                "Before a push, the whole tree at the CI's threshold, so CI rarely fails on "
                "something the developer could have seen first.",
            ),
            Line("        language: system"),
            Line("        pass_filenames: false"),
            Line("        always_run: true"),
            Line("        stages: [pre-push]"),
        ]
        placement = Placement()
        if (root / cls.PATH).exists():
            placement.writes.append(
                Write(
                    ".cordon/hooks/pre-commit-repo.yaml", "#", tuple(lines), "the git hooks to add"
                )
            )
            placement.manual.append(
                f"hooks: {cls.PATH} already exists; add the `repo: local` entry from "
                ".cordon/hooks/pre-commit-repo.yaml under its `repos:`."
            )
        else:
            placement.writes.append(Write(cls.PATH, "#", tuple(lines), "the git hooks"))
        placement.notes.append(
            "Without pre-commit, `cordon-scanner guard install` adds the same checks as plain git "
            "hooks that fail closed."
        )
        return placement


class Agents:
    #: Each agent Cordon answers: where its project hook setting lives, and the setting.
    SUPPORTED: ClassVar[dict[str, tuple[str, dict[str, object]]]] = {
        "claude-code": (
            ".claude/settings.json",
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash|Skill",
                            "hooks": [{"type": "command", "command": "cordon-scanner agent hook"}],
                        }
                    ]
                }
            },
        ),
        "cursor": (
            ".cursor/hooks.json",
            {
                "version": 1,
                "hooks": {
                    "beforeShellExecution": [
                        {"command": "cordon-scanner agent hook --format cursor", "timeout": 30}
                    ]
                },
            },
        ),
        "gemini-cli": (
            ".gemini/settings.json",
            {
                "hooks": {
                    "BeforeTool": [
                        {
                            "matcher": "run_shell_command",
                            "hooks": [
                                {
                                    "type": "command",
                                    "name": "cordon",
                                    "command": "cordon-scanner agent hook --format gemini-cli",
                                }
                            ],
                        }
                    ]
                }
            },
        ),
    }
    #: Agents with no hook Cordon can answer, and what covers them meanwhile.
    NOT_YET: ClassVar[dict[str, str]] = {
        "copilot": (
            "GitHub Copilot has no pre-tool hook to answer; the device agent reports its MCP "
            "servers and the firewall covers its installs"
        ),
        "windsurf": "Windsurf has no pre-tool hook Cordon answers; the device agent and firewall cover it",
        "codex": "Codex has no pre-tool hook Cordon answers; the device agent and firewall cover it",
    }

    @classmethod
    def names(cls) -> tuple[str, ...]:
        return (*cls.SUPPORTED, *cls.NOT_YET)

    @classmethod
    def text(cls, agent: str) -> str:
        return json.dumps(cls.SUPPORTED[agent][1], indent=2) + "\n"

    @classmethod
    def place(cls, root: Path, agent: str) -> Placement:
        placement = Placement()
        if agent in cls.NOT_YET:
            placement.notes.append(f"{agent}: {cls.NOT_YET[agent]}.")
            return placement
        path, settings = cls.SUPPORTED[agent]
        why = (
            "Before the agent runs a command (and, for Claude Code, loads a skill), it asks Cordon, "
            "which answers allow or deny with the reason the agent shows. Installs and MCP adds "
            "are judged as such. It fails closed: no answer is a deny. The device needs the policy "
            "bundle once: `cordon-scanner policy pull`."
        )
        if (root / path).exists():
            placement.manual.append(
                f"{agent}: {path} already exists; merge this into it: "
                + json.dumps(settings, separators=(",", ":"))
            )
        else:
            placement.writes.append(
                Write(
                    path,
                    "",
                    tuple(Line(row) for row in cls.text(agent).splitlines()),
                    f"{agent}'s pre-tool hook",
                    whole_file_only=True,
                )
            )
        placement.notes.append(f"{agent}: {why}")
        return placement


class Firewall:
    """Package managers pointed at the Cordon firewall as their only source.

    The client token is never written into a file: files reference `CORDON_FIREWALL_TOKEN`, which CI
    takes from its secret store and a developer from their own environment.
    """

    ENV_SCRIPT = ".cordon/firewall/env.sh"

    @classmethod
    def host(cls, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
            raise ConfigError(
                "--firewall-url is the firewall's https address with no path, for example "
                "https://firewall.example.internal"
            )
        return parts.netloc

    @classmethod
    def place(cls, root: Path, ecosystems: list[str], url: str) -> Placement:
        host = cls.host(url)
        base = f"https://{host}"
        auth = f"https://cordon:${{{TOKEN}}}@{host}"
        placement = Placement()
        env: list[tuple[str, str, str]] = []
        for ecosystem in ecosystems:
            method = getattr(cls, f"_{ecosystem}", None)
            if method is None:
                placement.notes.append(
                    f"firewall, {ecosystem}: not fronted by the firewall; the scan and the install "
                    "guard still check it"
                )
                continue
            method(root, base, auth, host, placement, env)
        if env:
            lines = [
                Line("#!/bin/sh"),
                Line(
                    f': "${{{TOKEN}:?set {TOKEN} to the firewall client token (CI: a secret variable)}}"',
                    "Stops here when the token is missing, so an install never falls back to the "
                    "public registry unprotected.",
                ),
                *(Line(f'export {name}="{value}"', why) for name, value, why in env),
            ]
            placement.writes.append(
                Write(cls.ENV_SCRIPT, "#", tuple(lines), "package managers pointed at the firewall")
            )
            placement.env = {name: value for name, value, _ in env}
        placement.notes.append(
            "Configure the firewall as the only source and block direct registry traffic at the "
            "network, so a misconfigured client fails instead of going around it."
        )
        return placement

    @staticmethod
    def _npm(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.writes.append(
            Write(
                ".npmrc",
                "#",
                (
                    Line(
                        f"registry={base}/npm/",
                        "npm, pnpm and yarn 1 fetch every package through the firewall.",
                    ),
                    Line(
                        f"//{host}/npm/:_authToken=${{{TOKEN}}}",
                        "The client token, read from the environment; it is never written here.",
                    ),
                ),
                "npm, pnpm and yarn through the firewall",
            )
        )
        if (root / ".yarnrc.yml").exists():
            p.manual.append(
                f'firewall, yarn 2+: in .yarnrc.yml set npmRegistryServer: "{base}/npm/" and '
                f'npmAuthToken: "${{{TOKEN}}}"'
            )

    @staticmethod
    def _pypi(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        index = f"{auth}/pypi/simple/"
        env.append(("PIP_INDEX_URL", index, "pip fetches only through the firewall."))
        env.append(("UV_DEFAULT_INDEX", index, "uv fetches only through the firewall."))
        if (root / "poetry.lock").exists() or any(root.glob("*/poetry.lock")):
            p.manual.append(
                f"firewall, poetry: `poetry source add --priority=primary cordon {base}/pypi/simple/` "
                f'and `poetry config http-basic.cordon cordon "${TOKEN}"`'
            )

    @staticmethod
    def _gomod(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        env.append(
            (
                "GOPROXY",
                f"{auth}/go/",
                "go fetches modules only through the firewall, with no `direct` fallback.",
            )
        )

    @staticmethod
    def _cargo(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        config = root / ".cargo" / "config.toml"
        text = config.read_text(encoding="utf-8") if config.exists() else ""
        if "[source.crates-io]" in text or "[registries.cordon]" in text:
            p.manual.append(
                "firewall, cargo: .cargo/config.toml already replaces crates.io; point it at "
                f"sparse+{base}/cargo/"
            )
        else:
            p.writes.append(
                Write(
                    ".cargo/config.toml",
                    "#",
                    (
                        Line(
                            "[source.crates-io]", "cargo fetches crates only through the firewall."
                        ),
                        Line('replace-with = "cordon"'),
                        Line("[source.cordon]"),
                        Line(f'registry = "sparse+{base}/cargo/"'),
                        Line(
                            "[registries.cordon]",
                            "The token comes from CARGO_REGISTRIES_CORDON_TOKEN.",
                        ),
                        Line(f'index = "sparse+{base}/cargo/"'),
                    ),
                    "cargo through the firewall",
                )
            )
        env.append(
            ("CARGO_REGISTRIES_CORDON_TOKEN", f"${{{TOKEN}}}", "cargo's token for the firewall.")
        )

    @staticmethod
    def _maven(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        settings = ".cordon/firewall/maven-settings.xml"
        p.writes.append(
            Write(
                settings,
                "<!--",
                (
                    Line("<settings>"),
                    Line("  <mirrors>"),
                    Line("    <mirror>"),
                    Line("      <id>cordon</id>"),
                    Line("      <mirrorOf>*</mirrorOf>"),
                    Line(f"      <url>{base}/maven/</url>"),
                    Line("    </mirror>"),
                    Line("  </mirrors>"),
                    Line("  <servers>"),
                    Line("    <server>"),
                    Line("      <id>cordon</id>"),
                    Line("      <username>cordon</username>"),
                    Line(f"      <password>${{env.{TOKEN}}}</password>"),
                    Line("    </server>"),
                    Line("  </servers>"),
                    Line("</settings>"),
                ),
                "Maven through the firewall (every repository mirrored)",
            )
        )
        env.append(
            (
                "MAVEN_ARGS",
                f"--settings {settings}",
                "Maven 3.9+ reads these settings on every run.",
            )
        )

    @staticmethod
    def _gradle(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            "firewall, gradle: in settings.gradle(.kts), make the only repositories "
            f'maven {{ url = uri("{base}/maven/") }} (dependencies) and '
            f'maven {{ url = uri("{base}/gradle/") }} (plugins), with credentials '
            f'{{ username = "cordon"; password = System.getenv("{TOKEN}") }}'
        )

    @staticmethod
    def _nuget(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        existing = [
            n for n in ("NuGet.Config", "nuget.config", "NuGet.config") if (root / n).exists()
        ]
        if existing:
            p.manual.append(
                f"firewall, nuget: in {existing[0]}, add <clear /> and the source "
                f"{base}/nuget/v3/index.json named cordon, with credentials cordon / %{TOKEN}%"
            )
            return
        p.writes.append(
            Write(
                "NuGet.Config",
                "<!--",
                (
                    Line("<configuration>"),
                    Line("  <packageSources>"),
                    Line("    <clear />"),
                    Line(f'    <add key="cordon" value="{base}/nuget/v3/index.json" />'),
                    Line("  </packageSources>"),
                    Line("  <packageSourceCredentials>"),
                    Line("    <cordon>"),
                    Line('      <add key="Username" value="cordon" />'),
                    Line(f'      <add key="ClearTextPassword" value="%{TOKEN}%" />'),
                    Line("    </cordon>"),
                    Line("  </packageSourceCredentials>"),
                    Line("</configuration>"),
                ),
                "NuGet through the firewall",
            )
        )

    @staticmethod
    def _rubygems(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, bundler: `bundle config set --local mirror.https://rubygems.org {base}/rubygems/` "
            f'and `bundle config set --local {host} "cordon:${TOKEN}"`'
        )

    @staticmethod
    def _composer(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, composer: `composer config repositories.cordon-firewall composer {base}/composer/`, "
            "`composer config repositories.packagist.org false`, and in CI "
            f'COMPOSER_AUTH=\'{{"http-basic": {{"{host}": {{"username": "cordon", "password": "${TOKEN}"}}}}}}\''
        )

    @staticmethod
    def _pub(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        env.append(
            (
                "PUB_HOSTED_URL",
                f"{base}/pub",
                "dart and flutter fetch packages through the firewall.",
            )
        )
        p.manual.append(
            f"firewall, pub: `dart pub token add {base}/pub --env-var {TOKEN}` once per machine"
        )

    @staticmethod
    def _hex(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        env.append(("HEX_MIRROR", f"{base}/hex", "mix fetches packages through the firewall."))

    @staticmethod
    def _conda(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        condarc = ".cordon/firewall/condarc"
        p.writes.append(
            Write(
                condarc,
                "#",
                (
                    Line("channels:", "conda and mamba read channels only through the firewall."),
                    Line(f"  - {auth}/conda/conda-forge"),
                    Line("default_channels: []", "No fallback to Anaconda's public channels."),
                ),
                "conda through the firewall",
            )
        )
        env.append(("CONDARC", condarc, "conda reads the firewall's channels."))

    @staticmethod
    def _terraform(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        rc = ".cordon/firewall/terraformrc"
        p.writes.append(
            Write(
                rc,
                "#",
                (
                    Line(
                        "provider_installation {",
                        "Terraform and OpenTofu install providers only through the firewall.",
                    ),
                    Line("  network_mirror {"),
                    Line(f'    url = "{base}/terraform/providers/"'),
                    Line("  }"),
                    Line("}"),
                ),
                "Terraform through the firewall",
            )
        )
        env.append(("TF_CLI_CONFIG_FILE", rc, "Terraform reads the firewall's mirror."))
        token_var = "TF_TOKEN_" + re.sub(r"[^A-Za-z0-9]", "_", host.split(":")[0])
        env.append((token_var, f"${{{TOKEN}}}", "Terraform's token for the firewall host."))

    @staticmethod
    def _bazel(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.writes.append(
            Write(
                ".bazelrc",
                "#",
                (
                    Line(
                        f"common --registry={base}/bazel/",
                        "Bzlmod resolves modules only through the firewall.",
                    ),
                ),
                "Bazel through the firewall",
            )
        )
        p.manual.append(
            "firewall, bazel: add the firewall host to ~/.netrc (login cordon, password the client token)"
        )

    @staticmethod
    def _ansible(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        cfg = root / "ansible.cfg"
        if cfg.exists() and "[galaxy" in cfg.read_text(encoding="utf-8"):
            p.manual.append(
                f"firewall, ansible: in ansible.cfg set the galaxy server to {base}/ansible/api/"
            )
        else:
            p.writes.append(
                Write(
                    "ansible.cfg",
                    "#",
                    (
                        Line(
                            "[galaxy]",
                            "ansible-galaxy installs roles and collections only through the firewall.",
                        ),
                        Line("server_list = cordon"),
                        Line("[galaxy_server.cordon]"),
                        Line(f"url = {base}/ansible/api/"),
                    ),
                    "Ansible Galaxy through the firewall",
                )
            )
        env.append(
            (
                "ANSIBLE_GALAXY_SERVER_CORDON_TOKEN",
                f"${{{TOKEN}}}",
                "ansible-galaxy's token for the firewall.",
            )
        )

    @staticmethod
    def _helm(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, helm: `helm repo add <name> {base}/helm/<name>/ --username cordon --password-stdin`; "
            "the repositories served are the firewall's configured list"
        )

    @staticmethod
    def _julia(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        env.append(
            (
                "JULIA_PKG_SERVER",
                f"{base}/julia",
                "Julia's package manager fetches through the firewall.",
            )
        )

    @staticmethod
    def _homebrew(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        env.append(
            (
                "HOMEBREW_ARTIFACT_DOMAIN",
                f"{base}/homebrew",
                "Homebrew downloads through the firewall.",
            )
        )
        env.append(
            ("HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK", "1", "With no fallback to the public host.")
        )
        env.append(
            (
                "HOMEBREW_DOCKER_REGISTRY_TOKEN",
                f"${{{TOKEN}}}",
                "Homebrew's token for the firewall.",
            )
        )

    @staticmethod
    def _opam(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(f"firewall, opam: `opam repository set-url default {base}/opam`")

    @staticmethod
    def _hackage(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, cabal: in cabal.project set repository hackage.haskell.org url: {base}/hackage/ "
            "(secure: True, Hackage's root keys)"
        )

    @staticmethod
    def _nix(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, nix: in nix.conf set substituters = {base}/nix (trusted keys unchanged)"
        )

    @staticmethod
    def _cocoapods(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, cocoapods: make the Podfile's only source `source '{base}/cocoapods/'`"
        )

    @staticmethod
    def _cran(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f'firewall, R: options(repos = c(CRAN = "https://cordon:<token>@{host}/cran")) in the '
            "project's .Rprofile, with the token from Sys.getenv"
        )

    @staticmethod
    def _conan(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, conan: `conan remote add cordon {base}/conan`, `conan remote disable conancenter`"
        )

    @staticmethod
    def _image(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f'firewall, images: on build hosts and nodes, daemon.json "registry-mirrors": ["{base}"], '
            f"or containerd hosts.toml per registry at {base}/image/<registry>/v2 (set by the platform team)"
        )

    @staticmethod
    def _vscode(root: Path, base: str, auth: str, host: str, p: Placement, env: list) -> None:  # type: ignore[type-arg]
        p.manual.append(
            f"firewall, editors: device management sets product.json extensionsGallery to {base}/vscode/vscode/"
        )


class Deploy:
    """A deploy step that asks the deploy gate, and how to connect the cluster gates."""

    SCRIPT = ".cordon/deploy/verify.sh"
    KINDS: ClassVar[tuple[str, ...]] = ("ci", "kubernetes", "argo", "flux")

    @classmethod
    def place(cls, kind: str) -> Placement:
        placement = Placement()
        lines = [
            Line("#!/bin/sh"),
            Line("set -eu"),
            Line(
                ': "${CORDON_DEPLOY_TOKEN:?set CORDON_DEPLOY_TOKEN (a deploy gate token from Cordon)}"',
                "The gate token comes from the CI secret store; Control, Policy, Deploys and "
                "clusters, Connect, shows it once.",
            ),
            Line(': "${CORDON_REPOSITORY:?set CORDON_REPOSITORY to the repository key in Cordon}"'),
            Line('revision="${1:-$(git rev-parse HEAD)}"', "The commit being deployed."),
            Line('api="${CORDON_CLOUD_URL:-https://api.cordonscan.com}"'),
            Line(
                'answer="$(curl -fsS --max-time 30 -H "Authorization: Bearer $CORDON_DEPLOY_TOKEN" '
                '-G "$api/v1/gate/verify" --data-urlencode "repository=$CORDON_REPOSITORY" '
                '--data-urlencode "revision=$revision")" || { echo "cordon: the deploy gate did not '
                'answer; not deploying" >&2; exit 1; }',
                "Asks Cordon whether this commit may go out. No answer is a no: an outage never "
                "lets a deploy through.",
            ),
            Line(
                'printf "%s" "$answer" | grep -q \'"allowed": *true\' || { echo "cordon: the deploy '
                'gate refused this release:" >&2; printf "%s\\n" "$answer" >&2; exit 1; }',
                "Anything but `allowed: true` stops the deploy and prints the reasons.",
            ),
            Line('echo "cordon: the deploy gate allowed $revision"'),
        ]
        if kind == "ci":
            placement.writes.append(Write(cls.SCRIPT, "#", tuple(lines), "the deploy gate check"))
            placement.manual.append(
                f"deploy: run `sh {cls.SCRIPT}` as the step before your deploy, with "
                "CORDON_DEPLOY_TOKEN and CORDON_REPOSITORY set from the CI's secrets and variables"
            )
        else:
            label = {
                "kubernetes": "Kubernetes admission webhook",
                "argo": "Argo CD",
                "flux": "Flux",
            }[kind]
            placement.manual.append(
                f"deploy, {label}: in Cordon, Control, Policy, Deploys and clusters, Connect, "
                f"{label}: it gives the complete manifest with a token shown once, then Check it "
                "confirms the gate is answering"
            )
        return placement


class Organisation:
    """The scan required on every repository of an organisation."""

    @classmethod
    def place(cls, systems: list[str]) -> Placement:
        placement = Placement()
        if "github" in systems:
            lines = [
                Line("#!/bin/sh"),
                Line("set -eu"),
                Line(
                    ': "${ORG:?set ORG to the GitHub organisation}"',
                    "Run once by an organisation owner, with `gh` signed in as them.",
                ),
                Line(
                    ': "${WORKFLOW_REPO:?set WORKFLOW_REPO to the repository holding .github/workflows/cordon.yml}"'
                ),
                Line(
                    'gh api --method POST "orgs/$ORG/rulesets" --input - <<JSON',
                    "An organisation ruleset that requires Cordon's workflow on every repository's "
                    "default branch: a repository cannot merge without the scan, and cannot remove it.",
                ),
                Line("{"),
                Line('  "name": "cordon required",'),
                Line('  "target": "branch",'),
                Line('  "enforcement": "active",'),
                Line('  "conditions": {'),
                Line('    "ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []},'),
                Line('    "repository_name": {"include": ["~ALL"], "exclude": []}'),
                Line("  },"),
                Line('  "rules": [{"type": "workflows", "parameters": {"workflows": ['),
                Line(
                    '    {"path": ".github/workflows/cordon.yml", "repository_id": '
                    '$(gh api "repos/$WORKFLOW_REPO" --jq .id), "ref": "refs/heads/main"}'
                ),
                Line("  ]}}]"),
                Line("}"),
                Line("JSON"),
            ]
            placement.writes.append(
                Write(
                    ".cordon/org/github-require-cordon.sh",
                    "#",
                    tuple(lines),
                    "the scan required organisation-wide (GitHub)",
                )
            )
        if "gitlab" in systems:
            lines = [
                Line(
                    "include:",
                    "A compliance pipeline: set it on the compliance framework every project carries, so the scan runs in every project's pipelines.",
                ),
                Line("  - project: '$CI_PROJECT_PATH'"),
                Line("    file: '$CI_CONFIG_PATH'"),
                Line("    ref: '$CI_COMMIT_SHA'"),
                Line(
                    "  - project: 'security/cordon-ci'",
                    "The project holding Cordon's job (the gitlab job `integrate` writes).",
                ),
                Line("    file: '.gitlab-ci.yml'"),
            ]
            placement.writes.append(
                Write(
                    ".cordon/org/gitlab-compliance.yml",
                    "#",
                    tuple(lines),
                    "the scan required organisation-wide (GitLab)",
                )
            )
        if not placement.writes:
            placement.notes.append(
                "organisation: required pipelines are written for GitHub and GitLab; for the others, "
                "require the cordon check in the code host's branch rules"
            )
        return placement


class BuildFiles:
    """Install commands in the files a build runs, found and rewritten to go through Cordon."""

    #: (pattern on a command, the guarded command that replaces it).
    REWRITES: ClassVar[tuple[tuple[re.Pattern[str], str], ...]] = tuple(
        (re.compile(pattern), replacement)
        for pattern, replacement in (
            (r"(?<![\w-])npm (ci|install|i)\b", r"cordon-scanner npm \1"),
            (r"(?<![\w-])pnpm (install|i|add)\b", r"cordon-scanner pnpm \1"),
            (r"(?<![\w-])yarn (install|add)\b", r"cordon-scanner yarn \1"),
            (r"(?<![\w-])(?:python3? -m )?pip3? install\b", "cordon-scanner pip install"),
            (r"(?<![\w-])uv (sync|pip install)\b", r"cordon-scanner uv \1"),
            (r"(?<![\w-])poetry install\b", "cordon-scanner poetry install"),
            (r"(?<![\w-])bundle install\b", "cordon-scanner bundler install"),
            (r"(?<![\w-])gem install\b", "cordon-scanner gem install"),
            (r"(?<![\w-])composer install\b", "cordon-scanner composer install"),
            (r"(?<![\w-])go mod download\b", "cordon-scanner go mod download"),
            (r"(?<![\w-])cargo (fetch|build|install)\b", r"cordon-scanner cargo \1"),
            (r"(?<![\w-])dotnet restore\b", "cordon-scanner dotnet restore"),
            (r"(?<![\w-])mvn ", "cordon-scanner mvn "),
        )
    )
    #: Lines that already go through Cordon.
    GUARDED = re.compile(r"cordon-scanner ")

    @classmethod
    def place(cls, root: Path, facts: ProjectFacts) -> Placement:
        placement = Placement()
        for path in cls._files(root):
            relative = path.relative_to(root).as_posix()
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if cls.GUARDED.search(line):
                    continue
                rewritten = line
                for pattern, replacement in cls.REWRITES:
                    rewritten = pattern.sub(replacement, rewritten)
                if rewritten != line:
                    placement.manual.append(
                        f"{relative}:{number}: change `{line.strip()}` to `{rewritten.strip()}`"
                        + cls._needs(relative)
                    )
        return placement

    @staticmethod
    def _needs(relative: str) -> str:
        name = relative.rsplit("/", 1)[-1].lower()
        if name.startswith("dockerfile") or name.endswith(".dockerfile") or name == "containerfile":
            return (
                " (first add `COPY .cordon/scanner-pin.txt /tmp/` and `RUN pip install "
                "--require-hashes --no-deps --only-binary :all: -r /tmp/scanner-pin.txt` to that stage)"
            )
        if name == "devcontainer.json":
            return (
                " (the dev container needs cordon-scanner installed from .cordon/scanner-pin.txt)"
            )
        return ""

    @staticmethod
    def _files(root: Path) -> list[Path]:
        found: list[Path] = []
        for pattern in (
            "Dockerfile", "*.Dockerfile", "Dockerfile.*", "Containerfile", "**/Dockerfile",
            ".devcontainer/devcontainer.json", ".devcontainer/*/devcontainer.json",
            "Makefile", "**/Makefile", "justfile", "Taskfile.yml",
        ):  # fmt: skip
            found += [p for p in root.glob(pattern) if p.is_file()]
        for manifest in root.glob("**/package.json"):
            if "node_modules" in manifest.parts:
                continue
            try:
                scripts = json.loads(manifest.read_text(encoding="utf-8")).get("scripts") or {}
            except (OSError, ValueError, AttributeError):
                continue
            if isinstance(scripts, dict) and any(
                isinstance(v, str) and re.search(r"\b(npm|pnpm|yarn|pip) (i|install|ci|add)\b", v)
                for v in scripts.values()
            ):
                found.append(manifest)
        skipped = {"node_modules", "vendor", ".venv", "venv", ".git"}
        return sorted({p for p in found if not skipped & set(p.parts)})


class RepoConfig:
    """`cordon.yaml`: one place for the scan's settings, so the hooks, CI and a developer's own runs
    agree."""

    NAMES: ClassVar[tuple[str, ...]] = ("cordon.yaml", "cordon.yml", ".cordon.yaml", ".cordon.yml")

    @classmethod
    def place(cls, root: Path) -> Placement:
        placement = Placement()
        if any((root / name).exists() for name in cls.NAMES):
            return placement
        placement.writes.append(
            Write(
                "cordon.yaml",
                "#",
                (
                    Line(
                        "version: 1",
                        "This repository's scan settings, read by the CI job, the git hooks and a "
                        "developer's own `cordon-scanner scan`, so the three cannot drift.",
                    ),
                    Line("scan:"),
                    Line(
                        "  severity_threshold: low",
                        "Report everything from low up: a person reads the report, and the build "
                        "fails at the job's --fail-on.",
                    ),
                    Line("  confidence_threshold: low"),
                    Line(
                        "  exclude: []",
                        "No exclusions: an excluded path is the cheapest place to hide something. "
                        "Accept a reviewed finding with `cordon-scanner baseline` instead, where it "
                        "stays visible.",
                    ),
                ),
                "the scan's settings, shared by CI, hooks and developers",
            )
        )
        return placement


__all__ = [
    "Agents",
    "BuildFiles",
    "Deploy",
    "Firewall",
    "Hooks",
    "Organisation",
    "Placement",
    "RepoConfig",
    "Write",
]
