"""Every install step `integrate` writes goes through the install guard, and every ecosystem the
scanner reads has a step or a recorded reason."""

from __future__ import annotations

import pytest

from cordon_scanner.cli.commands.install.command import InstallGuardCommand
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.integrate.installers import Installers, InstallStep, NoStep
from cordon_scanner.integrate.project import Directory

#: Lockfile sets, one per kind of install step the generator writes.
CASES = [
    ("npm", ("package.json",), ("package-lock.json",)),
    ("npm", ("package.json",), ("pnpm-lock.yaml",)),
    ("npm", ("package.json",), ("yarn.lock",)),
    ("pypi", ("pyproject.toml",), ("uv.lock",)),
    ("pypi", ("pyproject.toml",), ("poetry.lock",)),
    ("pypi", (), ("requirements.txt",)),
    ("cargo", ("Cargo.toml",), ("Cargo.lock",)),
    ("gomod", ("go.mod",), ("go.sum",)),
    ("rubygems", ("Gemfile",), ("Gemfile.lock",)),
    ("nuget", ("app.csproj",), ("packages.lock.json",)),
    ("nuget", ("app.csproj",), ()),
    ("composer", ("composer.json",), ("composer.lock",)),
    ("maven", ("pom.xml",), ()),
    ("pub", ("pubspec.yaml",), ("pubspec.lock",)),
    ("hex", ("mix.exs",), ("mix.lock",)),
    ("terraform", ("main.tf",), (".terraform.lock.hcl",)),
    ("helm", ("Chart.yaml",), ("Chart.lock",)),
    ("ansible", ("requirements.yml",), ()),
]


class TestEveryStepIsGuarded:
    @pytest.mark.parametrize(("ecosystem", "manifests", "lockfiles"), CASES)
    def test_the_install_guard_intercepts_the_generated_command(
        self, ecosystem: str, manifests: tuple[str, ...], lockfiles: tuple[str, ...]
    ) -> None:
        step = Installers.step(ecosystem, Directory(".", manifests, lockfiles))
        assert isinstance(step, InstallStep), step
        guarded, _ = InstallGuardCommand._table()[step.tool]
        assert guarded(list(step.args)), f"`{step.command}` would pass through unscanned"

    @pytest.mark.parametrize(("ecosystem", "manifests", "lockfiles"), CASES)
    def test_the_tool_is_one_cordon_wraps(
        self, ecosystem: str, manifests: tuple[str, ...], lockfiles: tuple[str, ...]
    ) -> None:
        step = Installers.step(ecosystem, Directory(".", manifests, lockfiles))
        assert isinstance(step, InstallStep)
        assert step.tool in InstallGuardCommand.TOOLS


class TestEveryEcosystemIsAccountedFor:
    @pytest.mark.parametrize("ecosystem", [e.id for e in EcosystemRegistry.all_ecosystems()])
    def test_it_has_an_install_step_or_a_recorded_reason(self, ecosystem: str) -> None:
        chooser = getattr(Installers, f"_{ecosystem}", None)
        assert chooser is not None or ecosystem in Installers.NO_INSTALLER, (
            f"{ecosystem}: add its install step to Installers or its reason to NO_INSTALLER"
        )
        empty = Installers.step(ecosystem, Directory(".", (), ()))
        assert isinstance(empty, (InstallStep, NoStep))
        if isinstance(empty, NoStep):
            assert empty.reason

    @pytest.mark.parametrize("ecosystem", [e.id for e in EcosystemRegistry.all_ecosystems()])
    def test_it_is_a_target_a_developer_can_name(self, ecosystem: str) -> None:
        assert Installers.ecosystems_for(ecosystem) == (ecosystem,)

    def test_every_language_names_only_registered_ecosystems(self) -> None:
        known = {e.id for e in EcosystemRegistry.all_ecosystems()}
        for language, ecosystems in Installers.LANGUAGES.items():
            assert set(ecosystems) <= known, language

    def test_a_reason_is_never_a_step_in_disguise(self) -> None:
        assert not set(Installers.NO_INSTALLER) & {
            name[1:]
            for name in vars(Installers)
            if name.startswith("_") and not name.startswith("__")
        } - {"conda"}
