"""The Runner's builders of a fix's values from its own registry, one class per ecosystem: the table a fix job's `versions`
and `payload` stages decide by. The platform checks what they build (`scans/helpers/fix/runner_shapes.py`) before anything is
applied."""

from __future__ import annotations

from typing import ClassVar

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder
from cordon_scanner.cloud.fix_builders.cargo import CargoBuilder
from cordon_scanner.cloud.fix_builders.composer import ComposerBuilder
from cordon_scanner.cloud.fix_builders.conan import ConanBuilder
from cordon_scanner.cloud.fix_builders.conda import CondaBuilder
from cordon_scanner.cloud.fix_builders.cran import CranBuilder
from cordon_scanner.cloud.fix_builders.gomod import GomodBuilder
from cordon_scanner.cloud.fix_builders.gradle import GradleBuilder
from cordon_scanner.cloud.fix_builders.hackage import HackageBuilder
from cordon_scanner.cloud.fix_builders.hex import HexBuilder
from cordon_scanner.cloud.fix_builders.hosts.actions import ActionsBuilder
from cordon_scanner.cloud.fix_builders.hosts.cocoapods import CocoapodsBuilder
from cordon_scanner.cloud.fix_builders.hosts.julia import JuliaBuilder
from cordon_scanner.cloud.fix_builders.hosts.nix import NixBuilder
from cordon_scanner.cloud.fix_builders.hosts.opam import OpamBuilder
from cordon_scanner.cloud.fix_builders.hosts.swift import SwiftBuilder
from cordon_scanner.cloud.fix_builders.hosts.vcpkg import VcpkgBuilder
from cordon_scanner.cloud.fix_builders.hosts.vscode import VscodeBuilder
from cordon_scanner.cloud.fix_builders.infra.ansible import AnsibleBuilder
from cordon_scanner.cloud.fix_builders.infra.bazel import BazelBuilder
from cordon_scanner.cloud.fix_builders.infra.helm import HelmBuilder
from cordon_scanner.cloud.fix_builders.infra.image import ImageBuilder
from cordon_scanner.cloud.fix_builders.infra.terraform import TerraformBuilder
from cordon_scanner.cloud.fix_builders.maven import MavenBuilder
from cordon_scanner.cloud.fix_builders.npm import NpmBuilder
from cordon_scanner.cloud.fix_builders.nuget import NugetBuilder
from cordon_scanner.cloud.fix_builders.pub import PubBuilder
from cordon_scanner.cloud.fix_builders.pypi import PypiBuilder
from cordon_scanner.cloud.fix_builders.rubygems import RubygemsBuilder


class RunnerBuilders:
    TABLE: ClassVar[dict[str, type[RunnerBuilder]]] = {
        builder.ecosystem: builder
        for builder in (
            NpmBuilder,
            PypiBuilder,
            CargoBuilder,
            MavenBuilder,
            GradleBuilder,
            RubygemsBuilder,
            NugetBuilder,
            ComposerBuilder,
            GomodBuilder,
            HexBuilder,
            PubBuilder,
            HackageBuilder,
            AnsibleBuilder,
            CranBuilder,
            CondaBuilder,
            TerraformBuilder,
            BazelBuilder,
            HelmBuilder,
            ImageBuilder,
            ActionsBuilder,
            SwiftBuilder,
            CocoapodsBuilder,
            JuliaBuilder,
            OpamBuilder,
            VcpkgBuilder,
            VscodeBuilder,
            NixBuilder,
        )
    }


class ClientBuilders:
    """The ecosystems whose public registry is read with no credential, and a private one with the runner's own."""

    TABLE: ClassVar[dict[str, type[ConanBuilder]]] = {
        builder.ecosystem: builder for builder in (ConanBuilder,)
    }


__all__ = ["BuildRefused", "ClientBuilders", "RunnerBuilder", "RunnerBuilders"]
