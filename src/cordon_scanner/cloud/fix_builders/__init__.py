"""The Runner's builders of a fix's values from its own registry, one class per ecosystem: the table a fix job's `versions`
and `payload` stages decide by. The platform checks what they build (`scans/helpers/fix/runner_shapes.py`) before anything is
applied."""

from __future__ import annotations

from typing import ClassVar

from cordon_scanner.cloud.fix_builders.ansible import AnsibleBuilder
from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder
from cordon_scanner.cloud.fix_builders.bazel import BazelBuilder
from cordon_scanner.cloud.fix_builders.cargo import CargoBuilder
from cordon_scanner.cloud.fix_builders.composer import ComposerBuilder
from cordon_scanner.cloud.fix_builders.conan import ConanBuilder
from cordon_scanner.cloud.fix_builders.conda import CondaBuilder
from cordon_scanner.cloud.fix_builders.cran import CranBuilder
from cordon_scanner.cloud.fix_builders.gomod import GomodBuilder
from cordon_scanner.cloud.fix_builders.gradle import GradleBuilder
from cordon_scanner.cloud.fix_builders.hackage import HackageBuilder
from cordon_scanner.cloud.fix_builders.helm import HelmBuilder
from cordon_scanner.cloud.fix_builders.hex import HexBuilder
from cordon_scanner.cloud.fix_builders.image import ImageBuilder
from cordon_scanner.cloud.fix_builders.maven import MavenBuilder
from cordon_scanner.cloud.fix_builders.npm import NpmBuilder
from cordon_scanner.cloud.fix_builders.nuget import NugetBuilder
from cordon_scanner.cloud.fix_builders.pub import PubBuilder
from cordon_scanner.cloud.fix_builders.pypi import PypiBuilder
from cordon_scanner.cloud.fix_builders.rubygems import RubygemsBuilder
from cordon_scanner.cloud.fix_builders.terraform import TerraformBuilder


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
        )
    }


class ClientBuilders:
    """The ecosystems read with their own client on this machine, which holds the remote and its credential."""

    TABLE: ClassVar[dict[str, type[ConanBuilder]]] = {
        builder.ecosystem: builder for builder in (ConanBuilder,)
    }


__all__ = ["BuildRefused", "ClientBuilders", "RunnerBuilder", "RunnerBuilders"]
