"""The fix writers, one class per ecosystem: the table `FixSpec` and `DependencyFixer` decide by."""

from __future__ import annotations

from typing import ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles
from cordon_scanner.cloud.fix_writers.cargo import CargoWriter
from cordon_scanner.cloud.fix_writers.composer import ComposerWriter
from cordon_scanner.cloud.fix_writers.conda import CondaWriter
from cordon_scanner.cloud.fix_writers.cran import CranWriter
from cordon_scanner.cloud.fix_writers.gomod import GoWriter
from cordon_scanner.cloud.fix_writers.gradle import GradleWriter
from cordon_scanner.cloud.fix_writers.hackage import HackageWriter
from cordon_scanner.cloud.fix_writers.hex import HexWriter
from cordon_scanner.cloud.fix_writers.infra.actions import ActionsWriter
from cordon_scanner.cloud.fix_writers.infra.ansible import AnsibleWriter
from cordon_scanner.cloud.fix_writers.infra.bazel import BazelWriter
from cordon_scanner.cloud.fix_writers.infra.helm import HelmWriter
from cordon_scanner.cloud.fix_writers.infra.image import ImageWriter
from cordon_scanner.cloud.fix_writers.infra.terraform import TerraformWriter
from cordon_scanner.cloud.fix_writers.infra.vscode import VscodeWriter
from cordon_scanner.cloud.fix_writers.julia import JuliaWriter
from cordon_scanner.cloud.fix_writers.maven import MavenWriter
from cordon_scanner.cloud.fix_writers.native.cocoapods import CocoapodsWriter
from cordon_scanner.cloud.fix_writers.native.conan import ConanWriter
from cordon_scanner.cloud.fix_writers.native.nix import NixWriter
from cordon_scanner.cloud.fix_writers.native.swift import SwiftWriter
from cordon_scanner.cloud.fix_writers.native.vcpkg import VcpkgWriter
from cordon_scanner.cloud.fix_writers.nuget import NugetWriter
from cordon_scanner.cloud.fix_writers.opam import OpamWriter
from cordon_scanner.cloud.fix_writers.pub import PubWriter
from cordon_scanner.cloud.fix_writers.rubygems import RubygemsWriter


class FixWriters:
    #: The ecosystems a fix cannot be made for because the thing a fix moves does not exist there, and why.
    NOT_APPLICABLE: ClassVar[dict[str, str]] = {
        "homebrew": (
            "A Brewfile names formulae and never a version: Homebrew installs the formula's current version, so no pin "
            "exists to move (a versioned formula such as openssl@3 is another formula, not an older version of one)"
        ),
    }

    #: Each ecosystem a fix is written for (beyond npm and PyPI, whose writers are in `DependencyFixer`), by its id.
    TABLE: ClassVar[dict[str, type[FixWriter]]] = {
        BazelWriter.ecosystem: BazelWriter,
        CargoWriter.ecosystem: CargoWriter,
        CocoapodsWriter.ecosystem: CocoapodsWriter,
        ConanWriter.ecosystem: ConanWriter,
        ComposerWriter.ecosystem: ComposerWriter,
        ActionsWriter.ecosystem: ActionsWriter,
        AnsibleWriter.ecosystem: AnsibleWriter,
        CranWriter.ecosystem: CranWriter,
        CondaWriter.ecosystem: CondaWriter,
        GoWriter.ecosystem: GoWriter,
        HackageWriter.ecosystem: HackageWriter,
        HelmWriter.ecosystem: HelmWriter,
        ImageWriter.ecosystem: ImageWriter,
        GradleWriter.ecosystem: GradleWriter,
        MavenWriter.ecosystem: MavenWriter,
        NugetWriter.ecosystem: NugetWriter,
        OpamWriter.ecosystem: OpamWriter,
        HexWriter.ecosystem: HexWriter,
        JuliaWriter.ecosystem: JuliaWriter,
        PubWriter.ecosystem: PubWriter,
        RubygemsWriter.ecosystem: RubygemsWriter,
        NixWriter.ecosystem: NixWriter,
        SwiftWriter.ecosystem: SwiftWriter,
        VcpkgWriter.ecosystem: VcpkgWriter,
        TerraformWriter.ecosystem: TerraformWriter,
        VscodeWriter.ecosystem: VscodeWriter,
    }


__all__ = ["FixRefused", "FixWriter", "FixWriters", "RepoFiles"]
