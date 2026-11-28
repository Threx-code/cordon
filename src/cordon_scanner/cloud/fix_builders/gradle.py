"""Gradle: its artefacts are Maven's, so the registry is a Maven repository and the values are none (see `MavenBuilder`)."""

from __future__ import annotations

from cordon_scanner.cloud.fix_builders.maven import MavenBuilder


class GradleBuilder(MavenBuilder):
    ecosystem = "gradle"
