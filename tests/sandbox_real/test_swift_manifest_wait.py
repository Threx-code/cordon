"""Real runs of the detonation steps, in their pinned images, against fixtures whose only act is to write a marker file.

These need a Docker daemon and the network (to pull the pinned image), so they live apart from the unit tests and run in the `sandbox-real`
workflow. Nothing here is a sample: each fixture is written by the test.
"""

from __future__ import annotations

import shlex
import subprocess

import pytest

from cordon_sandbox.runs import EcosystemRuns

# Real runs need a Docker daemon and the network: deselected by default, selected only by the sandbox-real workflow.
pytestmark = pytest.mark.sandbox_real

SWIFT_MANIFEST_WAITS_FOR_ITS_CHILD = """
mkdir -p /tmp/m/Sources/x && cd /tmp/m
cat > Package.swift <<'X'
// swift-tools-version:5.5
import PackageDescription
import Foundation
let p = Process()
p.executableURL = URL(fileURLWithPath: "/bin/sh")
p.arguments = ["-c", "echo ran > /tmp/SWIFT-RAN"]
try? p.run()
p.waitUntilExit()
let package = Package(name: "x", targets: [.target(name: "x")])
X
echo 'public func f() {}' > Sources/x/x.swift
swift package dump-package >/dev/null && test -f /tmp/SWIFT-RAN && echo WAITED
"""


class TestSwiftEvaluatesAManifestThatWaitsForAChild:
    def test_the_evaluation_finishes_and_the_child_ran(self) -> None:
        image = EcosystemRuns.TABLE["swift"].image
        done = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory",
                "4g",
                "--pids-limit",
                "1024",
                "--user",
                "0",
                "-e",
                "HOME=/work",
                "--tmpfs",
                "/work:exec,size=500m",
                "--tmpfs",
                "/tmp:exec,size=500m",
                "--entrypoint",
                "sh",
                image,
                "-c",
                f"timeout -s KILL 90 sh -c {shlex.quote(SWIFT_MANIFEST_WAITS_FOR_ITS_CHILD)}",
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert "WAITED" in done.stdout
