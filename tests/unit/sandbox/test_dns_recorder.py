"""The lookup recorder: every ecosystem's image has one in its own runtime, and each script is valid there."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_sandbox.dns_recorder import DnsRecorder
from cordon_scanner.ecosystems.registry import EcosystemRegistry


class TestEveryEcosystemHasARecorder:
    @pytest.mark.parametrize("ecosystem", sorted(EcosystemRegistry.BY_ID))
    def test_the_recorder_is_in_a_runtime_the_images_has(self, ecosystem: str) -> None:
        runtime = DnsRecorder.runtime_of(ecosystem)
        assert runtime in DnsRecorder.RUNTIME_SCRIPTS
        assert DnsRecorder.script_for(ecosystem) == DnsRecorder.RUNTIME_SCRIPTS[runtime]
        assert DnsRecorder.command_for(ecosystem).endswith(DnsRecorder.PATH)

    def test_the_three_in_observe_keep_their_own_runtimes(self) -> None:
        assert [DnsRecorder.runtime_of(e) for e in ("npm", "pypi", "rubygems")] == [
            "node",
            "python3",
            "ruby",
        ]


class TestEachScriptIsValidInItsRuntime:
    CHECKS: ClassVar[dict[str, list[str]]] = {
        "perl": ["perl", "-c"],
        "python3": ["python3", "-m", "py_compile"],
        "ruby": ["ruby", "-c"],
        "node": ["node", "--check"],
    }

    @pytest.mark.parametrize("runtime", sorted(CHECKS))
    def test_it_compiles(self, runtime: str, tmp_path: Path) -> None:
        argv = self.CHECKS[runtime]
        assert shutil.which(argv[0]), (
            f"{argv[0]} is not installed: every test job installs perl, python, ruby and node"
        )
        script = tmp_path / "recorder"
        script.write_text(DnsRecorder.RUNTIME_SCRIPTS[runtime], encoding="utf-8")
        done = subprocess.run(
            [*argv, str(script)], capture_output=True, text=True, timeout=30, check=False
        )
        assert done.returncode == 0, done.stderr
