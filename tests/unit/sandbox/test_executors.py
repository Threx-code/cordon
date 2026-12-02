"""Where a run happens: a macOS machine behind an interface, a host architecture the image needs, and a formula's source delivered with it."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

import pytest

from cordon_sandbox import cli
from cordon_sandbox.executors import NOT_RUN, MacExecutor, Result
from cordon_sandbox.fetch import Artefact
from cordon_sandbox.fetch_images import FormulaSource, ImageDelivery
from cordon_sandbox.isolation import IsolationError
from cordon_sandbox.observe import Observer
from cordon_sandbox.runs import EcosystemRuns

DIGEST = "cordon-macos-base@sha256:" + "a" * 64


class FakeTransport:
    def __init__(self, offline: bool = True, fail_step: int | None = None) -> None:
        self.is_offline = offline
        self.fail_step = fail_step
        self.events: list[tuple[str, object]] = []

    def provision(self, base_image: str) -> str:
        self.events.append(("provision", base_image))
        return "vm-1"

    def offline(self, machine: str) -> bool:
        return self.is_offline

    def put(self, machine: str, name: str, data: bytes) -> None:
        self.events.append(("put", (name, data)))

    def run(self, machine: str, argv: Sequence[str], env: dict[str, str], timeout: int) -> Result:
        index = sum(1 for kind, _ in self.events if kind == "run")
        self.events.append(("run", (list(argv), env, timeout)))
        return Result(1 if index == self.fail_step else 0, "", "")

    def destroy(self, machine: str) -> None:
        self.events.append(("destroy", machine))


class TestAMacRunIsOneDisposableMachine:
    def test_the_artefact_is_put_on_a_new_machine_each_step_runs_and_the_machine_is_destroyed(
        self,
    ) -> None:
        transport = FakeTransport()
        result = MacExecutor(transport, DIGEST).run("pod.tgz", b"data", ["one", "two"], {"A": "1"})
        kinds = [kind for kind, _ in transport.events]
        assert result.ran and len(result.results) == 2
        assert kinds == ["provision", "put", "run", "run", "destroy"]
        assert transport.events[0] == ("provision", DIGEST)

    def test_a_failing_step_does_not_stop_the_next_and_the_machine_is_still_destroyed(self) -> None:
        transport = FakeTransport(fail_step=0)
        result = MacExecutor(transport, DIGEST).run("pod.tgz", b"d", ["one", "two"], {})
        assert [r.status for r in result.results] == [1, 0]
        assert transport.events[-1][0] == "destroy"

    def test_a_machine_with_a_route_out_runs_nothing_and_is_destroyed(self) -> None:
        transport = FakeTransport(offline=False)
        result = MacExecutor(transport, DIGEST).run("pod.tgz", b"d", ["one"], {})
        assert not result.ran and "route to the outside" in result.verdict
        assert [kind for kind, _ in transport.events] == ["provision", "destroy"]

    def test_no_runner_is_a_named_verdict_not_a_pass(self) -> None:
        result = MacExecutor(None).run("pod.tgz", b"d", ["one"], {})
        assert (result.ran, result.verdict) == (False, NOT_RUN)

    def test_a_base_image_named_without_a_digest_is_refused(self) -> None:
        with pytest.raises(IsolationError):
            MacExecutor(FakeTransport(), "cordon-macos-base:latest").run("p", b"d", ["x"], {})

    def test_the_cli_reports_no_runner_for_an_ecosystem_that_needs_one(self) -> None:
        mac = cli.SandboxCli.mac_pass("cocoapods", Artefact("p.tgz", b"d", "u"))
        assert mac is not None and not mac.ran
        assert cli.SandboxCli.mac_pass("npm", Artefact("p.tgz", b"d", "u")) is None


class TestCocoapodsRunsItsXcodeBuildOnTheMacMachine:
    def test_the_run_names_the_macos_executor_and_the_steps_install_the_pod_then_build_the_project(
        self,
    ) -> None:
        run = EcosystemRuns.TABLE["cocoapods"]
        assert run.executor == "macos"
        text = "\n".join(run.mac_steps)
        assert "pod install" in text and "xcodebuild" in text and "CODE_SIGNING_ALLOWED=NO" in text

    def test_every_other_ecosystem_runs_in_a_container(self) -> None:
        others = {eco for eco, run in EcosystemRuns.TABLE.items() if run.executor != "container"}
        assert others == {"cocoapods"}


class TestAnImageForOneArchitectureIsNotRunOnAnother:
    def test_homebrew_on_an_arm_host_is_refused_with_the_reason(self) -> None:
        with pytest.raises(IsolationError, match="built for x86_64 only"):
            Observer.require_arch("homebrew", "arm64")

    def test_homebrew_on_an_x86_host_and_other_ecosystems_anywhere_are_accepted(self) -> None:
        Observer.require_arch("homebrew", "x86_64")
        Observer.require_arch("homebrew", "AMD64")
        Observer.require_arch("npm", "arm64")

    def test_swift_is_refused_on_an_arm_host_where_a_manifest_that_waits_for_a_child_never_finishes(
        self,
    ) -> None:
        with pytest.raises(IsolationError, match="built for x86_64 only"):
            Observer.require_arch("swift", "aarch64")
        Observer.require_arch("swift", "x86_64")


FORMULA = 'class Demo < Formula\n  url "https://github.com/acme/demo/archive/v1.tar.gz"\n  sha256 "{sha}"\nend\n'


class TestAFormulasSourceIsDeliveredBesideIt:
    def test_the_source_is_kept_when_it_hashes_to_the_formulas_sha256(self) -> None:
        source = b"source bytes"
        formula = FORMULA.format(sha=hashlib.sha256(source).hexdigest()).encode()
        result = ImageDelivery.attach(
            "homebrew", Artefact("demo.rb", formula, "u"), lambda *_: source
        )
        assert result.images == (("source-v1.tar.gz", source),)

    def test_a_source_that_hashes_to_something_else_is_dropped(self) -> None:
        formula = FORMULA.format(sha="0" * 64).encode()
        artefact = Artefact("demo.rb", formula, "u")
        assert ImageDelivery.attach("homebrew", artefact, lambda *_: b"other").images == ()

    def test_a_source_that_cannot_be_fetched_is_dropped(self) -> None:
        def refuse(*_: object) -> bytes:
            raise IsolationError("no")

        artefact = Artefact("demo.rb", FORMULA.format(sha="0" * 64).encode(), "u")
        assert FormulaSource.attach(artefact, refuse) is artefact

    def test_the_install_points_the_formula_at_the_delivered_file(self) -> None:
        text = "\n".join(EcosystemRuns.TABLE["homebrew"].install)
        assert (
            "/work/images/source-*" in text
            and "file://$s" in text
            and "--build-from-source" in text
        )
