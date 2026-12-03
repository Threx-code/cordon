"""Both anchor matchers run on every platform the suite runs on.

The native matcher is compiled in place before the tests of every platform's test job, so the tests that need it run and
do not skip; the pure matcher, switched on by `CORDON_NO_NATIVE`, has a job of its own on each platform. These tests
hold the workflows to that: a step removed or a platform dropped fails here, not as a skip in a log nobody reads.
"""

from __future__ import annotations

from typing import Any

import pytest

from cordon_scanner.foundation.formats.datayaml import DataYaml
from support import ROOT

WORKFLOWS = ROOT / ".github" / "workflows"
PLATFORMS = ("tests-linux.yml", "tests-macos.yml", "tests-windows.yml")
BUILD = "python scripts/build/native_in_place.py"


class Workflow:
    @staticmethod
    def jobs(name: str) -> dict[str, Any]:
        return DataYaml.load((WORKFLOWS / name).read_text(encoding="utf-8"), source=name)["jobs"]

    @staticmethod
    def runs(job: dict[str, Any]) -> list[str]:
        return [step["run"] for step in job["steps"] if "run" in step]


class TestEveryTestJobBuildsTheNativeMatcher:
    @pytest.mark.parametrize("name", PLATFORMS)
    def test_the_matrix_job_builds_it_before_it_runs_a_test(self, name: str) -> None:
        steps = Workflow.runs(Workflow.jobs(name)["test"])
        built = [i for i, run in enumerate(steps) if run.strip().splitlines()[-1].strip() == BUILD]
        tested = [i for i, run in enumerate(steps) if "pytest" in run]
        assert built, f"{name}: the test job does not build the native matcher"
        assert tested and built[0] < tested[0], (
            f"{name}: the native matcher is built after the tests run"
        )

    @pytest.mark.parametrize("name", PLATFORMS)
    def test_the_build_is_the_required_one(self, name: str) -> None:
        text = (ROOT / "scripts" / "build" / "native_in_place.py").read_text(encoding="utf-8")
        assert 'CORDON_BUILD_NATIVE"] = "require"' in text, (
            "a missing compiler must fail the build, not skip the tests"
        )


class TestTheWindowsBuildHasMsvcs:
    def test_the_windows_job_loads_visual_studios_environment_in_the_step_that_builds(self) -> None:
        steps = [s for s in Workflow.jobs("tests-windows.yml")["test"]["steps"] if "run" in s]
        build = next(s for s in steps if s["run"].strip().splitlines()[-1].strip() == BUILD)
        assert build.get("shell") == "cmd"
        assert "vcvars64.bat" in build["run"] and "vswhere.exe" in build["run"]
        assert build["run"].index("vcvars64.bat") < build["run"].index(BUILD)


class TestThePureMatcherHasAJobOnEveryPlatform:
    @pytest.mark.parametrize(
        ("name", "job"),
        [
            ("tests-linux.yml", "pure-part"),
            ("tests-macos.yml", "pure"),
            ("tests-windows.yml", "pure"),
        ],
    )
    def test_the_job_turns_the_native_one_off_and_builds_nothing(self, name: str, job: str) -> None:
        found = Workflow.jobs(name)[job]
        env = [step.get("env", {}) for step in found["steps"] if "pytest" in step.get("run", "")]
        assert env and all(e.get("CORDON_NO_NATIVE") == "1" for e in env), (
            f"{name}: {job} does not set CORDON_NO_NATIVE"
        )
        assert BUILD not in [run.strip() for run in Workflow.runs(found)], (
            f"{name}: {job} builds the native matcher"
        )
        assert any("tests/unit/detect/binary" in run for run in Workflow.runs(found))

    def test_the_coverage_job_waits_for_the_pure_part_and_counts_all_five_files(self) -> None:
        coverage = Workflow.jobs("tests-linux.yml")["coverage"]
        assert set(coverage["needs"]) == {"test", "pure-part"}
        assert any("-eq 5" in run for run in Workflow.runs(coverage))


class TestTheWheelJobsRunFromACheckout:
    """An installed wheel does not ship the C source; the tests that read it take it from the checkout they run in."""

    def test_every_wheel_job_checks_the_repository_out_before_it_runs_pytest(self) -> None:
        for name, job in Workflow.jobs("native-wheels.yml").items():
            steps = job["steps"]
            checked = [
                i
                for i, step in enumerate(steps)
                if str(step.get("uses", "")).startswith("actions/checkout@")
            ]
            tested = [i for i, step in enumerate(steps) if "pytest" in step.get("run", "")]
            assert checked and tested and checked[0] < tested[0], (
                f"native-wheels.yml: {name} runs pytest without a checkout"
            )

    def test_the_source_the_tests_read_is_in_the_checkout(self) -> None:
        assert (ROOT / "src" / "cordon_scanner" / "_native" / "anchors.c").is_file()


class TestEveryTestJobFetchesThePolicyEngines:
    @pytest.mark.parametrize("name", PLATFORMS)
    def test_the_engines_are_fetched_on_the_pins_before_pytest_and_exported(
        self, name: str
    ) -> None:
        steps = Workflow.runs(Workflow.jobs(name)["test"])
        fetch = "python scripts/checks/policy_engines.py ci/policy-engines.json"
        fetched = [i for i, run in enumerate(steps) if run.strip().startswith(fetch)]
        tested = [i for i, run in enumerate(steps) if "pytest" in run]
        assert fetched and fetched[0] < tested[0], (
            f"{name}: the policy engines are not fetched before the tests"
        )
        assert '>> "$GITHUB_ENV"' in steps[fetched[0]], (
            f"{name}: CORDON_OPA and CORDON_CEDAR are not exported"
        )


class TestTheBenchLaneRunsWithItsLibraries:
    def test_a_job_installs_the_hash_locked_lane_and_runs_the_bench_tests(self) -> None:
        steps = Workflow.runs(Workflow.jobs("tests-linux.yml")["bench"])
        locked = [
            i
            for i, run in enumerate(steps)
            if run.strip() == "pip install --require-hashes -r bench/model/requirements.txt"
        ]
        tested = [i for i, run in enumerate(steps) if "pytest" in run and "tests/unit/bench" in run]
        assert locked and tested and locked[0] < tested[0]

    def test_the_lane_lock_names_both_libraries_the_tests_import(self) -> None:
        text = (ROOT / "bench" / "model" / "requirements.txt").read_text(encoding="utf-8")
        assert "numpy==" in text and "lightgbm==" in text


class TestEveryTestJobFetchesTheGplApps:
    @pytest.mark.parametrize("name", PLATFORMS)
    def test_the_apps_are_fetched_into_the_runner_before_pytest_and_exported(
        self, name: str
    ) -> None:
        steps = Workflow.runs(Workflow.jobs(name)["test"])
        fetch = "python scripts/checks/fetch_fdroid_apks.py tests/unit/data/rule_reference/android/fdroid/PROVENANCE.tsv"
        fetched = [i for i, run in enumerate(steps) if run.strip().startswith(fetch)]
        tested = [i for i, run in enumerate(steps) if "pytest" in run]
        assert fetched and fetched[0] < tested[0], (
            f"{name}: the GPL apps are not fetched before the tests"
        )
        assert '"$RUNNER_TEMP/apks" >> "$GITHUB_ENV"' in steps[fetched[0]], (
            f"{name}: the apps go outside the runner's temporary folder"
        )

    def test_no_gpl_app_is_committed(self) -> None:
        apks = ROOT / "tests" / "unit" / "data" / "rule_reference" / "android" / "fdroid" / "apks"
        table = (apks.parent / "PROVENANCE.tsv").read_text(encoding="utf-8").splitlines()[1:]
        gpl = {row.split("\t")[0] for row in table if row.split("\t")[3].startswith("GPL")}
        assert gpl and not gpl & {p.name for p in apks.iterdir()}


class TestEveryTestJobRequiresTheNativeMatcher:
    @pytest.mark.parametrize("name", PLATFORMS)
    def test_a_missing_compiler_fails_the_job_rather_than_skipping(self, name: str) -> None:
        env = Workflow.jobs(name)["test"].get("env", {})
        assert str(env.get("CORDON_TEST_REQUIRE_NATIVE")) == "1", (
            f"{name}: the test job does not set CORDON_TEST_REQUIRE_NATIVE"
        )
