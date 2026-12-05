"""The generated CI jobs: valid YAML, pinned, least privilege, fail closed, and in the right mode."""

from __future__ import annotations

import re

import pytest

from cordon_scanner.foundation.formats.datayaml import DataYaml
from cordon_scanner.integrate.ci import CiJobs, JobSettings
from cordon_scanner.integrate.explained import Explained
from cordon_scanner.integrate.installers import InstallStep

STEP = InstallStep("web", "npm", ("ci",), "installs exactly the lockfile")
YAML_SYSTEMS = [s for s, f in CiJobs.FILES.items() if f.comment == "#"]


def render(system: str, **settings: object) -> str:
    base: dict[str, object] = {"steps": (STEP,), "organization": "org-1"}
    base.update(settings)
    return Explained.render(
        CiJobs.lines(system, JobSettings(**base)),  # type: ignore[arg-type]
        CiJobs.FILES[system].comment,
    )


class TestEverySystem:
    @pytest.mark.parametrize("system", YAML_SYSTEMS)
    @pytest.mark.parametrize("mode", CiJobs.MODES)
    @pytest.mark.parametrize("upload", [False, True])
    def test_the_job_is_yaml_the_ci_can_read(self, system: str, mode: str, upload: bool) -> None:
        document = DataYaml.load(render(system, mode=mode, upload=upload), source=system)
        assert isinstance(document, dict) and document

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_the_scanner_is_installed_by_hash_from_wheels_only(self, system: str) -> None:
        text = render(system)
        assert "--require-hashes" in text
        assert "--only-binary :all:" in text
        assert ".cordon/scanner-pin.txt" in text

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_the_scan_fails_closed(self, system: str) -> None:
        assert "--fail-on-incomplete" in render(system)

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_installs_go_through_cordon(self, system: str) -> None:
        assert "cd web && cordon-scanner npm ci" in render(system)

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_every_line_that_does_something_is_explained(self, system: str) -> None:
        lines = CiJobs.lines(system, JobSettings(steps=(STEP,), organization="org-1"))
        doing = [
            index
            for index, line in enumerate(lines)
            if "cordon-scanner" in line.text or "pip install" in line.text
        ]
        # The reason sits on the line itself or on the step's name line just above it.
        assert doing and all(lines[i].why or lines[i - 1].why for i in doing)

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_no_secret_is_written(self, system: str) -> None:
        text = render(system, upload=True)
        assert not re.search(r"(api[_-]?key|password|secret)\s*[:=]\s*\S", text, re.IGNORECASE)

    def test_an_unknown_mode_is_refused(self) -> None:
        with pytest.raises(ValueError, match="mode"):
            CiJobs.lines("github", JobSettings(mode="loud"))


class TestGitHub:
    def test_every_action_is_pinned_to_a_commit(self) -> None:
        uses = re.findall(r"uses:\s*(\S+)", render("github"))
        assert uses
        assert all(re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref) for ref in uses), uses

    def test_never_pull_request_target(self) -> None:
        document = DataYaml.load(render("github"))
        assert "pull_request_target" not in document[True if True in document else "on"]

    def test_least_privilege(self) -> None:
        document = DataYaml.load(render("github"))
        assert document["permissions"] == {"contents": "read"}
        job = document["jobs"]["cordon"]
        assert job["permissions"] == {"contents": "read", "security-events": "write"}
        uploading = DataYaml.load(render("github", upload=True))["jobs"]["cordon"]
        assert uploading["permissions"]["id-token"] == "write"

    def test_the_checkout_keeps_no_token(self) -> None:
        steps = DataYaml.load(render("github"))["jobs"]["cordon"]["steps"]
        assert steps[0]["with"]["persist-credentials"] is False

    def test_watch_mode_never_fails_the_workflow_and_block_mode_does(self) -> None:
        watch = DataYaml.load(render("github", mode="watch"))["jobs"]["cordon"]
        block = DataYaml.load(render("github", mode="block"))["jobs"]["cordon"]
        assert watch["continue-on-error"] is True
        assert "continue-on-error" not in block


class TestGitLab:
    def test_watch_allows_failure_and_block_does_not(self) -> None:
        assert DataYaml.load(render("gitlab", mode="watch"))["cordon:scan"]["allow_failure"] is True
        assert (
            DataYaml.load(render("gitlab", mode="block"))["cordon:scan"]["allow_failure"] is False
        )

    def test_the_upload_uses_the_jobs_identity_token(self) -> None:
        job = DataYaml.load(render("gitlab", upload=True))["cordon:scan"]
        assert job["id_tokens"]["CORDON_ID_TOKEN"]["aud"] == "cordon"


class TestOrganisationNamedWhereTheCiCannotProveIt:
    @pytest.mark.parametrize("system", ["azure", "circleci", "buildkite"])
    def test_the_upload_names_the_organisation(self, system: str) -> None:
        assert "CORDON_ORGANIZATION" in render(system, upload=True)


class TestInstallsRunEvenWhenTheScanFails:
    @pytest.mark.parametrize("system", ["gitlab", "bitbucket", "circleci", "buildkite", "jenkins"])
    def test_a_failing_scan_is_recorded_and_fails_the_job_after_the_installs(
        self, system: str
    ) -> None:
        text = render(system, mode="block")
        scan_at = text.index("cordon-scanner scan")
        install_at = text.index("cordon-scanner npm ci")
        final_at = text.index("test ! -f .cordon-scan-failed")
        assert "|| touch .cordon-scan-failed" in text
        assert scan_at < install_at < final_at

    def test_github_runs_the_installs_unless_cancelled(self) -> None:
        steps = DataYaml.load(render("github", mode="block"))["jobs"]["cordon"]["steps"]
        [install] = [step for step in steps if "npm ci" in str(step.get("run", ""))]
        assert install["if"] == "${{ !cancelled() }}"

    def test_azure_runs_the_installs_after_a_failure(self) -> None:
        jobs = DataYaml.load(render("azure", mode="block"))["jobs"]
        [install] = [s for s in jobs[0]["steps"] if "npm ci" in str(s.get("script", ""))]
        assert install["condition"] == "succeededOrFailed()"

    def test_watch_mode_needs_no_deferral(self) -> None:
        assert ".cordon-scan-failed" not in render("gitlab", mode="watch")
