"""Signed organisation profiles, `integrate check`, the job options, the code host and the rollout."""

from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING, Any

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.foundation.errors import ConfigError, CordonError
from cordon_scanner.foundation.formats.datayaml import DataYaml
from cordon_scanner.integrate.check import Checks
from cordon_scanner.integrate.ci import CiJobs, JobSettings
from cordon_scanner.integrate.codehost import CodeHost, Remote
from cordon_scanner.integrate.explained import Explained
from cordon_scanner.integrate.plan import Plan
from cordon_scanner.integrate.profile import PROFILE_TYPE, Profiles
from cordon_scanner.integrate.rollout import Outcome, Rollout
from kits.feedkit import FeedKit

if TYPE_CHECKING:
    from pathlib import Path

SEED = b"\x07" * 32
KEYS = {"org-key": FeedKit.public_key(SEED).hex()}


def signed(body: dict[str, Any], seed: bytes = SEED, keyid: str = "org-key") -> bytes:
    payload = json.dumps(body).encode()
    return json.dumps(
        {
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": keyid, "sig": FeedKit.sign(seed, payload).hex()}],
        }
    ).encode()


PROFILE = {"type": PROFILE_TYPE, "org": "acme", "mode": "warn", "fail_on": "high", "ci": ["github"]}


class TestProfiles:
    def test_a_profile_signed_by_a_pinned_key_is_used(self) -> None:
        profile = Profiles.verify(signed(PROFILE), KEYS, organisation="acme")
        assert (profile.mode, profile.ci, profile.key_id) == ("warn", ("github",), "org-key")

    def test_a_tampered_profile_is_refused(self) -> None:
        document = json.loads(signed(PROFILE))
        document["payload"] = base64.b64encode(
            json.dumps({**PROFILE, "mode": "watch"}).encode()
        ).decode()
        with pytest.raises(ConfigError, match="not signed by a pinned"):
            Profiles.verify(json.dumps(document).encode(), KEYS)

    def test_a_profile_signed_by_another_key_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="not signed by a pinned"):
            Profiles.verify(signed(PROFILE, seed=b"\x09" * 32), KEYS)

    def test_no_pinned_key_means_no_profile(self) -> None:
        with pytest.raises(ConfigError, match="no policy key"):
            Profiles.verify(signed(PROFILE), {})

    def test_another_organisations_profile_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="different organisation"):
            Profiles.verify(signed(PROFILE), KEYS, organisation="other")

    def test_a_run_may_be_stricter_but_never_weaker(self) -> None:
        profile = Profiles.verify(signed(PROFILE), KEYS)
        assert profile.stricter("block", "medium") == ("block", "medium")
        with pytest.raises(ConfigError, match="weaker"):
            profile.stricter("watch", "high")
        with pytest.raises(ConfigError, match="weaker"):
            profile.stricter("warn", "critical")

    def test_keys_parse_from_the_pinned_variable(self) -> None:
        assert Profiles.keys(f"org-key:{KEYS['org-key']}, junk") == KEYS

    def test_the_command_applies_a_profile_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / ".github" / "workflows").mkdir(parents=True)
        (tmp_path / "profile.json").write_bytes(signed(PROFILE))
        monkeypatch.setenv("CORDON_POLICY_KEYS", f"org-key:{KEYS['org-key']}")
        argv = [
            "integrate",
            "--path",
            str(tmp_path),
            "--profile",
            str(tmp_path / "profile.json"),
            "--write",
        ]
        assert CommandLine.run(argv) == 0
        text = (tmp_path / ".github" / "workflows" / "cordon.yml").read_text()
        assert "warn mode" in text.lower() and "continue-on-error" not in text
        weaker = [*argv, "--mode", "watch", "--fail-on", "critical"]
        assert CommandLine.run(weaker) == 3
        assert "weaker" in capsys.readouterr().err


class TestJobOptions:
    def test_a_mirror_and_a_carried_bundle_make_an_offline_job(self) -> None:
        settings = JobSettings(
            pip_index="https://pypi.example.internal/simple/", intel_bundle="/media/intel"
        )
        text = Explained.render(CiJobs.lines("gitlab", settings), "#")
        assert "--index-url https://pypi.example.internal/simple/" in text
        assert "advisories sync --bundle /media/intel" in text
        assert "--offline" in text

    def test_the_failure_threshold_is_the_one_asked_for(self) -> None:
        text = Explained.render(CiJobs.lines("github", JobSettings(fail_on="medium")), "#")
        assert "--fail-on medium" in text

    @pytest.mark.parametrize(
        ("runner", "image"), [("windows", "windows-latest"), ("macos", "macos-latest")]
    )
    def test_github_runs_bash_on_any_runner(self, runner: str, image: str) -> None:
        job = DataYaml.load(
            Explained.render(CiJobs.lines("github", JobSettings(runner=runner)), "#")
        )
        assert job["jobs"]["cordon"]["runs-on"] == image
        assert job["jobs"]["cordon"]["defaults"]["run"]["shell"] == "bash"

    def test_azure_uses_bash_steps_on_any_image(self) -> None:
        job = DataYaml.load(
            Explained.render(CiJobs.lines("azure", JobSettings(runner="windows")), "#")
        )
        assert job["pool"]["vmImage"] == "windows-latest"
        assert all("script" not in step for step in job["jobs"][0]["steps"])

    def test_unknown_values_are_refused(self) -> None:
        with pytest.raises(ValueError, match="runner"):
            CiJobs.lines("github", JobSettings(runner="beos"))
        with pytest.raises(ValueError, match="fail_on"):
            CiJobs.lines("github", JobSettings(fail_on="loud"))


class TestCheck:
    def test_a_fresh_integration_checks_clean(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / ".github" / "workflows").mkdir(parents=True)
        assert (
            CommandLine.run(["integrate", "--path", str(tmp_path), "ci", "github", "--write"]) == 0
        )
        capsys.readouterr()
        assert CommandLine.run(["integrate", "check", "--path", str(tmp_path)]) == 0
        out = capsys.readouterr().out
        assert "scanner pin" in out and "FAIL" not in out

    def test_a_hand_edit_and_missing_hooks_are_reported_with_the_fix(self, tmp_path: Path) -> None:
        (tmp_path / ".github" / "workflows").mkdir(parents=True)
        CommandLine.run(["integrate", "--path", str(tmp_path), "ci", "github", "hooks", "--write"])
        workflow = tmp_path / ".github" / "workflows" / "cordon.yml"
        workflow.write_text(
            workflow.read_text().replace("timeout-minutes: 30", "timeout-minutes: 9")
        )
        results = {r.name: r for r in Checks.run(tmp_path, Plan.managed_paths())}
        assert not results[".github/workflows/cordon.yml"].ok
        assert "--force" in results[".github/workflows/cordon.yml"].fix
        assert not results["git hooks"].ok and "pre-commit install" in results["git hooks"].fix

    def test_nothing_set_up_says_so(self, tmp_path: Path) -> None:
        assert CommandLine.run(["integrate", "check", "--path", str(tmp_path)]) == 1


class TestCodeHost:
    @pytest.mark.parametrize(
        ("url", "kind", "host", "path"),
        [
            (
                "https://github.com/cordonscan/cordon.git",
                "github",
                "github.com",
                "cordonscan/cordon",
            ),
            ("git@github.com:cordonscan/cordon.git", "github", "github.com", "cordonscan/cordon"),
            (
                "https://gitlab.com/acme/platform/api.git",
                "gitlab",
                "gitlab.com",
                "acme/platform/api",
            ),
            ("https://token@ghe.example.com/team/app", "github", "ghe.example.com", "team/app"),
        ],
    )
    def test_the_remote_is_read(self, url: str, kind: str, host: str, path: str) -> None:
        assert Remote.parse(url) == Remote(kind, host, path)

    def test_the_token_reaches_git_as_a_header_never_an_argument(self) -> None:
        auth = CodeHost(Remote("github", "github.com", "a/b"), "s3cret").git_auth()
        assert auth["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
        assert "s3cret" not in auth["GIT_CONFIG_VALUE_0"]
        assert base64.b64decode(auth["GIT_CONFIG_VALUE_0"].split()[-1]).decode().endswith(":s3cret")

    def test_no_token_is_refused_with_the_variable_to_set(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("GITHUB_TOKEN", "GH_TOKEN"):
            monkeypatch.delenv(name, raising=False)
        with pytest.raises(ConfigError) as caught:
            CodeHost.for_remote(Remote("github", "github.com", "a/b"))
        assert "GITHUB_TOKEN" in (caught.value.hint or "")

    def test_a_token_is_never_sent_over_plain_http(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GITHUB_API_URL", "http://api.example.com")
        with pytest.raises(ConfigError, match="not https"):
            CodeHost(Remote("github", "github.com", "a/b"), "t").request("GET", "user")

    def test_an_organisations_repositories_are_read_page_by_page(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        host = CodeHost(Remote("github", "github.com", "-"), "t")
        pages = {
            1: [{"full_name": f"acme/r{i}", "archived": i == 3} for i in range(100)],
            2: [{"full_name": "acme/last"}],
        }
        monkeypatch.setattr(
            host, "request", lambda method, path, body=None: pages[int(path.rsplit("page=", 1)[1])]
        )
        names = host.repositories("acme")
        assert len(names) == 100 and "acme/r3" not in names and names[-1] == "acme/last"


class TestRollout:
    def test_resumes_and_records_every_outcome(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = tmp_path / "state.json"
        rollout = Rollout(lambda root: None, state)  # type: ignore[arg-type, return-value]
        monkeypatch.setattr(Rollout, "PAUSE", 0.0)
        calls: list[str] = []

        def one(host: CodeHost, path: str) -> Outcome:
            calls.append(path)
            if path == "acme/broken":
                raise ConfigError("clone failed")
            if path == "acme/done":
                return Outcome(path, "skipped", "already integrated and current")
            return Outcome(path, "opened", f"https://github.com/{path}/pull/1")

        monkeypatch.setattr(rollout, "_one", one)
        host = CodeHost(Remote("github", "github.com", "-"), "t")
        first = rollout.run_many(host, ["acme/a", "acme/done", "acme/broken"])
        assert [o.result for o in first] == ["opened", "skipped", "failed"]
        calls.clear()
        second = rollout.run_many(host, ["acme/a", "acme/done", "acme/broken"])
        assert calls == ["acme/broken"]
        assert second[0].detail.endswith("(earlier run)")
        assert json.loads(state.read_text())["acme/a"]["result"] == "opened"

    def test_a_failure_is_a_cordon_error_not_a_crash(self) -> None:
        assert issubclass(ConfigError, CordonError)
