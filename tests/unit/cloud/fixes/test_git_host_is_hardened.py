"""`GitHost`: what keeps the operator's credential on the host it was named for, and a repository from running anything here. Git
is replaced by a recorder, so nothing is run and no network is reached."""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.git_host import GitHost
from cordon_scanner.intel.base import PrivateRegistry
from support import requires_posix_modes

HOST = "git.acme.test"
SECRET = "s3cr3t-token-value"
USER_SECRET = "robot:s3cr3t-token-value"


class Recorder:
    """Stands for git: keeps every command, environment and working directory, and answers as scripted."""

    def __init__(
        self,
        *,
        code: int = 0,
        out: bytes = b"",
        err: bytes = b"",
        raises: BaseException | None = None,
    ) -> None:
        self.code, self.out, self.err, self.raises = code, out, err, raises
        self.runs: list[dict[str, Any]] = []

    def __call__(self, command: list[str], **keywords: Any) -> subprocess.CompletedProcess[bytes]:
        self.runs.append({"command": list(command), **keywords})
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(command, self.code, self.out, self.err)


class Kit:
    @staticmethod
    def host(
        recorder: Recorder,
        base: str = f"https://{HOST}",
        variable: str = "ACME_TOKEN",
        scheme: str = "",
    ) -> GitHost:
        return GitHost(PrivateRegistry(base, variable, scheme), recorder)


class Operator:
    @pytest.fixture(autouse=True)
    def operator_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ACME_TOKEN", SECRET)
        monkeypatch.setenv("ACME_BASIC", USER_SECRET)


class TestTheCommand(Operator):
    REQUIRED = (
        ("core.hooksPath=/dev/null", "no hook runs"),
        ("protocol.allow=never", "no protocol but the ones named"),
        ("protocol.https.allow=always", "https is the one named"),
        ("http.followRedirects=false", "a redirect is not followed"),
        ("submodule.recurse=false", "no submodule is fetched"),
        ("core.symlinks=false", "no symbolic link is made"),
        ("filter.lfs.smudge=", "no large-file filter runs"),
    )

    @pytest.mark.parametrize(("setting", "why"), REQUIRED, ids=[r[1] for r in REQUIRED])
    def test_every_git_command_carries_the_setting(self, setting: str, why: str) -> None:
        recorder = Recorder()
        host = Kit.host(recorder)
        host.tags(f"https://{HOST}/o/r.git")
        with host.bare(f"https://{HOST}/o/r.git") as clone:
            clone.names("")
        assert recorder.runs
        for run in recorder.runs:
            command = run["command"]
            assert command[0] == "git" and any(
                command[i] == "-c" and command[i + 1] == setting for i in range(len(command) - 1)
            ), why

    def test_nothing_is_checked_out_and_the_clone_is_bare_shallow_and_without_file_contents(
        self,
    ) -> None:
        recorder = Recorder()
        with Kit.host(recorder).bare(f"https://{HOST}/o/r.git"):
            pass
        clone = recorder.runs[0]["command"]
        assert (
            "clone" in clone
            and "--bare" in clone
            and "--depth" in clone
            and "--filter=blob:none" in clone
        )
        for run in recorder.runs:
            assert not {"checkout", "switch", "restore", "pull", "submodule", "worktree"} & set(
                run["command"]
            )

    def test_the_environment_allows_only_https_reads_no_configuration_and_asks_nothing(
        self, tmp_path: Path
    ) -> None:
        recorder = Recorder()
        Kit.host(recorder).tags(f"https://{HOST}/o/r.git")
        env = recorder.runs[0]["env"]
        assert env["GIT_ALLOW_PROTOCOL"] == "https" and env["GIT_TERMINAL_PROMPT"] == "0"
        assert (
            env["GIT_CONFIG_NOSYSTEM"] == "1"
            and env["GIT_CONFIG_GLOBAL"] == os.devnull
            and env["GIT_LFS_SKIP_SMUDGE"] == "1"
        )
        assert env["HOME"] != str(Path.home()), (
            "git's home is the request's own directory, not the user's"
        )
        assert set(env) <= {
            "PATH", "HOME", "LC_ALL", "GIT_TERMINAL_PROMPT", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_ALLOW_PROTOCOL",
            "GIT_LFS_SKIP_SMUDGE", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
        }  # fmt: skip
        assert not any(name.startswith("GIT_TRACE") or name == "GIT_CURL_VERBOSE" for name in env)


class TestTheCredential(Operator):
    def test_it_is_in_no_argument_of_any_command_and_in_no_address(self) -> None:
        recorder = Recorder()
        host = Kit.host(recorder)
        host.tags(f"https://{HOST}/o/r.git")
        with host.bare(f"https://{HOST}/o/r.git") as clone:
            clone.names("a")
            clone.read("a/b")
        for run in recorder.runs:
            line = " ".join(run["command"])
            assert (
                SECRET not in line and base64.b64encode(f"x:{SECRET}".encode()).decode() not in line
            )
            assert "@" not in "".join(w for w in run["command"] if w.startswith("https://"))

    def test_it_goes_as_a_header_scoped_to_the_host_and_only_there(self) -> None:
        recorder = Recorder()
        Kit.host(recorder).tags(f"https://{HOST}/o/r.git")
        env = recorder.runs[0]["env"]
        assert env["GIT_CONFIG_COUNT"] == "1"
        assert env["GIT_CONFIG_KEY_0"] == f"http.https://{HOST}/.extraheader"
        assert env["GIT_CONFIG_VALUE_0"] == f"Authorization: Bearer {SECRET}"
        assert [v for k, v in env.items() if SECRET in v] == [env["GIT_CONFIG_VALUE_0"]]

    def test_a_secret_with_a_colon_is_sent_as_basic_credentials(self) -> None:
        recorder = Recorder()
        Kit.host(recorder, variable="ACME_BASIC").tags(f"https://{HOST}/o/r.git")
        header = recorder.runs[0]["env"]["GIT_CONFIG_VALUE_0"]
        assert header == "Authorization: Basic " + base64.b64encode(USER_SECRET.encode()).decode()

    def test_a_scheme_the_operator_stated_is_the_one_used(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ACME_BEARER", "user:with-colon")
        recorder = Recorder()
        Kit.host(recorder, variable="ACME_BEARER", scheme="bearer").tags(f"https://{HOST}/o/r.git")
        assert (
            recorder.runs[0]["env"]["GIT_CONFIG_VALUE_0"] == "Authorization: Bearer user:with-colon"
        )

    def test_a_variable_that_is_not_set_is_refused_naming_the_variable_and_git_is_not_run(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ACME_TOKEN")
        recorder = Recorder()
        with pytest.raises(BuildRefused, match="ACME_TOKEN is not set"):
            Kit.host(recorder).tags(f"https://{HOST}/o/r.git")
        assert recorder.runs == []

    @pytest.mark.parametrize(
        "stderr",
        [
            f"fatal: Authentication failed for 'https://robot:{SECRET}@{HOST}/o/r.git/'".encode(),
            f"remote: HTTP 403 for user robot with {SECRET}".encode(),
            f"fatal: unable to access 'https://{HOST}/o/r.git/': Could not resolve host: {HOST} token={SECRET}".encode(),
            f"error: something unexpected about {SECRET}".encode(),
            f"fatal: repository 'https://{HOST}/o/private-name.git/' not found {SECRET}".encode(),
        ],
    )
    def test_a_failure_is_one_of_a_few_sentences_never_the_hosts_own_text(
        self, stderr: bytes
    ) -> None:
        recorder = Recorder(code=128, err=stderr)
        with pytest.raises(BuildRefused) as caught:
            Kit.host(recorder).tags(f"https://{HOST}/o/r.git")
        message = str(caught.value)
        assert (
            SECRET not in message
            and "private-name" not in message
            and HOST not in message
            and "robot" not in message
        )
        assert message in {
            "the host refused the credential",
            "the host does not hold this repository or file",
            "the host redirected the request, which is not followed",
            "the host could not be reached",
            "git could not read the repository",
        }

    def test_each_kind_of_failure_is_the_sentence_that_names_it(self) -> None:
        cases = {
            b"fatal: Authentication failed": "the host refused the credential",
            b"fatal: repository not found": "the host does not hold this repository or file",
            b"fatal: unable to access: redirect": "the host redirected the request, which is not followed",
            b"fatal: could not resolve host": "the host could not be reached",
            b"fatal: something else": "git could not read the repository",
        }
        for stderr, sentence in cases.items():
            with pytest.raises(BuildRefused, match=sentence):
                Kit.host(Recorder(code=128, err=stderr)).tags(f"https://{HOST}/o/r.git")

    @pytest.mark.parametrize("raised", [OSError("no git"), subprocess.TimeoutExpired("git", 1)])
    def test_git_missing_or_too_slow_is_a_refusal_not_a_crash(self, raised: BaseException) -> None:
        with pytest.raises(BuildRefused, match="git could not be run"):
            Kit.host(Recorder(raises=raised)).tags(f"https://{HOST}/o/r.git")


class TestTheAddress(Operator):
    @pytest.mark.parametrize(
        "url",
        [
            f"http://{HOST}/o/r.git",
            "https://evil.test/o/r.git",
            f"https://{HOST}.evil.test/o/r.git",
            f"https://evil.test@{HOST}/o/r.git",
            f"https://robot:x@{HOST}/o/r.git",
            f"https://{HOST}/o/r.git?x=1",
            f"https://{HOST}/o/r.git#frag",
            f"https://{HOST}:8443/o/r.git",
            "git@git.acme.test:o/r.git",
            "file:///etc/passwd",
            "ssh://git.acme.test/o/r.git",
            "",
        ],
    )
    def test_an_address_that_is_not_https_on_the_configured_host_exactly_is_refused_and_git_is_not_run(
        self, url: str
    ) -> None:
        recorder = Recorder()
        with pytest.raises(BuildRefused, match="not on the host"):
            Kit.host(recorder).tags(url)
        assert recorder.runs == []

    def test_the_host_is_compared_without_regard_to_case(self) -> None:
        recorder = Recorder()
        Kit.host(recorder).tags("https://GIT.ACME.TEST/o/r.git")
        assert recorder.runs[0]["command"][-1] == f"https://{HOST}/o/r.git"

    @pytest.mark.parametrize(
        "url",
        [
            f"https://{HOST}/other/r.git",
            f"https://{HOST}/org",
            f"https://{HOST}/org/../x/r.git",
            f"https://{HOST}/org//r.git",
        ],
    )
    def test_a_registry_with_a_path_holds_the_credential_for_that_path_only(self, url: str) -> None:
        recorder = Recorder()
        with pytest.raises(BuildRefused, match=r"not under the registry|not on the host"):
            Kit.host(recorder, base=f"https://{HOST}/org/team").tags(url)
        assert recorder.runs == []

    def test_a_path_under_the_registrys_own_is_read(self) -> None:
        recorder = Recorder()
        Kit.host(recorder, base=f"https://{HOST}/org").tags(f"https://{HOST}/org/team/r.git")
        assert recorder.runs

    @pytest.mark.parametrize(
        "path", ["../x", "/etc/passwd", "a/../b", "a b", "a;b", "a\nb", "-x", "a//b", "HEAD:../x"]
    )
    def test_a_path_in_a_registry_that_climbs_or_is_not_plain_is_refused(self, path: str) -> None:
        recorder = Recorder()
        with Kit.host(recorder).bare(f"https://{HOST}/o/r.git") as clone:
            before = len(recorder.runs)
            with pytest.raises(BuildRefused, match="not a path"):
                clone.read(path)
            assert len(recorder.runs) == before


class TestTheThrowawayDirectory(Operator):
    @requires_posix_modes
    def test_it_is_removed_when_the_request_ends_and_when_it_fails(self) -> None:
        homes: list[Path] = []

        class Spy(Recorder):
            def __call__(
                self, command: list[str], **keywords: Any
            ) -> subprocess.CompletedProcess[bytes]:
                homes.append(Path(keywords["env"]["HOME"]))
                assert homes[-1].is_dir() and (homes[-1].stat().st_mode & 0o077) == 0
                return super().__call__(command, **keywords)

        with Kit.host(Spy()).bare(f"https://{HOST}/o/r.git"):
            pass
        assert homes and not homes[0].exists()
        homes.clear()
        with (
            pytest.raises(BuildRefused),
            Kit.host(Spy(code=128, err=b"fatal: not found")).bare(f"https://{HOST}/o/r.git"),
        ):
            pass
        assert homes and not homes[0].exists()
        homes.clear()
        with pytest.raises(RuntimeError), Kit.host(Spy()).bare(f"https://{HOST}/o/r.git"):
            raise RuntimeError
        assert homes and not homes[0].exists()

    def test_what_git_prints_is_bounded(self) -> None:
        big = b"x" * (GitHost.MOST_BYTES + 10)
        with (
            pytest.raises(BuildRefused, match="larger than a fix reads"),
            Kit.host(Recorder(out=big)).bare(f"https://{HOST}/o/r.git") as clone,
        ):
            clone.read("a/b")
        with pytest.raises(BuildRefused, match="more tags"):
            Kit.host(Recorder(out=big)).tags(f"https://{HOST}/o/r.git")
