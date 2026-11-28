"""Flake inputs on an organisation's own git host (`hosts/nix.py`, `hosts/host_archive.py`), on the real archives and the real
`flake.lock` files of public GitHub, GitLab and Gitea hosts kept in `git_captures/`: the hash of the new commit's archive when the
archive of the locked commit hashes to the lock's `narHash`, the fallback when it does not (a repository whose `.gitattributes`
has `export-ignore`), when the budget is spent or when the kind of host is not known, and what the fallback writes. Nothing
here reaches a network: the host's answers are the kept archives."""

from __future__ import annotations

import io
import json
import subprocess
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.host_archive import (
    Budget,
    HostArchive,
    HostKinds,
)
from cordon_scanner.cloud.fix_builders.hosts.nix import NixBuilder
from cordon_scanner.cloud.fix_facts.nix import NixFacts
from cordon_scanner.cloud.fix_writers.native.nix import NixWriter
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from cordon_scanner.intel.base import PrivateRegistry
from support import ROOT

GIT = ROOT / "tests" / "unit" / "cloud" / "fixes" / "git_captures"
HOST = "git.acme.test"
SECRET = "s3cr3t-token-value"
OLD_VET = "54da2444a733cfa32b09f6a3f57365b554c0981c"
NEW_VET = "621ce6ac7bf1857774d7cc47d127655463864796"
LEXER = "49d08d54eba01710ab474c3d811153b9834cd569"
PLAIN_HTML = "87e8c32b8918a836c09475e0f668ea7c436d3758"


class Spec:
    @staticmethod
    def of(old: str, new: str, payload: dict[str, Any]) -> FixSpec:
        return FixSpec.from_options(
            {
                "ecosystem": "nix",
                "name": "gitea/gitea-vet",
                "from_version": old,
                "to_version": new,
                "branch": "cordon/fix-vet",
                "commit_message": "Bump gitea/gitea-vet",
                "payload": payload,
            }
        )


class Locks:
    @staticmethod
    def node(name: str, key: str) -> dict[str, Any]:
        nodes = json.loads((GIT / name).read_text(encoding="utf-8"))["nodes"]
        return (
            nodes[key]["locked"]
            if key in nodes
            else next(
                n["locked"]
                for n in nodes.values()
                if n.get("locked", {}).get("repo") == key
            )
        )


class Host:
    """The host's answers: the kept archive for each URL, the requests it was sent, and the answers it gives instead."""

    def __init__(
        self, archives: dict[str, str], redirects: dict[str, str] | None = None
    ) -> None:
        self.archives = {
            url: (GIT / name).read_bytes() for url, name in archives.items()
        }
        self.redirects = redirects or {}
        self.requests: list[tuple[str, dict[str, str]]] = []

    def __call__(self, request: Any, timeout: float | None = None) -> Any:
        url = request.full_url
        self.requests.append((url, {k.lower(): v for k, v in request.header_items()}))
        if url in self.redirects:
            headers = Message()
            headers["Location"] = self.redirects[url]
            raise urllib.error.HTTPError(url, 302, "Found", headers, None)
        if url not in self.archives:
            raise urllib.error.HTTPError(url, 404, "Not Found", Message(), None)
        return io.BytesIO(self.archives[url])


class ListedRefs:
    """What `git ls-remote` prints for the repository, whatever it is asked."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __call__(
        self, command: list[str], **_: Any
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, 0, self.text.encode(), b"")


class Setup:
    BASE = f"https://{HOST}"

    @staticmethod
    def builder(
        host: Host,
        facts: dict[str, Any],
        kind: str = "",
        refs: str = "",
        budget: Any = None,
    ) -> NixBuilder:
        fake = ListedRefs(refs)
        out = NixBuilder(PrivateRegistry(Setup.BASE, "ACME_TOKEN"), fake, host, budget)
        out.facts, out.host_type = facts, kind
        return out

    @staticmethod
    def vet_refs() -> str:
        return (
            f"{NEW_VET}\tHEAD\n{NEW_VET}\trefs/heads/main\n{OLD_VET}\trefs/heads/old\n"
        )


class Fixtures:
    """The fixtures the tests below use."""

    @pytest.fixture(autouse=True)
    def operator_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ACME_TOKEN", SECRET)


class TestGiteaMatch(Fixtures):
    URLS: ClassVar[dict[str, str]] = {
        f"{Setup.BASE}/api/v1/repos/gitea/gitea-vet/archive/{OLD_VET}.tar.gz": "gitea-gitea-vet-54da2444.tar.gz",
        f"{Setup.BASE}/api/v1/repos/gitea/gitea-vet/archive/{NEW_VET}.tar.gz": "gitea-gitea-vet-621ce6ac.tar.gz",
    }

    def run(self, host: Host | None = None) -> tuple[dict[str, Any], Host]:
        host = host or Host(self.URLS)
        locked = Locks.node("flake.lock.git-gitea-older", "vet")
        facts = {"type": "git", "ref": "main", "nar_hash": locked["narHash"]}
        builder = Setup.builder(host, facts, "gitea", Setup.vet_refs())
        found = builder.versions("gitea/gitea-vet")
        assert list(found) == [NEW_VET]
        return builder.payload(found, OLD_VET, NEW_VET), host

    def test_the_old_archive_hashes_to_the_lock_so_the_new_hash_is_taken_and_it_is_the_one_nix_wrote(
        self,
    ) -> None:
        payload, host = self.run()
        newer = Locks.node("flake.lock.git-gitea-and-github", "vet")
        assert payload == {
            "rev": NEW_VET,
            "nar_hash": newer["narHash"],
            "last_modified": newer["lastModified"],
        }
        assert [url.rsplit("/", 1)[1] for url, _ in host.requests] == [
            f"{OLD_VET}.tar.gz",
            f"{NEW_VET}.tar.gz",
        ]

    def test_the_credential_goes_only_to_the_host_in_a_header_and_never_into_an_address(
        self,
    ) -> None:
        _, host = self.run()
        for url, headers in host.requests:
            assert url.startswith(Setup.BASE + "/") and SECRET not in url
            assert headers["authorization"] == f"Bearer {SECRET}"

    def test_the_payload_is_what_the_writer_accepts_and_the_lock_then_holds_the_new_commit(
        self, tmp_path: Path
    ) -> None:
        payload, _ = self.run()
        NixWriter().check("gitea/gitea-vet", NEW_VET, payload)
        (tmp_path / "flake.lock").write_text(
            TestTheFallbackWrites.LOCK, encoding="utf-8"
        )
        spec = Spec.of(OLD_VET, NEW_VET, payload)
        DependencyFixer.apply(tmp_path, spec)
        written = json.loads((tmp_path / "flake.lock").read_text(encoding="utf-8"))[
            "nodes"
        ]["vet"]
        newer = Locks.node("flake.lock.git-gitea-and-github", "vet")
        assert {
            k: written["locked"][k] for k in ("rev", "narHash", "lastModified")
        } == {k: newer[k] for k in ("rev", "narHash", "lastModified")}
        assert (
            "revCount" not in written["locked"]
        ), "a count the archive cannot give is not left stale"
        assert written["original"] == {
            "ref": "main",
            "type": "git",
            "url": "https://gitea.com/gitea/gitea-vet",
        }


class TestGitLabAndGitHub(Fixtures):
    def test_gitlab_self_managed_hashes_to_the_lock_of_the_same_tree(self) -> None:
        locked = Locks.node("flake.lock.gitlab-plain-html", "site")
        url = f"{Setup.BASE}/api/v4/projects/pages%2Fplain-html/repository/archive.tar.gz?sha={PLAIN_HTML}"
        host = Host({url: "gitlab-pages-plain-html-87e8c32b.tar.gz"})
        archive = HostArchive(
            PrivateRegistry(Setup.BASE, "ACME_TOKEN"), HostKinds.TABLE["gitlab"], host
        )
        digest, modified = archive.hash("pages/plain-html", PLAIN_HTML, Budget())
        assert (digest, modified) == (locked["narHash"], locked["lastModified"])
        assert [u for u, _ in host.requests] == [url]

    def test_github_enterprise_takes_the_api_v3_tarball_and_follows_a_redirect_on_the_same_host(
        self,
    ) -> None:
        locked = Locks.node("flake.lock.nix-flake-utils", "systems")
        rev = locked["rev"]
        first = f"{Setup.BASE}/api/v3/repos/nix-systems/default/tarball/{rev}"
        final = f"{Setup.BASE}/codeload/nix-systems/default/legacy.tar.gz/{rev}"
        host = Host(
            {final: "github-nix-systems-default-d36eeed1.tar.gz"}, {first: final}
        )
        archive = HostArchive(
            PrivateRegistry(Setup.BASE, "ACME_TOKEN"), HostKinds.TABLE["github"], host
        )
        assert (
            archive.hash("nix-systems/default", rev, Budget())[0] == locked["narHash"]
        )
        assert [u for u, _ in host.requests] == [first, final]
        assert all(h["authorization"] == f"Bearer {SECRET}" for _, h in host.requests)

    @pytest.mark.parametrize(
        "target",
        [
            "https://elsewhere.test/x.tar.gz",
            "http://git.acme.test/x.tar.gz",
            "https://u:p@git.acme.test/x",
        ],
    )
    def test_a_redirect_to_another_host_or_scheme_is_not_followed_and_nothing_is_sent_there(
        self, target: str
    ) -> None:
        first = f"{Setup.BASE}/api/v3/repos/o/r/tarball/{LEXER}"
        host = Host({}, {first: target})
        archive = HostArchive(
            PrivateRegistry(Setup.BASE, "ACME_TOKEN"), HostKinds.TABLE["github"], host
        )
        with pytest.raises(BuildRefused, match="redirected"):
            archive.hash("o/r", LEXER, Budget())
        assert [u for u, _ in host.requests] == [first]


class TestSelfCheckFails(Fixtures):
    def test_an_archive_that_lacks_what_export_ignore_leaves_out_does_not_match_nixs_hash_so_the_fix_falls_back(
        self,
    ) -> None:
        locked = Locks.node("flake.lock.git-gitea-and-github", "lexer")
        host = Host(
            {
                f"{Setup.BASE}/api/v3/repos/doctrine/lexer/tarball/{LEXER}": "github-doctrine-lexer-49d08d54.tar.gz"
            }
        )
        facts = {"type": "git", "ref": "3.0.x", "nar_hash": locked["narHash"]}
        builder = Setup.builder(host, facts, "github")
        builder.name = "doctrine/lexer"
        found = {"b" * 40: {"ref": "3.0.x"}}
        assert builder.payload(found, LEXER, "b" * 40) == {
            "rev": "b" * 40,
            "ref": "3.0.x",
            "fallback": "self-check",
        }
        assert (
            len(host.requests) == 1
        ), "the new commit's archive is not fetched once the check has failed"

    def test_no_hash_is_carried_in_a_fallback(self) -> None:
        locked = Locks.node("flake.lock.git-gitea-and-github", "lexer")
        host = Host(
            {
                f"{Setup.BASE}/api/v3/repos/doctrine/lexer/tarball/{LEXER}": "github-doctrine-lexer-49d08d54.tar.gz"
            }
        )
        builder = Setup.builder(
            host, {"type": "git", "ref": "", "nar_hash": locked["narHash"]}, "github"
        )
        builder.name = "doctrine/lexer"
        out = builder.payload({"c" * 40: {"ref": ""}}, LEXER, "c" * 40)
        assert set(out) == {"rev", "ref", "fallback"}

    @pytest.mark.parametrize(
        "facts",
        [
            {"type": "git", "ref": ""},
            {"type": "git", "ref": "", "nar_hash": "not a hash"},
        ],
    )
    def test_a_lock_without_a_usable_narhash_cannot_be_checked_against_and_falls_back(
        self, facts: dict[str, Any]
    ) -> None:
        host = Host({})
        builder = Setup.builder(host, facts, "gitea")
        builder.name = "gitea/gitea-vet"
        assert (
            builder.payload({NEW_VET: {"ref": ""}}, OLD_VET, NEW_VET)["fallback"]
            == "self-check"
        )
        assert host.requests == []

    def test_an_archive_that_is_not_a_tarball_or_is_missing_falls_back_rather_than_failing_the_fix(
        self,
    ) -> None:
        url = f"{Setup.BASE}/api/v1/repos/gitea/gitea-vet/archive/{OLD_VET}.tar.gz"
        host = Host({url: "CAPTURES.md"})
        builder = Setup.builder(
            host,
            {"type": "git", "ref": "", "nar_hash": "sha256-" + "A" * 43 + "="},
            "gitea",
        )
        builder.name = "gitea/gitea-vet"
        assert (
            builder.payload({NEW_VET: {"ref": ""}}, OLD_VET, NEW_VET)["fallback"]
            == "self-check"
        )


class TestBudget(Fixtures):
    URLS = TestGiteaMatch.URLS

    def build(
        self, budget: Budget, host: Host | None = None
    ) -> tuple[dict[str, Any], Host]:
        host = host or Host(self.URLS)
        locked = Locks.node("flake.lock.git-gitea-older", "vet")
        builder = Setup.builder(
            host,
            {"type": "git", "ref": "main", "nar_hash": locked["narHash"]},
            "gitea",
            Setup.vet_refs(),
            lambda: budget,
        )
        builder.name = "gitea/gitea-vet"
        return builder.payload({NEW_VET: {"ref": "main"}}, OLD_VET, NEW_VET), host

    def test_the_two_gigabytes_and_ten_minutes_are_the_limits_of_one_input(
        self,
    ) -> None:
        assert Budget.BYTES == 2 * 1024**3 and Budget.SECONDS == 600

    def test_more_bytes_than_the_budget_falls_back_and_stops_downloading(self) -> None:
        out, host = self.build(Budget(bytes_=1000))
        assert out["fallback"] == "budget" and len(host.requests) == 1

    def test_the_bytes_of_both_archives_are_charged_to_one_budget(self) -> None:
        one = len((GIT / "gitea-gitea-vet-54da2444.tar.gz").read_bytes())
        out, _ = self.build(Budget(bytes_=one + 10))
        assert out["fallback"] == "budget"
        both = one + len((GIT / "gitea-gitea-vet-621ce6ac.tar.gz").read_bytes())
        assert "fallback" not in self.build(Budget(bytes_=both))[0]

    def test_more_time_than_the_budget_falls_back(self) -> None:
        ticks = iter(range(0, 10_000, 400))
        out, _ = self.build(Budget(clock=lambda: float(next(ticks))))
        assert out["fallback"] == "budget"

    def test_time_is_checked_before_a_request_as_well_as_while_reading(self) -> None:
        out, host = self.build(Budget(seconds=-1.0))
        assert out["fallback"] == "budget" and host.requests == []


class TestUnknownHost(Fixtures):
    def test_a_host_of_a_kind_the_operator_has_not_named_falls_back_without_a_request(
        self,
    ) -> None:
        host = Host({})
        locked = Locks.node("flake.lock.git-gitea-older", "vet")
        builder = Setup.builder(
            host, {"type": "git", "ref": "main", "nar_hash": locked["narHash"]}, ""
        )
        assert (
            builder.payload({NEW_VET: {"ref": "main"}}, OLD_VET, NEW_VET)["fallback"]
            == "host-type"
        )
        assert host.requests == []

    def test_a_kind_that_is_not_one_of_the_three_is_not_a_kind(self) -> None:
        assert set(HostKinds.TABLE) == {"github", "gitlab", "gitea"}
        builder = Setup.builder(Host({}), {"type": "git", "ref": ""}, "bitbucket")
        assert builder.kind() is None

    def test_an_input_locked_as_github_or_gitlab_is_on_that_kind_of_host_unless_the_operator_says_otherwise(
        self,
    ) -> None:
        assert (
            Setup.builder(Host({}), {"type": "github"}).kind()
            is HostKinds.TABLE["github"]
        )
        assert (
            Setup.builder(Host({}), {"type": "gitlab"}).kind()
            is HostKinds.TABLE["gitlab"]
        )
        assert (
            Setup.builder(Host({}), {"type": "github"}, "gitea").kind()
            is HostKinds.TABLE["gitea"]
        )

    @pytest.mark.parametrize("name", ["../x/y", "a/b/c", "a", "-x/y", "a/..", "a b/c"])
    def test_a_name_that_is_not_a_repository_is_refused_before_anything_is_asked(
        self, name: str
    ) -> None:
        host = Host({})
        with pytest.raises(BuildRefused):
            Setup.builder(host, {"type": "git", "ref": ""}, "gitea").versions(name)
        assert host.requests == []

    @pytest.mark.parametrize(
        "rev", ["main", "A" * 40, "a" * 39, "a" * 40 + "/../x", ""]
    )
    def test_a_commit_that_is_not_forty_hex_digits_is_not_put_in_an_address(
        self, rev: str
    ) -> None:
        archive = HostArchive(
            PrivateRegistry(Setup.BASE, "ACME_TOKEN"),
            HostKinds.TABLE["gitea"],
            Host({}),
        )
        with pytest.raises(BuildRefused):
            archive.address("gitea/gitea-vet", rev)

    def test_a_missing_credential_is_a_refusal_that_names_the_variable_and_not_its_value(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ACME_TOKEN")
        archive = HostArchive(
            PrivateRegistry(Setup.BASE, "ACME_TOKEN"),
            HostKinds.TABLE["gitea"],
            Host({}),
        )
        with pytest.raises(BuildRefused, match="ACME_TOKEN"):
            archive.hash("gitea/gitea-vet", NEW_VET, Budget())


class TestTheFallbackWrites(Fixtures):
    #: The real lock of the older commit, with the `rev` Nix records on `original` when a commit is asked for taken off it: the input
    #: as a flake follows a branch, locked at that commit.
    LOCK = (
        (GIT / "flake.lock.git-gitea-older")
        .read_text(encoding="utf-8")
        .replace(f'        "rev": "{OLD_VET}",\n        "type"', '        "type"')
    )
    FLAKE = 'inputs.vet = { url = "git+https://gitea.com/gitea/gitea-vet?ref=main"; flake = false; };\noutputs = { self, ... }: { };\n'

    def repo(self, tmp_path: Path, flake: str | None = None) -> Path:
        (tmp_path / "flake.lock").write_text(self.LOCK, encoding="utf-8")
        (tmp_path / "flake.nix").write_text(
            self.FLAKE if flake is None else flake, encoding="utf-8"
        )
        return tmp_path

    def spec(self, ref: str = "main", why: str = "self-check") -> FixSpec:
        return Spec.of(OLD_VET, NEW_VET, {"rev": NEW_VET, "ref": ref, "fallback": why})

    def test_a_branch_input_loses_only_its_lock_entry_and_the_inputs_that_pointed_at_it(
        self, tmp_path: Path
    ) -> None:
        repo = self.repo(tmp_path)
        changed = DependencyFixer.apply(repo, self.spec())
        assert changed == ["flake.lock"]
        document = json.loads((repo / "flake.lock").read_text(encoding="utf-8"))
        assert (
            "vet" not in document["nodes"]
            and document["nodes"]["root"].get("inputs", {}) == {}
        )
        assert (repo / "flake.nix").read_text(encoding="utf-8") == self.FLAKE

    def test_a_tag_input_has_its_ref_moved_in_flake_nix_and_its_lock_entry_dropped(
        self, tmp_path: Path
    ) -> None:
        lock = self.LOCK.replace('"ref": "main"', '"ref": "v1.0.0"')
        flake = self.FLAKE.replace("?ref=main", "?ref=v1.0.0")
        repo = self.repo(tmp_path, flake)
        (repo / "flake.lock").write_text(lock, encoding="utf-8")
        changed = DependencyFixer.apply(repo, self.spec("v1.1.0"))
        assert sorted(changed) == ["flake.lock", "flake.nix"]
        assert (repo / "flake.nix").read_text(encoding="utf-8") == flake.replace(
            "v1.0.0", "v1.1.0"
        )
        assert (
            "vet"
            not in json.loads((repo / "flake.lock").read_text(encoding="utf-8"))[
                "nodes"
            ]
        )

    def test_a_flake_nix_that_does_not_name_the_input_with_its_ref_is_left_to_the_author(
        self, tmp_path: Path
    ) -> None:
        lock = self.LOCK.replace('"ref": "main"', '"ref": "v1.0.0"')
        repo = self.repo(tmp_path, "{ inputs = { }; }\n")
        (repo / "flake.lock").write_text(lock, encoding="utf-8")
        with pytest.raises(FixRefused, match=r"flake\.nix"):
            DependencyFixer.apply(repo, self.spec("v1.1.0"))
        assert (repo / "flake.lock").read_text(encoding="utf-8") == lock

    def test_what_a_fallback_may_carry_is_checked(self) -> None:
        writer = NixWriter()
        writer.check(
            "gitea/gitea-vet",
            NEW_VET,
            {"rev": NEW_VET, "ref": "main", "fallback": "budget"},
        )
        for bad in (
            {"rev": NEW_VET, "ref": "main", "fallback": "because"},
            {
                "rev": NEW_VET,
                "ref": "main",
                "fallback": "budget",
                "nar_hash": "sha256-" + "A" * 43 + "=",
            },
            {"rev": NEW_VET, "fallback": "budget"},
            {"rev": NEW_VET, "ref": "../x", "fallback": "budget"},
            {"rev": NEW_VET, "ref": "a..b", "fallback": "budget"},
        ):
            with pytest.raises(FixRefused):
                writer.check("gitea/gitea-vet", NEW_VET, bad)

    def test_a_full_payload_without_its_hash_or_time_is_refused(self) -> None:
        for bad in (
            {"rev": NEW_VET},
            {"rev": NEW_VET, "nar_hash": "x", "last_modified": 1},
            {
                "rev": NEW_VET,
                "nar_hash": "sha256-" + "A" * 43 + "=",
                "last_modified": "1",
            },
        ):
            with pytest.raises(FixRefused):
                NixWriter().check("gitea/gitea-vet", NEW_VET, bad)


class TestTheFacts(Fixtures):
    def test_the_locked_hash_the_type_and_the_ref_are_read_from_the_lock(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "flake.lock").write_text(
            (GIT / "flake.lock.git-gitea-older").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        facts = NixFacts().read(tmp_path, "gitea/gitea-vet", OLD_VET)
        assert facts == {
            "type": "git",
            "ref": "main",
            "nar_hash": Locks.node("flake.lock.git-gitea-older", "vet")["narHash"],
        }


class TestTheRunnerHandsTheOperatorsKindToTheBuilder(Fixtures):
    def test_the_kind_named_for_the_registrys_host_reaches_the_builder_and_no_other(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.cloud import runner

        seen: list[str] = []

        def payload(
            self: NixBuilder, found: dict[str, Any], current: str, target: str
        ) -> dict[str, Any]:
            seen.append(self.host_type)
            return {"rev": target, "ref": "", "fallback": "budget"}

        monkeypatch.setattr(
            NixBuilder, "versions", lambda self, name: {NEW_VET: {"ref": ""}}
        )
        monkeypatch.setattr(NixBuilder, "payload", payload)
        options = {
            "stage": "payload",
            "ecosystem": "nix",
            "name": "gitea/gitea-vet",
            "from_version": OLD_VET,
            "to_version": NEW_VET,
            "source": Setup.BASE,
            "facts": {"type": "git", "ref": "", "nar_hash": "x"},
        }
        job = runner.Job(
            id="j",
            lease_id="l",
            lease_seconds=60,
            target={"type": "git", "url": "https://github.com/acme/app"},
            options=options,
            kind="fix",
        )
        for kinds, expected in ((((HOST, "gitea"),), "gitea"), ((), "")):
            config = runner.RunnerConfig(
                url="https://cloud.example/api",
                token="rt",
                runner_id="r",
                allowed_hosts=frozenset({"github.com"}),
                work_dir=tmp_path,
                make_fixes=True,
                registries=(PrivateRegistry(Setup.BASE, "ACME_TOKEN"),),
                git_host_types=kinds,
            )
            assert (
                runner.CloudRunner.execute_build(job, config)["status"] == "succeeded"
            )
            assert seen[-1] == expected


class TestTheFallbackPullRequestEndToEnd(Fixtures):
    """The branch the Runner pushes for a fallback, in a real git repository: the files it changes, what it leaves in them, and
    the report it makes (the lock is still to be made)."""

    API = "https://cloud.example/api"

    @staticmethod
    def git(*args: str, cwd: Path) -> str:
        return subprocess.run(
            ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
        ).stdout

    def origin(self, tmp_path: Path, flake: str, lock: str) -> Path:
        seed = tmp_path / "seed"
        seed.mkdir()
        (seed / "flake.nix").write_text(flake, encoding="utf-8")
        (seed / "flake.lock").write_text(lock, encoding="utf-8")
        for args in (
            ("init", "-q", "-b", "main"),
            ("add", "."),
            ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"),
        ):
            self.git(*args, cwd=seed)
        bare = tmp_path / "origin.git"
        self.git("clone", "-q", "--bare", str(seed), str(bare), cwd=tmp_path)
        return bare

    def run(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        flake: str,
        lock: str,
        payload: dict[str, Any],
    ):
        from cordon_scanner.cloud import runner

        bare = self.origin(tmp_path, flake, lock)

        def run(command, *, env, capture_output, timeout, check):
            opened = [
                p
                for i, p in enumerate(command)
                if p != "protocol.file.allow=never"
                and not (p == "-c" and command[i + 1] == "protocol.file.allow=never")
            ]
            return subprocess.run(
                opened,
                env={**env, "GIT_ALLOW_PROTOCOL": "file"},
                capture_output=capture_output,
                timeout=timeout,
                check=check,
            )

        def fetch(target, config, into):
            destination = into / "repo"
            subprocess.run(
                [
                    "git",
                    "clone",
                    "-q",
                    "--depth",
                    "1",
                    f"file://{bare}",
                    str(destination),
                ],
                check=True,
                capture_output=True,
            )
            return destination

        monkeypatch.setattr(
            runner.CloudRunner, "heartbeat", staticmethod(lambda *a, **k: True)
        )
        work = tmp_path / "work"
        work.mkdir()
        config = runner.RunnerConfig(
            url=self.API,
            token="rt",
            runner_id="r1",
            allowed_hosts=frozenset({"github.com"}),
            work_dir=work,
            make_fixes=True,
        )
        job = runner.Job(
            id="j1",
            lease_id="l1",
            lease_seconds=300,
            kind="fix",
            target={
                "type": "git",
                "url": "https://github.com/acme/app",
                "token": "ghs_x",
            },
            options={
                "ecosystem": "nix",
                "name": "gitea/gitea-vet",
                "from_version": OLD_VET,
                "to_version": NEW_VET,
                "branch": "cordon/fix-gitea-vet",
                "commit_message": "Bump gitea/gitea-vet",
                "payload": payload,
            },
        )
        outcome = runner.CloudRunner.execute_fix(
            job, config, fetchers={"git": fetch}, run=run
        )
        return bare, outcome

    def test_a_fallback_changes_the_lock_and_the_ref_only_and_reports_the_lock_as_still_to_make(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        flake = TestTheFallbackWrites.FLAKE.replace("?ref=main", "?ref=v1.0.0")
        lock = TestTheFallbackWrites.LOCK.replace('"ref": "main"', '"ref": "v1.0.0"')
        bare, outcome = self.run(
            tmp_path,
            monkeypatch,
            flake,
            lock,
            {"rev": NEW_VET, "ref": "v1.1.0", "fallback": "self-check"},
        )
        assert outcome["status"] == "succeeded", outcome
        assert outcome["fix"]["lock"] == "pending"
        branch = outcome["fix"]["branch"]
        assert self.git("diff", "--name-only", "main", branch, cwd=bare).split() == [
            "flake.lock",
            "flake.nix",
        ]
        assert "v1.1.0" in self.git("show", f"{branch}:flake.nix", cwd=bare)
        assert "gitea-vet" not in self.git("show", f"{branch}:flake.lock", cwd=bare)

    def test_a_full_fix_reports_no_pending_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        newer = Locks.node("flake.lock.git-gitea-and-github", "vet")
        payload = {
            "rev": NEW_VET,
            "nar_hash": newer["narHash"],
            "last_modified": newer["lastModified"],
        }
        _, outcome = self.run(
            tmp_path,
            monkeypatch,
            TestTheFallbackWrites.FLAKE,
            TestTheFallbackWrites.LOCK,
            payload,
        )
        assert outcome["status"] == "succeeded", outcome
        assert "lock" not in outcome["fix"]


class TestAStaleHashIsRefused(Fixtures):
    def test_a_commit_moved_with_the_hash_the_lock_already_holds_is_refused_and_nothing_is_written(
        self, tmp_path: Path
    ) -> None:
        lock = TestTheFallbackWrites.LOCK
        (tmp_path / "flake.lock").write_text(lock, encoding="utf-8")
        stale = Locks.node("flake.lock.git-gitea-older", "vet")
        payload = {
            "rev": NEW_VET,
            "nar_hash": stale["narHash"],
            "last_modified": stale["lastModified"] + 1,
        }
        with pytest.raises(FixRefused, match="old hash"):
            DependencyFixer.apply(tmp_path, Spec.of(OLD_VET, NEW_VET, payload))
        assert (tmp_path / "flake.lock").read_text(encoding="utf-8") == lock
