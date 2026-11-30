"""The Runner's git-host builders on answers that are not what a move needs: tag and ref lists with lines that name neither, a
host that lists more than a fix reads, registry files that cannot be read or whose entries are of the wrong kind, and an
archive host that answers with every status a host can."""

from __future__ import annotations

import io
import json
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any, ClassVar

import pytest
from test_git_host_builders import BASELINE, HOST, FakeGit, Operator, Reg
from test_nix_private_host import SECRET

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.git_host import GitHost
from cordon_scanner.cloud.fix_builders.hosts.host_archive import Budget, HostArchive, HostKinds
from cordon_scanner.cloud.fix_builders.hosts.julia import JuliaBuilder
from cordon_scanner.cloud.fix_builders.hosts.nix import NixBuilder
from cordon_scanner.cloud.fix_builders.hosts.opam import OpamBuilder
from cordon_scanner.cloud.fix_builders.hosts.vcpkg import VcpkgBuilder
from cordon_scanner.cloud.fix_facts.base import FactsRefused
from cordon_scanner.cloud.fix_facts.nix import NixFacts
from cordon_scanner.intel.base import PrivateRegistry

A, B, C, D = "a" * 40, "b" * 40, "c" * 40, "d" * 40
URL = f"https://{HOST}/o/r.git"


class TestTheHost(Operator):
    def host(self, listing: str) -> GitHost:
        return GitHost(Reg.of(f"https://{HOST}"), FakeGit(tags={URL: listing}))

    def test_a_tag_list_line_that_names_no_commit_or_no_tag_is_passed_over(self) -> None:
        listing = f"junk\trefs/tags/x\n{A}\trefs/heads/main\n{B}\trefs/tags/v1\n"
        assert self.host(listing).tags(URL) == {"v1": B}

    def test_a_ref_list_line_that_names_no_commit_or_no_ref_is_passed_over(self) -> None:
        listing = f"junk\trefs/tags/x\n{A}\trefs/notes/n\n{B}\trefs/heads/main\n{C}\tHEAD\n"
        assert self.host(listing).refs(URL) == [(B, "refs/heads/main"), (C, "HEAD")]

    def test_more_refs_than_a_fix_reads_are_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(GitHost, "MOST_BYTES", 40)
        with pytest.raises(BuildRefused, match="more refs than a fix reads"):
            self.host(f"{A}\trefs/heads/main\n{B}\trefs/heads/next\n").refs(URL)

    def test_a_folder_of_more_entries_than_a_fix_reads_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(GitHost, "MOST_ENTRIES", 1)
        host = GitHost(Reg.of(f"https://{HOST}"), FakeGit(trees={"HEAD:Specs": "a\nb\n"}))
        with host.bare(URL) as clone, pytest.raises(BuildRefused, match="more entries"):
            clone.names("Specs")

    def test_a_path_that_climbs_out_of_the_repository_is_refused(self) -> None:
        host = GitHost(Reg.of(f"https://{HOST}"), FakeGit())
        with host.bare(URL) as clone, pytest.raises(BuildRefused, match="not a path"):
            clone.names("../x")

    def test_a_revision_that_is_not_a_commit_is_not_fetched(self) -> None:
        fake = FakeGit()
        host = GitHost(Reg.of(f"https://{HOST}"), fake)
        with host.bare(URL) as clone, pytest.raises(BuildRefused, match="not a commit"):
            clone.fetch("main")
        assert not any("fetch" in command for command, _ in fake.runs)


class TestJulia(Operator):
    REGISTRY = f"https://{HOST}/julia/Registry.git"
    INDEX = '[packages]\n11111111-1111-1111-1111-111111111111 = { name = "Pkg", path = "P/Pkg" }\n'

    def builder(self, blobs: dict[str, bytes]) -> JuliaBuilder:
        fake = FakeGit(trees={"HEAD:P/Pkg": "Versions.toml\n"}, blobs=blobs)
        return JuliaBuilder(Reg.of(self.REGISTRY), fake)

    @pytest.mark.parametrize(("key", "version"), [("junk", "1.2.3"), ("1", "latest")])
    def test_a_range_that_is_not_a_range_or_a_version_that_is_not_one_is_held_by_nothing(
        self, key: str, version: str
    ) -> None:
        assert JuliaBuilder.holds(key, version) is False

    def test_an_index_that_is_not_text_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="index could not be read"):
            self.builder({"HEAD:Registry.toml": b"\xff\xfe"}).versions("Pkg")

    def test_a_versions_file_that_is_not_toml_is_refused(self) -> None:
        blobs = {"HEAD:Registry.toml": self.INDEX.encode(), "HEAD:P/Pkg/Versions.toml": b"= = ="}
        with pytest.raises(BuildRefused, match="files could not be read"):
            self.builder(blobs).versions("Pkg")

    def test_a_yanked_version_and_one_without_a_tree_are_not_offered(self) -> None:
        versions = (
            f'["1.0.0"]\ngit-tree-sha1 = "{A}"\n\n["1.0.1"]\ngit-tree-sha1 = "{B}"\nyanked = true\n\n'
            f'["not-a-version"]\ngit-tree-sha1 = "{C}"\n\n["1.0.2"]\ngit-tree-sha1 = "short"\n\n["1.0.3"]\n'
        )
        blobs = {
            "HEAD:Registry.toml": self.INDEX.encode(),
            "HEAD:P/Pkg/Versions.toml": versions.encode(),
        }
        assert set(self.builder(blobs).versions("Pkg")) == {"1.0.0"}


class TestOpam(Operator):
    REPOSITORY = f"https://{HOST}/ocaml/opam-repository.git"
    OPAM = (
        'opam-version: "2.0"\nurl {\n  src: "https://x.example/p.tbz"\n  checksum: ["sha256='
        + "e" * 64
        + '"]\n}\n'
    )

    def test_a_version_that_is_not_one_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not an opam version"):
            OpamBuilder(Reg.of(self.REPOSITORY), FakeGit()).file(None, "bad version")

    def test_a_url_section_without_checksums_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="no source or checksums"):
            OpamBuilder.source_of('url {\n  src: "https://x.example/p.tbz"\n}\n')

    def test_a_file_with_no_depends_field_depends_on_nothing(self) -> None:
        assert OpamBuilder.dependencies(self.OPAM) == []

    def test_a_move_from_a_version_that_is_not_one_has_no_before(self) -> None:
        fake = FakeGit(
            trees={"HEAD:packages/pkg": "pkg.1.0\n"},
            blobs={"HEAD:packages/pkg/pkg.1.0/opam": self.OPAM.encode()},
        )
        builder = OpamBuilder(Reg.of(self.REPOSITORY), fake)
        found = builder.versions("pkg")
        assert builder.payload(found, "bad version", "1.0")["dependencies_from"] is None


class TestVcpkg(Operator):
    REGISTRY = f"https://{HOST}/vcpkg/registry.git"

    def builder(self, raw: bytes = b"") -> VcpkgBuilder:
        fake = FakeGit(blobs={f"{BASELINE}:versions/z-/zlib.json": raw})
        builder = VcpkgBuilder(Reg.of(self.REGISTRY), fake)
        builder.facts = {"baseline": BASELINE}
        return builder

    def test_a_name_that_is_not_a_port_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a vcpkg port"):
            self.builder().versions("Not_A_Port")

    def test_a_versions_file_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="could not be read"):
            self.builder(b"{ not json").versions("zlib")

    def test_an_entry_that_is_not_a_table_or_has_no_usable_version_is_not_offered(self) -> None:
        entries = [
            "junk",
            {"version": "1.0", "port-version": 0},
            {"version": "bad version!"},
            {"version": "1.1", "port-version": "x"},
            {"version-string": "1.2"},
            {"name": "no version at all"},
        ]
        found = self.builder(json.dumps({"versions": entries}).encode()).versions("zlib")
        assert found == {
            "1.0": {"scheme": "version", "port_version": 0},
            "1.2": {"scheme": "version-string", "port_version": 0},
        }


class TestNix(Operator):
    def builder(self, listing: str, ref: str) -> NixBuilder:
        builder = NixBuilder(Reg.of(f"https://{HOST}"), FakeGit(tags={URL: listing}))
        builder.facts = {"ref": ref}
        return builder

    def test_a_tag_input_moves_to_the_newest_tag_that_looks_like_a_version(self) -> None:
        listing = f"{A}\trefs/tags/v1.0\n{B}\trefs/tags/v2.0\n{C}\trefs/tags/v2.0^{{}}\n{D}\trefs/tags/nightly\n"
        assert self.builder(listing, "v1.0").versions("o/r") == {C: {"ref": "v2.0"}}

    def test_a_target_that_is_not_a_commit_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a commit"):
            self.builder("", "").payload({}, A, "main")


class TestTheFactsOfAFlakeLock:
    NODE: ClassVar[dict[str, Any]] = {
        "locked": {"type": "github", "owner": "o", "repo": "r", "rev": A, "narHash": "h"},
        "original": {"ref": 5},
    }

    def test_a_lock_that_is_not_json_is_passed_over_and_a_ref_that_is_not_a_name_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "flake.lock").write_text("{ not json", encoding="utf-8")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "flake.lock").write_text(
            json.dumps({"nodes": {"r": self.NODE}}), encoding="utf-8"
        )
        with pytest.raises(FactsRefused, match="not a name"):
            NixFacts().read(tmp_path, "o/r", A)


class Opener:
    """An archive host that answers every request with the one error it was given."""

    def __init__(self, error: Exception | None = None, location: str = "") -> None:
        self.error, self.location, self.asked = error, location, 0

    def __call__(self, request: Any, timeout: float | None = None) -> Any:
        self.asked += 1
        if self.error is not None:
            raise self.error
        headers = Message()
        headers["Location"] = self.location
        raise urllib.error.HTTPError(request.full_url, 302, "Found", headers, None)


class Body:
    """A response with no `close`, whose read fails."""

    def read(self, size: int = -1) -> bytes:
        raise OSError("connection reset")


class TestTheArchiveHost(Operator):
    BASE = f"https://{HOST}"

    def archive(self, opener: Any) -> HostArchive:
        return HostArchive(
            PrivateRegistry(self.BASE, "ACME_TOKEN"), HostKinds.TABLE["gitea"], opener
        )

    def stream(self, opener: Any) -> Any:
        archive = self.archive(opener)
        return archive.stream(archive.address("o/r", A), Budget())

    @pytest.mark.parametrize(
        ("code", "said"),
        [
            (401, "refused the credential"),
            (403, "refused the credential"),
            (404, "does not hold this repository or commit"),
            (410, "does not hold this repository or commit"),
            (500, "could not give the archive"),
        ],
    )
    def test_each_status_a_host_answers_with_is_refused_in_words(
        self, code: int, said: str
    ) -> None:
        error = urllib.error.HTTPError("https://x", code, "m", Message(), None)
        with pytest.raises(BuildRefused, match=said):
            self.stream(Opener(error))

    def test_a_host_that_cannot_be_reached_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="could not be reached"):
            self.stream(Opener(urllib.error.URLError("down")))

    def test_a_host_that_redirects_to_itself_for_ever_is_refused_after_four_asks(self) -> None:
        opener = Opener(location=f"{self.BASE}/again")
        with pytest.raises(BuildRefused, match="too often"):
            self.stream(opener)
        assert opener.asked == HostArchive.MOST_REDIRECTS + 1

    def test_a_response_that_fails_while_it_is_read_is_refused(self) -> None:
        archive = self.archive(lambda request, timeout=None: Body())
        chunks = archive.stream(archive.address("o/r", A), Budget())
        with pytest.raises(BuildRefused, match="stopped answering"):
            list(chunks)

    def test_the_credential_is_sent_only_in_the_header(self) -> None:
        archive = self.archive(lambda request, timeout=None: io.BytesIO(b""))
        assert archive.headers()["Authorization"].endswith(SECRET)
