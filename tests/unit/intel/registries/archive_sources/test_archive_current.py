"""The release asked for when none is named (`archive_sources/current.py`), read from each registry's own listing.

The fixtures in `archives/` are real answers captured on 2026-11-28 (public metadata only): the git smart-HTTP `info/refs` of
`actions/create-release`, the Terraform registry's version listings of the `hashicorp/time` provider and the `hashicorp/consul/aws`
module, CocoaPods Trunk's document of `AFNetworking`, General's `Versions.toml` of a Julia package and the formula document of `jq`.
What is tested is which release is named, and that no code host API is asked to name it."""

from __future__ import annotations

import json
from typing import Any, ClassVar

import pytest

from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch
from cordon_scanner.intel.registries.archive_sources.current import (
    GitTags,
    Listing,
    Newest,
)
from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import RegistryError
from support import ROOT

DATA = ROOT / "tests" / "unit" / "intel" / "registries" / "archives"


class Fixtures:
    @staticmethod
    def bytes(name: str) -> bytes:
        return (DATA / name).read_bytes()

    @staticmethod
    def text(name: str) -> str:
        return (DATA / name).read_text(encoding="utf-8")

    @staticmethod
    def json(name: str) -> Any:
        return json.loads(Fixtures.text(name))


class Asked:
    """A registry that answers each address with a fixture and remembers what was asked."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, bytes]) -> None:
        self.urls: list[str] = []

        def get(url: str, **_: Any) -> bytes:
            self.urls.append(url)
            if url not in answers:
                raise RegistryError(f"not a fixture: {url}")
            return answers[url]

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(get))


class TestNewest:
    def test_a_pre_release_is_named_only_when_there_is_nothing_else(self) -> None:
        assert Newest.of("npm", ["1.0.0", "2.0.0-rc.1", "1.5.0"]) == "1.5.0"
        assert Newest.of("npm", ["2.0.0-rc.1", "2.0.0-rc.2"]) == "2.0.0-rc.2"

    def test_the_order_is_the_ecosystems_not_the_texts(self) -> None:
        assert Newest.of("npm", ["v9.0.0", "v10.0.0", "v2.1.0"]) == "v10.0.0"

    def test_nothing_listed_is_nothing_named(self) -> None:
        assert Newest.of("npm", []) is None


class TestGitTags:
    def test_the_tags_of_a_real_smart_http_answer(self) -> None:
        tags = GitTags.parse(Fixtures.bytes("git_info_refs_create_release.bin"))
        assert tags[0] == "latest"
        assert "v1.1.4" in tags
        assert all(not t.endswith("^{}") for t in tags)
        assert len(tags) == len(set(tags))

    def test_the_newest_version_shaped_tag_wins_over_a_moving_one(self) -> None:
        tags = GitTags.parse(Fixtures.bytes("git_info_refs_create_release.bin"))
        assert Newest.of("actions", tags) == "v1.1.4"

    def test_a_truncated_or_unreadable_answer_names_no_tag_and_never_loops(
        self,
    ) -> None:
        whole = Fixtures.bytes("git_info_refs_create_release.bin")
        assert GitTags.parse(whole[:50]) == []
        assert GitTags.parse(b"zzzz not a pkt-line") == []
        assert GitTags.parse(b"") == []


class TestListings:
    def test_a_providers_builds_are_those_of_the_platform_asked(self) -> None:
        document = Fixtures.json("terraform_provider_versions.json")
        everything = Listing.terraform(document, None)
        for_linux = Listing.terraform(document, "linux/amd64")
        assert len(for_linux) <= len(everything)
        assert Newest.of("terraform", for_linux) == "0.14.2"
        assert Listing.terraform(document, "plan9/mips") == []

    def test_a_modules_versions_are_read_from_its_first_entry(self) -> None:
        listed = Listing.terraform(Fixtures.json("terraform_module_versions.json"), None)
        assert len(listed) == 57
        assert Newest.of("terraform", listed) == "0.11.0"

    def test_a_crates_yanked_versions_are_never_current(self) -> None:
        # The sparse-index file of `cfg-if`, captured 2026-11-28: one yanked version among 16.
        text = Fixtures.text("cargo_sparse_index_cfg_if.jsonl")
        listed = Listing.cargo(text)
        assert len(listed) == 16 and "1.0.0" in listed
        assert Newest.of("cargo", listed) == "1.0.5"
        yanked = text + json.dumps({"name": "cfg-if", "vers": "9.9.9", "yanked": True}) + "\n"
        assert "9.9.9" not in Listing.cargo(yanked)
        assert Listing.cargo("not json\n\n[]\n") == []

    def test_a_pods_versions(self) -> None:
        listed = Listing.pod(Fixtures.json("cocoapods_pod.json"))
        assert Newest.of("cocoapods", listed) == "4.0.1"

    def test_a_yanked_julia_version_is_never_current(self) -> None:
        text = Fixtures.text("julia_versions.toml")
        assert Newest.of("julia", Listing.julia(text)) == "0.10.1"
        yanked = text + '\n["9.9.9"]\ngit-tree-sha1 = "' + "0" * 40 + '"\nyanked = true\n'
        assert "9.9.9" not in Listing.julia(yanked)
        assert Newest.of("julia", Listing.julia(yanked)) == "0.10.1"

    def test_a_formulas_bottle_tag_is_its_stable_version_and_revision(self) -> None:
        document = Fixtures.json("homebrew_formula_jq.json")
        assert Listing.formula(document) == "1.8.2"
        assert Listing.formula({**document, "revision": 2}) == "1.8.2_2"
        assert Listing.formula({"versions": {}}) is None
        assert Listing.formula([]) is None


class TestTheSourcesNameTheirOwnCurrent:
    HOSTS: ClassVar[tuple[str, ...]] = ("api.github.com",)

    def source(self, ecosystem: str) -> Any:
        found = ArchiveSources.of(ecosystem)
        assert found is not None
        return found

    def test_an_action_is_named_from_the_hosts_git_answer(self, monkeypatch) -> None:
        asked = Asked(
            monkeypatch,
            {
                "https://github.com/actions/create-release.git/info/refs?service=git-upload-pack": Fixtures.bytes(
                    "git_info_refs_create_release.bin"
                )
            },
        )
        assert self.source("actions").current("actions/create-release") == "v1.1.4"
        assert self.source("swift").current("actions/create-release") == "v1.1.4"
        assert all("api.github.com" not in url for url in asked.urls)

    def test_a_repository_name_that_is_not_one_is_refused_before_anything_is_asked(
        self, monkeypatch
    ) -> None:
        asked = Asked(monkeypatch, {})
        for bad in ("checkout", "a/../b", "../x/y", ""):
            with pytest.raises(RegistryError):
                self.source("actions").current(bad)
        assert asked.urls == []

    def test_a_provider_and_a_module(self, monkeypatch) -> None:
        asked = Asked(
            monkeypatch,
            {
                "https://registry.terraform.io/v1/providers/hashicorp/time/versions": Fixtures.bytes(
                    "terraform_provider_versions.json"
                ),
                "https://registry.terraform.io/v1/modules/hashicorp/consul/aws/versions": Fixtures.bytes(
                    "terraform_module_versions.json"
                ),
            },
        )
        assert self.source("terraform").current("hashicorp/time") == "0.14.2"
        assert self.source("terraform").current("hashicorp/consul/aws") == "0.11.0"
        assert len(asked.urls) == 2
        with pytest.raises(RegistryError):
            self.source("terraform").current("time")

    def test_a_crate_is_named_from_the_sparse_index_and_not_the_api(self, monkeypatch) -> None:
        asked = Asked(
            monkeypatch,
            {
                "https://index.crates.io/cf/g-/cfg-if": Fixtures.bytes(
                    "cargo_sparse_index_cfg_if.jsonl"
                )
            },
        )
        assert self.source("cargo").current("cfg-if") == "1.0.5"
        assert asked.urls == ["https://index.crates.io/cf/g-/cfg-if"]
        with pytest.raises(RegistryError):
            self.source("cargo").current("../x")

    def test_the_index_path_of_a_short_crate_name(self, monkeypatch) -> None:
        asked = Asked(monkeypatch, {})
        for name in ("a", "ab", "abc"):
            with pytest.raises(RegistryError):
                self.source("cargo").current(name)
        assert asked.urls == [
            "https://index.crates.io/1/a",
            "https://index.crates.io/2/ab",
            "https://index.crates.io/3/a/abc",
        ]

    def test_a_registry_kept_in_git_is_named_from_its_listing_file_alone(self, monkeypatch) -> None:
        asked = Asked(
            monkeypatch,
            {
                "https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/zlib/config.yml": Fixtures.bytes(
                    "conan_config.yml"
                )
            },
        )
        found = ArchiveFetch.latest("conan", "zlib")
        assert found
        assert len(asked.urls) == 1 and "api.github.com" not in asked.urls[0]

    def test_the_galaxy_storage_a_download_is_sent_to_is_allowed_and_no_other_bucket(self) -> None:
        source = self.source("ansible")
        assert source.allows("galaxy.ansible.com")
        assert source.allows("ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com")
        assert not source.allows("evil.s3.dualstack.us-east-1.amazonaws.com")

    def test_a_pod(self, monkeypatch) -> None:
        Asked(
            monkeypatch,
            {
                "https://trunk.cocoapods.org/api/v1/pods/AFNetworking": Fixtures.bytes(
                    "cocoapods_pod.json"
                )
            },
        )
        assert self.source("cocoapods").current("AFNetworking") == "4.0.1"

    def test_a_julia_package_is_named_from_the_raw_registry_file(self, monkeypatch) -> None:
        asked = Asked(
            monkeypatch,
            {
                "https://raw.githubusercontent.com/JuliaRegistries/General/master/E/Example/Versions.toml": Fixtures.bytes(
                    "julia_versions.toml"
                )
            },
        )
        assert self.source("julia").current("Example") == "0.10.1"
        assert all("api.github.com" not in url for url in asked.urls)
        with pytest.raises(RegistryError):
            self.source("julia").current("../x")

    def test_a_formula_is_named_from_the_formula_document(self, monkeypatch) -> None:
        asked = Asked(
            monkeypatch,
            {
                "https://formulae.brew.sh/api/formula/jq.json": Fixtures.bytes(
                    "homebrew_formula_jq.json"
                )
            },
        )
        assert self.source("homebrew").current("jq") == "1.8.2"
        assert asked.urls == ["https://formulae.brew.sh/api/formula/jq.json"]
        with pytest.raises(RegistryError):
            self.source("homebrew").current("../jq")


class TestUpstreamArchivesWithNothingToRead:
    def test_a_name_no_registry_holds_leaves_the_archive_as_it_is(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.upstream import (
            BazelArchive,
            ConanArchive,
        )

        assert BazelArchive().completed("Not_A_Module", "1.0.0", b"tar") == b"tar"
        assert ConanArchive().completed("Not..A..Recipe", "1.0.0", b"tar") == b"tar"

    def test_a_recipe_whose_config_cannot_be_fetched_leaves_the_archive_as_it_is(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.intel.registries.archive_sources import upstream

        monkeypatch.setattr(upstream.Overlay, "fetched", staticmethod(lambda url, host: None))
        assert upstream.ConanArchive().completed("zlib", "1.3.1", b"tar") == b"tar"

    def test_documents_that_are_not_text_locate_nothing(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.upstream import (
            ConanArchive,
            OpamArchive,
        )

        assert OpamArchive().locate("lwt", "5.7.0", {"https://x.test/opam": 5}) is None
        assert ConanArchive().locate("zlib", "1.3.1", {}) is None


class TestTheArchiveTable:
    def test_an_ecosystem_without_archives_has_no_previous_release(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources

        assert ArchiveSources.previous("no-such-ecosystem", "p", "1.0.0") is None

    def test_withdrawn_releases_are_not_listed(self, monkeypatch) -> None:
        from types import SimpleNamespace

        from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch
        from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources

        releases = [
            SimpleNamespace(version="1.0.0", withdrawn=False),
            SimpleNamespace(version="1.0.1", withdrawn=True),
        ]
        monkeypatch.setattr(
            ArchiveFetch, "releases", staticmethod(lambda ecosystem, name, version: releases)
        )
        assert ArchiveSources.versions("npm", "p") == ["1.0.0"]

    def test_a_recipe_that_cannot_be_fetched_leaves_the_archive_as_it_is(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.archive_sources import upstream

        answers = iter([b'versions:\n  "1.3.1":\n    folder: all\n', None])
        monkeypatch.setattr(
            upstream.Overlay, "fetched", staticmethod(lambda url, host: next(answers))
        )
        assert upstream.ConanArchive().completed("zlib", "1.3.1", b"tar") == b"tar"


class TestArchivesThatAreNotOneTree:
    @staticmethod
    def tar(*names: str) -> bytes:
        import io
        import tarfile

        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as archive:
            for name in names:
                member = tarfile.TarInfo(name)
                member.size = 1
                archive.addfile(member, io.BytesIO(b"x"))
        return out.getvalue()

    @pytest.mark.parametrize("names", [("a", "a/b"), ("x", "x")])
    def test_a_file_that_is_also_a_folder_or_named_twice_has_no_tree(
        self, names: tuple[str, ...]
    ) -> None:
        from cordon_scanner.intel.registries.archive_sources.git import GitTar

        assert GitTar.tree_sha1(self.tar(*names)) == ""

    def test_a_go_zip_with_a_line_break_in_a_name_or_none_at_all_has_no_hash(self) -> None:
        import io
        import zipfile

        from cordon_scanner.intel.registries.archive_sources.git import GoZip

        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("m@v1/", b"")
            archive.writestr("m@v1/a\nb.go", b"x")
        assert GoZip.h1(out.getvalue()) == ""
        assert GoZip.h1(b"not a zip") == ""


class TestLocatingAnArchive:
    @staticmethod
    def source(found: object) -> object:
        from types import SimpleNamespace

        return SimpleNamespace(ecosystem="eco", locate=lambda name, version, documents: found)

    @pytest.mark.parametrize(
        ("digests", "why"),
        [((), "publishes no digest"), ((("crc32", "00"),), "no check")],
    )
    def test_an_archive_without_a_digest_that_checks_is_refused(
        self, monkeypatch, digests: tuple, why: str
    ) -> None:
        from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch, Located
        from cordon_scanner.intel.registries.record_sources.base import RecordFetch
        from cordon_scanner.intel.registries.registry_request import RegistryError

        monkeypatch.setattr(
            RecordFetch, "documents", classmethod(lambda cls, source, name, version, **k: {})
        )
        with pytest.raises(RegistryError, match=why):
            ArchiveFetch.located(
                self.source(Located("https://a.test/p.tgz", "p.tgz", digests)), "p", "1.0.0"
            )  # type: ignore[arg-type]

    def test_every_address_missing_is_the_last_404(self, monkeypatch) -> None:
        from types import SimpleNamespace

        from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch, Located
        from cordon_scanner.intel.registries.registry_request import RegistryError, RegistryRequest

        def missing(url, allows, **kwargs):
            raise RegistryError(f"HTTP 404 from {url}")

        monkeypatch.setattr(RegistryRequest, "fetch_bytes", staticmethod(missing))
        source = SimpleNamespace(
            ecosystem="eco", allows=lambda host: True, REDIRECTS=0, PUBLIC=True
        )
        found = Located(
            "https://a.test/1", "p.tgz", (("sha256", "00"),), fallbacks=("https://a.test/2",)
        )
        with pytest.raises(RegistryError, match=r"a\.test/2"):
            ArchiveFetch.download(source, found)  # type: ignore[arg-type]

    def test_releases_of_an_unknown_ecosystem_or_name_are_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch
        from cordon_scanner.intel.registries.record_sources.base import RecordFetch
        from cordon_scanner.intel.registries.registry_request import RegistryError

        with pytest.raises(RegistryError, match="no release history"):
            ArchiveFetch.releases("no-such-ecosystem", "p", "")
        monkeypatch.setattr(
            RecordFetch, "documents", classmethod(lambda cls, source, name, version, **k: None)
        )
        with pytest.raises(RegistryError, match="npm has no p"):
            ArchiveFetch.releases("npm", "p", "")


class TestGitSourcedArchivesWithNothingToLocate:
    def test_an_address_naming_no_repository_is_none(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.git_sourced import Repo

        assert Repo.of("https://github.com/owner-only") is None

    def test_a_nix_release_is_the_newest_the_registry_states(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch
        from cordon_scanner.intel.registries.archive_sources.git_sourced import NixArchive

        monkeypatch.setattr(
            ArchiveFetch, "latest", staticmethod(lambda ecosystem, name: f"{ecosystem}:{name}")
        )
        assert NixArchive().current("nixpkgs") == "nix:nixpkgs"

    def test_a_pod_name_with_a_parent_step_is_refused(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.git_sourced import CocoapodsArchive
        from cordon_scanner.intel.registries.registry_request import RegistryError

        with pytest.raises(RegistryError, match="not a pod name"):
            CocoapodsArchive().current("a..b")

    def test_terraform_names_and_versions_that_do_not_match_locate_nothing(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.git_sourced import TerraformArchive

        archive = TerraformArchive()
        assert archive.locate("not-an-address", "1.0.0", {}) is None
        module = {"source": "https://github.com/o/r", "tag": "v1.0.0", "version": "2.0.0"}
        assert archive.locate("ns/name/aws", "1.0.0", {"u": module}) is None

    def test_julia_documents_that_are_not_text_locate_nothing(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.git_sourced import JuliaArchive

        assert JuliaArchive().locate("Example", "1.0.0", {"a": {}, "b": {}}) is None


class TestNativeArchivesWithNothingToLocate:
    """Each registry's documents that do not name this release's archive and digest locate nothing."""

    SHA = "a" * 64

    def test_pypi_without_files(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import PypiArchive

        assert PypiArchive().locate("p", "1.0.0", {"u": {"urls": []}}) is None

    def test_rubygems_of_another_version(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import RubygemsArchive

        entry = {
            "version": "2.0.0",
            "sha": self.SHA,
            "gem_uri": "https://rubygems.org/gems/p-2.0.0.gem",
        }
        assert RubygemsArchive().locate("p", "1.0.0", {"u": entry}) is None

    def test_nuget_with_a_hash_that_does_not_decode(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import NugetArchive

        documents = {
            "l": {"packageContent": "https://api.nuget.org/p.nupkg"},
            "c": {"packageHash": "!!"},
        }
        assert NugetArchive().locate("p", "1.0.0", documents) is None

    def test_gomod_that_is_not_text(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import GomodArchive

        assert GomodArchive().locate("example.com/m", "v1.0.0", {"u": {}}) is None

    def test_hex_of_another_version(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import HexArchive

        assert (
            HexArchive().locate("p", "1.0.0", {"u": {"version": "2.0.0", "checksum": self.SHA}})
            is None
        )

    def test_pub_from_another_host(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import PubArchive

        entry = {
            "version": "1.0.0",
            "archive_sha256": self.SHA,
            "archive_url": "https://elsewhere.test/p.tar.gz",
        }
        assert PubArchive().locate("p", "1.0.0", {"u": {"versions": [entry]}}) is None

    def test_maven_without_a_digest(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import MavenArchive

        assert MavenArchive().locate("g:a", "1.0.0", {}) is None

    def test_vscode_and_hackage_are_fetched_not_located(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import (
            HackageArchive,
            VscodeArchive,
        )

        assert VscodeArchive().locate("p.e", "1.0.0", {}) is None
        assert HackageArchive().locate("p", "1.0.0", {}) is None
        assert HackageArchive().fetch("bad name!", "1.0.0") is None

    def test_hackage_with_an_md5_that_does_not_decode_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import HackageArchive
        from cordon_scanner.intel.registries.registry_request import RegistryError, RegistryRequest

        monkeypatch.setattr(
            RegistryRequest, "headers", staticmethod(lambda url, allows: {"content-md5": "!!"})
        )
        with pytest.raises(RegistryError, match="states no MD5"):
            HackageArchive().fetch("p", "1.0.0")


class TestFilesAddedBeside:
    def test_an_archive_that_is_not_a_zip_is_left_as_it_is(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import (
            GomodArchive,
            GoModBeside,
            MavenArchive,
            PomBeside,
        )

        assert (
            GoModBeside.complete(GomodArchive(), "example.com/m", "1.0.0", b"not a zip")
            == b"not a zip"
        )
        assert PomBeside.complete(MavenArchive(), "g:a", "1.0.0", b"not a zip") == b"not a zip"

    def test_a_go_mod_that_cannot_be_fetched_is_left_out(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.archive_sources.native import GomodArchive, GoModBeside
        from cordon_scanner.intel.registries.registry_request import RegistryError, RegistryRequest

        def unserved(url, allows, **kwargs):
            raise RegistryError("HTTP 404")

        monkeypatch.setattr(RegistryRequest, "fetch_bytes", staticmethod(unserved))
        assert GoModBeside.checked(GomodArchive(), "example.com/m", "v1.0.0") is None


class TestRegistriesThatNameNoVersion:
    """Each registry answering with nothing current is a refusal, never a guessed version."""

    @pytest.fixture
    def empty(self, monkeypatch):  # type: ignore[no-untyped-def]
        monkeypatch.setattr(RegistryHttp, "text", staticmethod(lambda url, **kw: ""))
        monkeypatch.setattr(RegistryHttp, "json", staticmethod(lambda url, **kw: {}))
        monkeypatch.setattr(RegistryHttp, "get", staticmethod(lambda url, **kw: b"0000"))

    @pytest.mark.parametrize(
        "call, expected",
        [
            (lambda c: c.cargo("serde"), "cargo names no current version"),
            (
                lambda c: c.terraform("hashicorp/aws", "linux_amd64"),
                "terraform names no current version",
            ),
            (lambda c: c.pod("Alamofire"), "cocoapods names no current version"),
            (lambda c: c.julia("JSON"), "julia names no current version"),
            (lambda c: c.formula("wget"), "homebrew names no current version"),
        ],
    )
    def test_an_empty_answer_is_refused(self, empty, call, expected) -> None:
        from cordon_scanner.intel.registries.archive_sources.current import Current

        with pytest.raises(RegistryError, match=expected):
            call(Current)

    def test_a_repository_with_no_tags_is_refused(self, empty) -> None:
        from cordon_scanner.intel.registries.archive_sources.current import GitTags

        with pytest.raises(RegistryError, match="has no tags"):
            GitTags.newest("swift", "acme", "lib")

    def test_a_name_that_is_neither_a_provider_nor_a_module_is_refused(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.current import Current

        with pytest.raises(RegistryError, match="not a Terraform provider or module"):
            Current.terraform("aws", "linux_amd64")

    def test_a_terraform_listing_that_is_not_a_mapping_or_holds_odd_entries_lists_what_is_well_formed(
        self,
    ) -> None:
        from cordon_scanner.intel.registries.archive_sources.current import Listing

        assert Listing.terraform(["1.0.0"], None) == []
        document = {"versions": [{"version": "1.0.0"}, "2.0.0", {"version": 3}]}
        assert Listing.terraform(document, None) == ["1.0.0"]


class TestOverlayOnArchivesItCannotRewrite:
    def test_a_zip_whose_directory_does_not_read_is_returned_unchanged(self) -> None:
        import struct

        from cordon_scanner.intel.registries.archive_sources.overlay import Overlay

        broken = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 46, 0, 0)
        assert Overlay.add(broken, "LICENSE", b"x", present=frozenset({"LICENSE"})) == broken

    def test_a_zip_python_314_refuses_to_check_is_still_read_as_one(self, monkeypatch) -> None:
        import io
        import zipfile

        from cordon_scanner.intel.registries.archive_sources.overlay import Overlay

        def refuse(reader):
            raise ValueError("negative seek value -46")

        monkeypatch.setattr(zipfile, "is_zipfile", refuse)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("pkg/a.txt", b"a")
        added = Overlay.add(buffer.getvalue(), "LICENSE", b"text", present=frozenset({"LICENSE"}))
        with zipfile.ZipFile(io.BytesIO(added)) as archive:
            assert "LICENSE" in archive.namelist()

    def test_a_compressed_tar_that_does_not_read_is_returned_unchanged(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.overlay import Overlay

        broken = b"\x1f\x8b\x08\x00" + b"\x00" * 6 + b"not a deflate stream"
        assert Overlay.add(broken, "LICENSE", b"x", present=frozenset({"LICENSE"})) == broken

    def test_a_zip_that_already_holds_the_member_is_returned_unchanged(self) -> None:
        import io
        import zipfile

        from cordon_scanner.intel.registries.archive_sources.overlay import Overlay

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("LICENSE", "MIT")
        data = buffer.getvalue()
        assert Overlay.add(data, "LICENSE", b"x", present=frozenset({"LICENSE"})) == data
