"""The table fetchers (`fetch_table.py`), run against registry answers recorded from the real registries (trimmed)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
import urllib.parse
from typing import ClassVar

import pytest

from cordon_sandbox.fetch import ALLOWED_HOSTS, ArtefactFetcher
from cordon_sandbox.fetch_table import FetchTable
from cordon_sandbox.isolation import IsolationError
from support import ROOT

ANSWERS = ROOT / "tests" / "unit" / "sandbox" / "fetch_answers"


class Recorded:
    """The recorded answers by URL, and the URLs a fetch asked for."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = {url: (ANSWERS / name).read_bytes() for url, name in answers.items()}
        self.asked: list[str] = []

    def get(self, url: str) -> bytes:
        self.asked.append(url)
        if url not in self.answers:
            raise AssertionError(f"asked for a URL that was not recorded: {url}")
        return self.answers[url]


CASES = {
    "cargo": (
        "itoa",
        {"https://crates.io/api/v1/crates/itoa": "cargo.json"},
        "https://static.crates.io/crates/itoa/itoa-1.0.19.crate",
        "itoa-1.0.19.crate",
        "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4",
    ),
    "gomod": (
        "github.com/pkg/errors",
        {"https://proxy.golang.org/github.com/pkg/errors/@latest": "gomod.json"},
        "https://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip",
        "errors-v0.9.1.zip",
        None,
    ),
    "nuget": (
        "Newtonsoft.Json",
        {"https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json": "nuget.json"},
        "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.4/newtonsoft.json.13.0.4.nupkg",
        "newtonsoft.json.13.0.4.nupkg",
        None,
    ),
    "cran": (
        "jsonlite",
        {"https://crandb.r-pkg.org/jsonlite": "cran.json"},
        "https://cran.r-project.org/src/contrib/jsonlite_2.0.0.tar.gz",
        "jsonlite_2.0.0.tar.gz",
        None,
    ),
    "hex": (
        "jason",
        {"https://hex.pm/api/packages/jason": "hex.json"},
        "https://repo.hex.pm/tarballs/jason-1.4.5.tar",
        "jason-1.4.5.tar",
        None,
    ),
    "pub": (
        "path",
        {"https://pub.dev/api/packages/path": "pub.json"},
        "https://pub.dev/api/archives/path-1.9.1.tar.gz",
        "path-1.9.1.tar.gz",
        "75cca69d1490965be98c73ceaea117e8a04dd21217b37b292c9ddbec0d955bc5",
    ),
    "composer": (
        "psr/log",
        {"https://repo.packagist.org/p2/psr/log.json": "composer.json"},
        "https://api.github.com/repos/php-fig/log/zipball/f16e1d5863e37f8d8c2a01719f5b34baa2b714d3",
        "psr-log-3.0.2.zip",
        None,
    ),
    "terraform": (
        "hashicorp/random@3.6.0",
        {
            "https://registry.terraform.io/v1/providers/hashicorp/random/3.6.0/download/linux/amd64": "terraform.json"
        },
        "https://releases.hashicorp.com/terraform-provider-random/3.6.0/terraform-provider-random_3.6.0_linux_amd64.zip",
        "hashicorp__terraform-provider-random_3.6.0_linux_amd64.zip",
        "aa57384b85622a9f7bfb5d4512ca88e61f22a9cea9f30febaa4c98c68ff0dc21",
    ),
    "ansible": (
        "community.general",
        {
            "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/community/general/": "ansible.json",
            "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/community/general/versions/14.0.1/": "ansible_v.json",
        },
        "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/community-general-14.0.1.tar.gz",
        "community-general-14.0.1.tar.gz",
        "816291784a3369a888119a6a5d00593beec44d919605ac6553b0a54274470beb",
    ),
    "vscode": (
        "redhat.vscode-yaml@1.14.0",
        {"https://open-vsx.org/api/redhat/vscode-yaml/1.14.0": "vscode.json"},
        "https://open-vsx.org/api/redhat/vscode-yaml/1.14.0/file/redhat.vscode-yaml-1.14.0.vsix",
        "redhat.vscode-yaml-1.14.0.vsix",
        None,
    ),
    "bazel": (
        "rules_cc@0.0.9",
        {"https://bcr.bazel.build/modules/rules_cc/0.0.9/source.json": "bazel.json"},
        "https://github.com/bazelbuild/rules_cc/releases/download/0.0.9/rules_cc-0.0.9.tar.gz",
        "rules_cc-0.0.9.tar.gz",
        "sha256-IDeHW5pEVtzkp50RKorohbvEqtlo5lh9ym5k86CQDN8=",
    ),
    "maven": (
        "com.google.code.gson:gson",
        {
            "https://repo1.maven.org/maven2/com/google/code/gson/gson/maven-metadata.xml": "maven.xml"
        },
        None,
        None,
        None,
    ),
    "conda": (
        "conda-forge/six",
        {"https://api.anaconda.org/package/conda-forge/six": "conda.json"},
        "https://conda.anaconda.org/conda-forge/noarch/six-1.17.0-pyhd8ed1ab_0.conda",
        "six-1.17.0.conda",
        "41db0180680cc67c3fa76544ffd48d6a5679d96f4b71d7498a759e94edc9a2db",
    ),
    "homebrew": (
        "jq",
        {"https://formulae.brew.sh/api/formula/jq.json": "homebrew.json"},
        "https://raw.githubusercontent.com/Homebrew/homebrew-core/HEAD/Formula/j/jq.rb",
        "jq.rb",
        None,
    ),
    "opam": (
        "fmt@0.9.0",
        {
            "https://raw.githubusercontent.com/ocaml/opam-repository/master/packages/fmt/fmt.0.9.0/opam": "opam.txt"
        },
        "https://opam.ocaml.org/cache/sha512/66/66cf4b8bb92232a091dfda5e94d1c178486a358cdc34b1eec516d48ea5acb6209c0dfcb416f0c516c50ddbddb3c94549a45e4a6d5c5fd1c81d3374dec823a83b",
        "fmt-0.9.0.tar.gz",
        "66cf4b8bb92232a091dfda5e94d1c178486a358cdc34b1eec516d48ea5acb6209c0dfcb416f0c516c50ddbddb3c94549a45e4a6d5c5fd1c81d3374dec823a83b",
    ),
    "hackage": (
        "text",
        {"https://hackage.haskell.org/package/text/preferred": "hackage.json"},
        "https://hackage.haskell.org/package/text-2.1.5/text-2.1.5.tar.gz",
        "text-2.1.5.tar.gz",
        None,
    ),
}


class TestEachRegistryAnswerIsRead:
    def test_every_table_ecosystem_has_a_recorded_case(self) -> None:
        assert set(CASES) | {"gradle", "helm", "vcpkg"} == set(FetchTable.SPECS)

    @pytest.mark.parametrize("ecosystem", sorted(CASES))
    def test_the_url_the_filename_and_the_digest_come_from_the_answer(self, ecosystem: str) -> None:
        package, answers, url, filename, digest = CASES[ecosystem]
        recorded = Recorded(answers)
        found = FetchTable.find(ecosystem, package, recorded.get)
        if url is not None:
            assert found.url == url
            assert found.filename == filename
            assert found.digest == digest
        else:
            assert found.url.startswith("https://repo1.maven.org/maven2/com/google/code/gson/gson/")
            assert found.filename.startswith("gson-") and found.filename.endswith(".jar")
        assert set(recorded.asked) <= set(recorded.answers), "it asked for something not recorded"

    @pytest.mark.parametrize("ecosystem", sorted(CASES))
    def test_every_url_it_builds_is_https_on_the_allowlist(self, ecosystem: str) -> None:
        package, answers, *_ = CASES[ecosystem]
        recorded = Recorded(answers)
        found = FetchTable.find(ecosystem, package, recorded.get)
        for url in [*recorded.asked, found.url]:
            parts = urllib.parse.urlsplit(url)
            assert parts.scheme == "https"
            assert parts.hostname in ALLOWED_HOSTS, url
            ArtefactFetcher._check_url(url)

    def test_gradle_reads_maven_central_the_same_way(self) -> None:
        recorded = Recorded(
            {
                "https://repo1.maven.org/maven2/com/google/code/gson/gson/maven-metadata.xml": "maven.xml"
            }
        )
        assert FetchTable.find("gradle", "com.google.code.gson:gson", recorded.get).url.endswith(
            ".jar"
        )


class TestAGitHubProjectIsFetchedAtItsNewestRelease:
    @pytest.mark.parametrize("ecosystem", FetchTable.FROM_GITHUB)
    def test_the_tag_comes_from_the_release_answer(self, ecosystem: str) -> None:
        recorded = Recorded(
            {"https://api.github.com/repos/actions/checkout/releases/latest": "github.json"}
        )
        found = FetchTable.find(ecosystem, "actions/checkout", recorded.get)
        assert found.url == "https://codeload.github.com/actions/checkout/tar.gz/refs/tags/v7.0.1"
        assert found.filename == "checkout-v7.0.1.tar.gz"
        ArtefactFetcher._check_url(found.url)

    def test_a_named_tag_is_not_looked_up(self) -> None:
        recorded = Recorded({})
        found = FetchTable.find("swift", "apple/swift-argument-parser@1.5.0", recorded.get)
        assert found.url.endswith("/apple/swift-argument-parser/tar.gz/refs/tags/1.5.0")
        assert recorded.asked == []


class TestAVersionNamedIsNotLookedUp:
    def test_a_helm_chart_needs_its_version_named(self) -> None:
        found = FetchTable.find("helm", "nginx@1.2.3", Recorded({}).get)
        assert found.url == "https://charts.helm.sh/stable/packages/nginx-1.2.3.tgz"
        with pytest.raises(IsolationError, match="needs a version"):
            FetchTable.find("helm", "nginx", Recorded({}).get)

    def test_a_named_version_skips_the_latest_lookup(self) -> None:
        recorded = Recorded({})
        found = FetchTable.find("hex", "jason@1.4.0", recorded.get)
        assert found.url == "https://repo.hex.pm/tarballs/jason-1.4.0.tar"
        assert recorded.asked == []

    def test_maven_takes_a_named_version(self) -> None:
        found = FetchTable.find("maven", "org.example:lib:2.0", Recorded({}).get)
        assert found.url == "https://repo1.maven.org/maven2/org/example/lib/2.0/lib-2.0.jar"

    def test_a_go_module_with_capitals_is_bang_encoded(self) -> None:
        found = FetchTable.find("gomod", "github.com/Azure/azure-sdk@v1.0.0", Recorded({}).get)
        assert found.url == "https://proxy.golang.org/github.com/!azure/azure-sdk/@v/v1.0.0.zip"


class TestARegistryAnswerIsNotTrusted:
    BAD: ClassVar[list[tuple[str, str, bytes]]] = [
        ("hex", "jason", b"not json"),
        ("hex", "jason", b'{"latest_stable_version": 7}'),
        ("pub", "path", b'{"latest": {"version": "9.9.9"}, "versions": []}'),
        ("cargo", "itoa", b'{"crate": {}}'),
    ]

    @pytest.mark.parametrize(("ecosystem", "package", "body"), BAD)
    def test_a_malformed_answer_is_refused_not_guessed(
        self, ecosystem: str, package: str, body: bytes
    ) -> None:
        with pytest.raises(IsolationError):
            FetchTable.find(ecosystem, package, lambda _url: body)

    def test_a_version_that_could_change_the_url_is_refused(self) -> None:
        with pytest.raises(IsolationError, match="will not build a URL"):
            FetchTable.find("hex", "jason@../../x", lambda _url: b"{}")

    def test_an_ecosystem_with_no_table_entry_is_refused(self) -> None:
        with pytest.raises(IsolationError, match="no table fetcher"):
            FetchTable.find("npm", "x", lambda _url: b"{}")

    def test_maven_needs_group_and_artifact(self) -> None:
        with pytest.raises(IsolationError, match="group:artifact"):
            FetchTable.find("maven", "gson", lambda _url: b"")


class TestAPortFolderIsBundledAndEachFileChecked:
    @staticmethod
    def blob_id(data: bytes) -> str:
        return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()

    def listing(self, files: dict[str, bytes]) -> bytes:
        return json.dumps(
            [
                {
                    "name": name,
                    "type": "file",
                    "sha": self.blob_id(data),
                    "download_url": f"https://raw.githubusercontent.com/microsoft/vcpkg/2024.11.16/ports/zlib/{name}",
                }
                for name, data in files.items()
            ]
        ).encode()

    def serve(
        self, monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes], served: dict[str, bytes]
    ) -> None:
        listing = self.listing(files)
        monkeypatch.setattr(
            ArtefactFetcher,
            "_get",
            staticmethod(
                lambda url, *, accept: (
                    listing if "api.github.com" in url else served[url.rsplit("/", 1)[-1]]
                )
            ),
        )

    def test_the_files_are_one_archive_under_the_port_folder(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        files = {"portfile.cmake": b"message(STATUS x)\n", "vcpkg.json": b'{"name": "zlib"}'}
        self.serve(monkeypatch, files, files)
        got = ArtefactFetcher.fetch("vcpkg", "zlib@2024.11.16")
        assert got.filename == "zlib-2024.11.16.tar.gz"
        with tarfile.open(fileobj=io.BytesIO(got.data)) as archive:
            assert sorted(archive.getnames()) == [
                "ports/zlib/portfile.cmake",
                "ports/zlib/vcpkg.json",
            ]
            assert archive.extractfile("ports/zlib/vcpkg.json").read() == files["vcpkg.json"]  # type: ignore[union-attr]

    def test_the_real_zlib_port_listing_bundles_and_every_file_matches_its_blob_id(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listing = (ANSWERS / "vcpkg_listing.json").read_bytes()
        folder = ANSWERS / "vcpkg_files"
        monkeypatch.setattr(
            ArtefactFetcher,
            "_get",
            staticmethod(
                lambda url, *, accept: (
                    listing
                    if "api.github.com" in url
                    else (folder / url.rsplit("/", 1)[-1]).read_bytes()
                )
            ),
        )
        got = ArtefactFetcher.fetch("vcpkg", "zlib@2024.11.16")
        with tarfile.open(fileobj=io.BytesIO(got.data)) as archive:
            assert "ports/zlib/portfile.cmake" in archive.getnames()
            assert len(archive.getnames()) == 4

    def test_a_file_that_is_not_what_the_listing_named_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        files = {"portfile.cmake": b"safe"}
        self.serve(monkeypatch, files, {"portfile.cmake": b"swapped"})
        with pytest.raises(IsolationError, match="does not match the id"):
            ArtefactFetcher.fetch("vcpkg", "zlib@2024.11.16")

    def test_a_file_name_that_climbs_out_is_refused(self) -> None:
        listing = json.dumps(
            [
                {
                    "name": "../x",
                    "type": "file",
                    "sha": "0" * 40,
                    "download_url": "https://raw.githubusercontent.com/a",
                }
            ]
        ).encode()
        with pytest.raises(IsolationError, match="will not use"):
            FetchTable.find("vcpkg", "zlib@2024.11.16", lambda _url: listing)


class TestTheDownloadIsCheckedAgainstTheDigest:
    @staticmethod
    def served(monkeypatch: pytest.MonkeyPatch, document: bytes, artefact: bytes) -> None:
        monkeypatch.setattr(
            ArtefactFetcher,
            "_get",
            staticmethod(
                lambda url, *, accept: document if accept == "application/json" else artefact
            ),
        )

    def test_a_matching_digest_is_accepted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        artefact = b"crate bytes"
        digest = hashlib.sha256(artefact).hexdigest()
        document = (
            b'{"crate": {"max_stable_version": "1.0.0"}, "versions": [{"num": "1.0.0", "checksum": "%s"}]}'
            % digest.encode()
        )
        self.served(monkeypatch, document, artefact)
        got = ArtefactFetcher.fetch("cargo", "itoa")
        assert got.data == artefact
        assert got.filename == "itoa-1.0.0.crate"
        assert got.source_url == "https://static.crates.io/crates/itoa/itoa-1.0.0.crate"

    def test_a_different_digest_refuses_the_artefact(self, monkeypatch: pytest.MonkeyPatch) -> None:
        document = (
            b'{"crate": {"max_stable_version": "1.0.0"}, "versions": [{"num": "1.0.0", "checksum": "%s"}]}'
            % (b"0" * 64)
        )
        self.served(monkeypatch, document, b"swapped bytes")
        with pytest.raises(IsolationError, match="does not match the SHA-256"):
            ArtefactFetcher.fetch("cargo", "itoa")

    def test_an_integrity_string_is_read_as_base64_sha256(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        artefact = b"module archive"
        integrity = "sha256-" + base64.b64encode(hashlib.sha256(artefact).digest()).decode()
        document = json.dumps(
            {"url": "https://github.com/x/y/archive.tar.gz", "integrity": integrity}
        ).encode()
        self.served(monkeypatch, document, artefact)
        assert ArtefactFetcher.fetch("bazel", "rules_cc@0.0.9").data == artefact

    def test_a_sha512_digest_is_checked_for_opam(self, monkeypatch: pytest.MonkeyPatch) -> None:
        artefact = b"source archive"
        digest = hashlib.sha512(artefact).hexdigest()
        document = f'url {{ src: "x" checksum: "sha512={digest}" }}'.encode()
        self.served(monkeypatch, document, artefact)
        assert ArtefactFetcher.fetch("opam", "fmt@0.9.0").data == artefact
        self.served(monkeypatch, document, b"swapped")
        with pytest.raises(IsolationError, match="does not match the SHA-512"):
            ArtefactFetcher.fetch("opam", "fmt@0.9.0")

    def test_an_opam_package_needs_its_version_named(self) -> None:
        with pytest.raises(IsolationError, match="needs a version"):
            FetchTable.find("opam", "fmt", Recorded({}).get)

    def test_a_download_host_off_the_allowlist_is_refused_before_any_fetch(self) -> None:
        with pytest.raises(IsolationError, match="outside the fixed allowlist"):
            ArtefactFetcher._check_url("https://crates.io@attacker.invalid/x.crate")
