"""The image fetcher (`fetch_oci.py`), run against Docker Hub answers recorded for hello-world (token, index, manifest, blobs)."""

from __future__ import annotations

import io
import json
import tarfile
import urllib.parse

import pytest

from cordon_sandbox.fetch import ArtefactFetcher
from cordon_sandbox.fetch_oci import OciImage
from cordon_sandbox.fetch_table import FetchTable, Found
from cordon_sandbox.isolation import IsolationError
from support import ROOT

ANSWERS = ROOT / "tests" / "unit" / "sandbox" / "fetch_answers" / "oci"
AMD64 = "sha256:d1a8d0a4eeb63aff09f5f34d4d80505e0ba81905f36158cc3970d8e07179e59e"
CONFIG = "sha256:e2ac70e7319a02c5a477f5825259bd118b94e8b02c279c67afa63adab6d8685b"
LAYER = "sha256:4f55086f7dd096d48b0e49be066971a8ed996521c2e190aa21b2435a847198b4"
BASE = "https://registry-1.docker.io/v2/library/hello-world"


class Registry:
    """Answers by URL, and what each request carried."""

    def __init__(self, swap: dict[str, bytes] | None = None) -> None:
        files = {
            f"{BASE}/manifests/latest": "index.json",
            f"{BASE}/manifests/{AMD64}": "manifest.json",
            f"{BASE}/blobs/{CONFIG}": "config.blob",
            f"{BASE}/blobs/{LAYER}": "layer0.blob",
        }
        self.answers = {url: (ANSWERS / name).read_bytes() for url, name in files.items()}
        self.answers.update(swap or {})
        self.asked: list[tuple[str, dict[str, str]]] = []

    def get(self, url: str, headers: dict[str, str]) -> bytes:
        self.asked.append((url, headers))
        if url.startswith("https://auth.docker.io/token?"):
            return (ANSWERS / "token.json").read_bytes()
        if url not in self.answers:
            raise AssertionError(f"asked for a URL that was not recorded: {url}")
        return self.answers[url]


class TestTheImageIsAssembledFromTheRegistryAnswers:
    def test_it_is_a_docker_save_archive_the_unpacker_reads(self) -> None:
        name, data, _source = OciImage.fetch("hello-world", Registry().get)
        assert name == "hello-world-latest.tar"
        with tarfile.open(fileobj=io.BytesIO(data)) as outer:
            listing = json.load(outer.extractfile("manifest.json"))[0]  # type: ignore[arg-type]
            assert listing["Layers"] == ["layer0.tar.gz"]
            assert (
                outer.extractfile(listing["Config"]).read()
                == (ANSWERS / "config.blob").read_bytes()
            )  # type: ignore[union-attr]
            assert (
                outer.extractfile("layer0.tar.gz").read() == (ANSWERS / "layer0.blob").read_bytes()
            )  # type: ignore[union-attr]

    def test_the_token_goes_with_every_registry_request_and_the_scope_is_pull(self) -> None:
        registry = Registry()
        OciImage.fetch("hello-world", registry.get)
        token_url = registry.asked[0][0]
        assert urllib.parse.parse_qs(urllib.parse.urlsplit(token_url).query)["scope"] == [
            "repository:library/hello-world:pull"
        ]
        assert all(h["Authorization"] == "Bearer recorded-token" for _u, h in registry.asked[1:])

    def test_every_url_it_asks_for_is_https_on_the_allowlist(self) -> None:
        registry = Registry()
        OciImage.fetch("hello-world", registry.get)
        for url, _headers in registry.asked:
            ArtefactFetcher._check_url(url)

    def test_the_platform_is_picked_from_the_index(self) -> None:
        with pytest.raises(IsolationError, match="no plan9/amd64 build"):
            OciImage.fetch("hello-world", Registry().get, platform=("plan9", "amd64"))


class TestAnswerThatIsNotWhatWasNamedIsRefused:
    def test_a_blob_with_other_bytes_than_its_digest_is_refused(self) -> None:
        registry = Registry({f"{BASE}/blobs/{LAYER}": b"swapped layer"})
        with pytest.raises(IsolationError, match="does not match the digest"):
            OciImage.fetch("hello-world", registry.get)

    @pytest.mark.parametrize("reference", ["", "Hello World", "a/b/c", "../x", "x:", "x" * 80])
    def test_a_reference_that_is_not_an_image_name_is_refused(self, reference: str) -> None:
        with pytest.raises(IsolationError, match="not an image reference"):
            OciImage.fetch(reference, Registry().get)

    def test_a_manifest_with_no_layers_is_refused(self) -> None:
        manifest = json.dumps({"config": {"digest": CONFIG}, "layers": []}).encode()
        registry = Registry({f"{BASE}/manifests/{AMD64}": manifest})
        with pytest.raises(IsolationError, match="no layers"):
            OciImage.fetch("hello-world", registry.get)

    def test_an_answer_that_is_not_json_is_refused(self) -> None:
        registry = Registry({f"{BASE}/manifests/latest": b"<html>"})
        with pytest.raises(IsolationError, match="not JSON"):
            OciImage.fetch("hello-world", registry.get)


class TestTheFetcherDispatch:
    def test_the_image_ecosystem_goes_through_the_oci_fetcher(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ArtefactFetcher, "_get_with", staticmethod(Registry().get))
        got = ArtefactFetcher.fetch("image", "hello-world")
        assert got.filename == "hello-world-latest.tar"
        assert got.source_url == BASE

    @pytest.mark.parametrize(
        "ecosystem", ["actions", "swift", "nix", "julia", "conan", "cocoapods"]
    )
    def test_a_github_sourced_ecosystem_is_fetched_not_refused(
        self, ecosystem: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = Found(
            "https://codeload.github.com/o/r/tar.gz/refs/tags/v1", "r-v1.tar.gz", None, "sha256"
        )
        monkeypatch.setattr(FetchTable, "find", classmethod(lambda cls, e, p, g: found))
        monkeypatch.setattr(
            ArtefactFetcher, "_get", staticmethod(lambda url, *, accept, extra=None: b"src")
        )
        assert ArtefactFetcher.fetch(ecosystem, "o/r@v1").data == b"src"
