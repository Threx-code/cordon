"""Open VSX's release timeline and its archive, read from the registry's real answer for an extension (the capture kept with the
fix tests) and checked against the digest the registry publishes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.registries import openvsx
from cordon_scanner.intel.registries.openvsx import MoreVersions, OpenVsx
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import (
    RegistryError,
    RegistryRequest,
)

CAPTURE = (
    Path(__file__).resolve().parents[3]
    / "cloud/fixes/git_captures/openvsx-Catppuccin-catppuccin-vsc.json"
)
LISTING = json.loads(CAPTURE.read_text())
NAME = "Catppuccin.catppuccin-vsc"
API = "https://open-vsx.org/api/Catppuccin/catppuccin-vsc"


class Served:
    """The registry in place of the network: URL to the JSON or text it answers."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]
    ) -> None:
        self.asked: list[str] = []

        def json_of(url: str) -> Any:
            self.asked.append(url)
            return answers[url]

        def text_of(url: str) -> str:
            self.asked.append(url)
            return answers[url]

        monkeypatch.setattr(RegistryHttp, "json", staticmethod(json_of))
        monkeypatch.setattr(RegistryHttp, "text", staticmethod(text_of))


class TestTimeline:
    def versions(self) -> list[str]:
        return MoreVersions.listed(LISTING)

    def test_the_tags_that_are_not_releases_are_not_listed(self) -> None:
        listed = self.versions()
        assert "latest" not in listed and "pre-release" not in listed
        assert "3.19.0" in listed and "3.18.1" in listed

    def test_a_listing_with_no_version_table_names_no_release(self) -> None:
        assert MoreVersions.listed({"allVersions": ["3.19.0"]}) == []
        assert MoreVersions.listed({}) == []
        assert MoreVersions.listed({"allVersions": {"1.0.0": "u", 7: "u"}}) == ["1.0.0"]

    def test_each_release_up_to_the_scanned_one_is_dated_newest_first(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        answers: dict[str, Any] = {API: LISTING}
        for number, stamp in (
            ("3.19.0", "2026-05-02T09:34:59.583973Z"),
            ("3.18.1", "2026-03-01T00:00:00Z"),
            ("3.18.0", "not a time"),
            ("3.17.0", 5),
        ):
            answers[f"{API}/{number}"] = {"timestamp": stamp}
        served = Served(monkeypatch, answers)
        monkeypatch.setattr(
            openvsx.MoreVersions,
            "listed",
            staticmethod(
                lambda listing: ["3.19.0", "3.18.1", "3.18.0", "3.17.0", "9.9.9"]
            ),
        )
        timeline = OpenVsx.timeline(NAME, "3.19.0")
        assert list(timeline) == ["3.19.0", "3.18.1"]
        assert timeline["3.19.0"].year == 2026 and timeline["3.19.0"].tzinfo is not None
        assert f"{API}/9.9.9" not in served.asked
        assert served.asked.index(f"{API}/3.19.0") < served.asked.index(f"{API}/3.17.0")

    def test_no_more_than_the_newest_forty_are_asked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        numbers = [f"1.{n}.0" for n in range(60)]
        answers: dict[str, Any] = {API: {"allVersions": dict.fromkeys(numbers, "u")}}
        answers.update(
            {f"{API}/{n}": {"timestamp": "2026-01-01T00:00:00Z"} for n in numbers}
        )
        served = Served(monkeypatch, answers)
        timeline = OpenVsx.timeline(NAME, "1.59.0")
        assert len(timeline) == OpenVsx.MAX_VERSIONS
        assert f"{API}/1.59.0" in served.asked and f"{API}/1.19.0" not in served.asked


class TestFileLinks:
    def test_an_api_file_link_becomes_the_file_hosts_with_the_publishers_spelling(
        self,
    ) -> None:
        link = LISTING["files"]["download"]
        assert OpenVsx.on_file_host(link) == (
            "https://openvsx.eclipsecontent.org/Catppuccin/catppuccin-vsc/3.19.0/"
            "Catppuccin.catppuccin-vsc-3.19.0.vsix"
        )

    @pytest.mark.parametrize(
        "link",
        [
            None,
            7,
            "https://evil.example/api/a/b/1/file/x.vsix",
            "https://open-vsx.org/api/a/b/1/x.vsix",
        ],
    )
    def test_a_link_off_the_api_or_of_another_shape_is_refused(self, link: Any) -> None:
        with pytest.raises(RegistryError, match=r"no file link|unknown shape"):
            OpenVsx.on_file_host(link)

    def test_a_link_whose_fourth_part_is_not_file_is_of_an_unknown_shape(self) -> None:
        with pytest.raises(RegistryError, match="unknown shape"):
            OpenVsx.on_file_host("https://open-vsx.org/api/a/b/1.0.0/other/x.vsix")


class TestArchive:
    DATA = b"PK-pretend-extension"

    def serve(
        self,
        monkeypatch: pytest.MonkeyPatch,
        digest: str,
        data: bytes | None = None,
        document: dict[str, Any] | None = None,
    ) -> list[str]:
        answers = {f"{API}/3.19.0": document if document is not None else LISTING}
        for link in (LISTING["files"]["sha256"],):
            answers[OpenVsx.on_file_host(link)] = digest
        Served(monkeypatch, answers)
        fetched: list[str] = []

        def fetch(url: str, allow: Any, **kwargs: Any) -> bytes:
            fetched.append(url)
            assert allow("openvsx.eclipsecontent.org") and not allow("open-vsx.org")
            return self.DATA if data is None else data

        monkeypatch.setattr(RegistryRequest, "fetch_bytes", staticmethod(fetch))
        return fetched

    def test_the_archive_is_the_file_the_digest_covers_named_as_the_registry_names_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        digest = hashlib.sha256(self.DATA).hexdigest().upper() + "  Catppuccin.vsix\n"
        fetched = self.serve(monkeypatch, digest)
        archive = OpenVsx.archive(NAME, "3.19.0")
        assert fetched == [OpenVsx.on_file_host(LISTING["files"]["download"])]
        assert (archive.ecosystem, archive.name, archive.version) == (
            "vscode",
            NAME,
            "3.19.0",
        )
        assert archive.filename == "Catppuccin.catppuccin-vsc-3.19.0.vsix"
        assert archive.data == self.DATA

    def test_bytes_that_do_not_match_the_published_digest_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch, hashlib.sha256(b"something else").hexdigest())
        with pytest.raises(
            RegistryError, match="does not match the SHA-256 Open VSX publishes"
        ):
            OpenVsx.archive(NAME, "3.19.0")

    @pytest.mark.parametrize("published", ["", "   \n", "not-a-digest", "ab" * 31])
    def test_a_digest_that_is_missing_or_not_sha256_is_refused_before_any_download(
        self, monkeypatch: pytest.MonkeyPatch, published: str
    ) -> None:
        fetched = self.serve(monkeypatch, published)
        with pytest.raises(RegistryError, match="publishes no SHA-256 for"):
            OpenVsx.archive(NAME, "3.19.0")
        assert fetched == []

    def test_a_version_document_with_no_files_gives_no_file_link(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch, "", document={"files": "nothing"})
        with pytest.raises(RegistryError, match="gave no file link"):
            OpenVsx.archive(NAME, "3.19.0")

    def test_a_name_that_is_not_publisher_dot_extension_is_refused(self) -> None:
        with pytest.raises(
            RegistryError, match=r"not an Open VSX publisher\.extension"
        ):
            OpenVsx.archive("../etc", "1.0.0")
