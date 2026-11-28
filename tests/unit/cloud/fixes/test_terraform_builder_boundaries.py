"""The Terraform builder against registry answers built here: which names and versions are read, how an address in an answer
is kept to the registry, what each failed check of a provider's download is refused with, and the hash of a zip.
"""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from typing import Any, ClassVar

import pytest
from test_runner_builds import BASE, HOST, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.infra import terraform as terraform_module
from cordon_scanner.cloud.fix_builders.infra.terraform import TerraformBuilder
from cordon_scanner.intel.base import PrivateRegistry

FILES = f"https://{HOST}/repo/files"


class Zips:
    @staticmethod
    def of(members: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zipped:
            for name, content in members.items():
                zipped.writestr(name, content)
        return buffer.getvalue()

    @staticmethod
    def h1(members: dict[str, bytes]) -> str:
        lines = "".join(
            f"{hashlib.sha256(members[n]).hexdigest()}  {n}\n"
            for n in sorted(members)
            if not n.endswith("/")
        )
        return (
            "h1:" + base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode()
        )


class Provider:
    """A registry holding one provider release for linux/amd64, with its checksums file and zip."""

    MEMBERS: ClassVar[dict[str, bytes]] = {
        "terraform-provider-null_v3.2.1": b"binary",
        "LICENSE": b"text",
        "docs/": b"",
    }
    ZIP = Zips.of(MEMBERS)
    NAME = "terraform-provider-null_3.2.1_linux_amd64.zip"

    @staticmethod
    def builder(base: str = BASE) -> TerraformBuilder:
        builder = TerraformBuilder(PrivateRegistry(base, "ACME_TOKEN"))
        builder.package = "hashicorp/null"
        return builder

    @staticmethod
    def serve(
        monkeypatch: pytest.MonkeyPatch,
        archive: bytes | None = None,
        sums: bytes | None = None,
        document: dict[str, Any] | None = None,
    ) -> FakeRegistry:
        archive = Provider.ZIP if archive is None else archive
        digest = hashlib.sha256(Provider.ZIP).hexdigest()
        return FakeRegistry(
            monkeypatch,
            {
                "/v1/providers/hashicorp/null/3.2.1/download/linux/amd64": document
                or {
                    "shasums_url": f"{FILES}/SUMS",
                    "shasum": digest,
                    "download_url": f"{FILES}/null.zip",
                },
                "/files/SUMS": (
                    sums
                    if sums is not None
                    else f"{digest}  {Provider.NAME}\n".encode()
                ),
                "/files/null.zip": archive,
            },
        )

    @staticmethod
    def found(platforms: list[Any]) -> dict[str, Any]:
        return {"3.2.1": platforms}


class TestTheNamesAndVersionsRead:
    @pytest.mark.parametrize(
        "name", ["", "one", "a/b/c/d", "-a/b", "a/-b", "a/b c", "a//b", "a/" + "b" * 65]
    )
    def test_a_name_that_is_neither_a_provider_nor_a_module_is_refused(
        self, name: str
    ) -> None:
        with pytest.raises(BuildRefused, match="not a Terraform provider"):
            Provider.builder().versions(name)

    def test_the_provider_versions_keep_the_platforms_that_are_objects_and_drop_versions_that_are_not_versions(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listed = {
            "versions": [
                {
                    "version": "1.0.0",
                    "platforms": [{"os": "linux", "arch": "amd64"}, "text"],
                },
                {"version": "v2", "platforms": []},
                {"version": "1" * 65},
                {"version": "3.0.0", "platforms": "none"},
                "text",
            ]
        }
        FakeRegistry(monkeypatch, {"/v1/providers/hashicorp/null/versions": listed})
        assert Provider.builder().versions("hashicorp/null") == {
            "1.0.0": [("linux", "amd64")],
            "3.0.0": [],
        }

    @pytest.mark.parametrize("base", [BASE, BASE + "/"])
    def test_the_module_versions_come_from_the_first_module_and_only_objects_that_are_versions_count(
        self, monkeypatch: pytest.MonkeyPatch, base: str
    ) -> None:
        listed = {
            "modules": [
                {
                    "versions": [
                        {"version": "5.0.0"},
                        {"version": "v6"},
                        "text",
                        {"version": "x7"},
                    ]
                },
                {"versions": [{"version": "9.0.0"}]},
            ]
        }
        FakeRegistry(monkeypatch, {"/v1/modules/a/b/aws/versions": listed})
        assert Provider.builder(base).versions("a/b/aws") == {"5.0.0": None}

    @pytest.mark.parametrize("modules", [[], ["text"], [None], "none", None])
    def test_a_module_answer_without_a_usable_first_module_lists_nothing(
        self, monkeypatch: pytest.MonkeyPatch, modules: Any
    ) -> None:
        FakeRegistry(
            monkeypatch, {"/v1/modules/a/b/aws/versions": {"modules": modules}}
        )
        assert Provider.builder().versions("a/b/aws") == {}


class TestAddressesInAnAnswer:
    @pytest.mark.parametrize(
        ("url", "kept"),
        [
            ("/files/x?y=../z", "https://registry.acme.example/files/x?y=../z"),
            ("/files/x", "https://registry.acme.example/files/x"),
            (f"https://{HOST}/other/x", f"https://{HOST}/other/x"),
            (f"https://{HOST.upper()}/other/x", f"https://{HOST.upper()}/other/x"),
        ],
    )
    def test_an_address_on_the_registry_is_kept_and_a_relative_one_is_read_on_it(
        self, url: str, kept: str
    ) -> None:
        assert Provider.builder().own(url) == kept

    @pytest.mark.parametrize(
        "url",
        [
            "https://elsewhere.example/x",
            f"http://{HOST}/x",
            f"https://{HOST}/x#frag",
            "//elsewhere.example/x",
            f"//{HOST}/x",
            "https:///x",
            "",
            "files/x",
            "/files/../x",
            "/../x",
            "/files/..",
        ],
    )
    def test_any_other_address_is_refused(self, url: str) -> None:
        with pytest.raises(BuildRefused, match="registry's answer"):
            Provider.builder().own(url)

    def test_the_two_refusals_say_which_check_failed(self) -> None:
        with pytest.raises(BuildRefused, match="points at another host"):
            Provider.builder().own("https://elsewhere.example/x")
        with pytest.raises(BuildRefused, match="not on the registry"):
            Provider.builder().own("/a/../b")


class TestTheDownload:
    def test_the_hashes_are_the_checksums_files_zh_and_the_zips_h1_and_the_zip_is_asked_for_as_a_zip(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = Provider.serve(monkeypatch)
        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        out = Provider.builder().payload(
            Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
        )
        assert out == {
            "hashes": sorted(
                [
                    f"zh:{hashlib.sha256(Provider.ZIP).hexdigest()}",
                    Zips.h1(Provider.MEMBERS),
                ]
            )
        }
        assert (f"{FILES}/SUMS", "text/plain") in registry.asked and (
            f"{FILES}/null.zip",
            "application/zip",
        ) in registry.asked

    def test_a_trailing_slash_on_the_registry_address_changes_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Provider.serve(monkeypatch)
        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        out = Provider.builder(BASE + "/").payload(
            Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
        )
        assert len(out["hashes"]) == 2

    def test_a_checksums_file_that_is_not_utf8_and_has_lines_that_are_not_checksums_is_read_around(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        digest = hashlib.sha256(Provider.ZIP).hexdigest()
        sums = (
            b"\xff\xfe junk\n"
            + f"{digest}  {Provider.NAME}\n".encode()
            + f"{digest}  readme.txt\n".encode()
            + b"short  x.zip\n"
        )
        Provider.serve(monkeypatch, sums=sums)
        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        out = Provider.builder().payload(
            Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
        )
        assert f"zh:{digest}" in out["hashes"]

    def test_a_release_with_none_of_the_platforms_a_lock_is_hashed_for_is_refused(
        self,
    ) -> None:
        with pytest.raises(
            BuildRefused, match="none of the platforms a lock entry is hashed for"
        ):
            Provider.builder().payload(
                Provider.found([("plan9", "amd64")]), "3.2.0", "3.2.1"
            )

    def test_a_module_needs_no_hashes(self) -> None:
        assert Provider.builder().payload({"3.2.1": None}, "3.2.0", "3.2.1") == {}

    def test_a_download_whose_checksum_is_not_the_one_in_the_checksums_file_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        document = {
            "shasums_url": f"{FILES}/SUMS",
            "shasum": "0" * 64,
            "download_url": f"{FILES}/null.zip",
        }
        Provider.serve(monkeypatch, document=document)
        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        with pytest.raises(
            BuildRefused, match="download does not match the release's checksums"
        ):
            Provider.builder().payload(
                Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
            )

    def test_a_zip_that_is_not_the_one_the_checksum_names_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Provider.serve(monkeypatch, archive=Zips.of({"x": b"other"}))
        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        with pytest.raises(
            BuildRefused, match="downloaded provider does not match its checksum"
        ):
            Provider.builder().payload(
                Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
            )

    def test_a_zip_of_exactly_the_limit_is_hashed_and_one_byte_more_is_refused_though_its_checksum_is_right(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Provider.serve(monkeypatch)
        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        monkeypatch.setattr(terraform_module, "MOST_ZIP", len(Provider.ZIP))
        assert (
            len(
                Provider.builder().payload(
                    Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
                )["hashes"]
            )
            == 2
        )
        monkeypatch.setattr(terraform_module, "MOST_ZIP", len(Provider.ZIP) - 1)
        with pytest.raises(
            BuildRefused, match="downloaded provider does not match its checksum"
        ):
            Provider.builder().payload(
                Provider.found([("linux", "amd64")]), "3.2.0", "3.2.1"
            )


class TestTheHashOfAZip:
    def test_it_is_gos_directory_hash_of_the_files_in_name_order_without_the_directories(
        self,
    ) -> None:
        members = {"b": b"2", "a": b"1", "d/": b"", "d/c": b"3"}
        assert TerraformBuilder.dir_hash(Zips.of(members)) == Zips.h1(members)

    def test_a_file_name_with_a_newline_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="holds a newline"):
            TerraformBuilder.dir_hash(Zips.of({"a\nb": b"x"}))

    @pytest.mark.parametrize("archive", [b"", b"not a zip", Provider.ZIP[:20]])
    def test_what_is_not_a_zip_is_refused(self, archive: bytes) -> None:
        with pytest.raises(BuildRefused, match="provider archive could not be read"):
            TerraformBuilder.dir_hash(archive)
