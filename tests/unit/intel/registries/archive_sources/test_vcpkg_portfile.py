"""How a vcpkg port's portfile is read for the one call that downloads its source: the call's words (quotes, comments,
nested parentheses), the values under each capitalised key, and the archive each of the three download calls names. The tree
and blobs are built here the way the GitHub git API serves them, so the hash check on each blob is real.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.intel.registries.archive_sources import vcpkg as module
from cordon_scanner.intel.registries.archive_sources.vcpkg import Portfile, VcpkgArchive

SHA512 = "ab" * 64
SOURCE = VcpkgArchive.__new__(VcpkgArchive)


class TestCallWords:
    def test_a_call_that_is_not_there_has_no_words(self) -> None:
        assert Portfile.call("message(hello)", "vcpkg_from_github") == []

    def test_the_words_are_split_on_whitespace_at_the_calls_own_level(self) -> None:
        text = "vcpkg_from_github(\n  OUT_SOURCE_PATH SOURCE_PATH\n  REPO a/b\n)\nmessage(after)"
        assert Portfile.call(text, "vcpkg_from_github") == [
            "OUT_SOURCE_PATH",
            "SOURCE_PATH",
            "REPO",
            "a/b",
        ]

    def test_parentheses_inside_an_argument_balance_and_stay_in_the_word(self) -> None:
        assert Portfile.call("f(A (b c) D)", "f") == ["A", "(b c)", "D"]

    def test_a_quoted_string_keeps_its_spaces_and_parentheses_and_its_escapes(
        self,
    ) -> None:
        assert Portfile.call(r'f(A "x ) y" B "q\"r\\s")', "f") == [
            "A",
            "x ) y",
            "B",
            'q"r\\s',
        ]

    def test_a_comment_runs_to_the_end_of_its_line_and_may_hold_a_parenthesis(
        self,
    ) -> None:
        assert Portfile.call("f(A # not ) the end\n B)", "f") == ["A", "B"]

    def test_a_comment_on_the_last_line_with_no_newline_swallows_the_rest(self) -> None:
        assert Portfile.call("f(A # open", "f") == []

    @pytest.mark.parametrize("text", ["f(A B", 'f(A "never closed', "f(A (B)"])
    def test_a_call_that_never_closes_has_no_words(self, text: str) -> None:
        assert Portfile.call(text, "f") == []

    def test_a_trailing_backslash_inside_a_quote_is_kept_as_it_is(self) -> None:
        assert Portfile.call('f("a\\', "f") == []


class TestKeyValues:
    def test_each_capitalised_word_opens_a_key_and_the_words_after_it_are_its_values(
        self,
    ) -> None:
        words = [
            "OUT_SOURCE_PATH",
            "SRC",
            "REPO",
            "a/b",
            "REF",
            '"v1"',
            "HEAD_REF",
            "main",
            "PATCHES",
            "one.patch",
            "two.patch",
        ]
        found = Portfile.values(words, ("REPO", "REF", "PATCHES"))
        assert found == {
            "REPO": ["a/b"],
            "REF": ["v1"],
            "PATCHES": ["one.patch", "two.patch"],
        }

    def test_words_before_any_key_and_keys_not_asked_for_are_dropped(self) -> None:
        assert Portfile.values(
            ["lowercase", "REPO", "a/b", "OTHER", "x"], ("REPO",)
        ) == {"REPO": ["a/b"]}

    def test_a_word_with_lowercase_letters_or_other_characters_is_a_value_not_a_key(
        self,
    ) -> None:
        assert Portfile.values(["REPO", "Mixed", "a-b", "A-B"], ("REPO",)) == {
            "REPO": ["Mixed", "a-b", "A-B"]
        }


class Tree:
    """A port's tree and blobs as the git API serves them for one portfile and manifest."""

    def __init__(
        self, portfile: str, manifest: str | None = '{"version": "2.0.1"}'
    ) -> None:
        self.documents: dict[str, Any] = {}
        entries = []
        for path, text in (("portfile.cmake", portfile), ("vcpkg.json", manifest)):
            if text is None:
                continue
            raw = text.encode()
            sha = hashlib.sha1(
                b"blob %d\0" % len(raw) + raw, usedforsecurity=False
            ).hexdigest()
            entries.append({"path": path, "type": "blob", "sha": sha})
            self.documents[f"{VcpkgArchive.API}/blobs/{sha}"] = {
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
            }
        self.documents[f"{VcpkgArchive.API}/trees/{'1' * 40}"] = {"tree": entries}


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def located(
        portfile: str,
        manifest: str | None = '{"version": "2.0.1"}',
        version: str = "2.0.1#4",
    ):
        return SOURCE.locate("demo", version, Tree(portfile, manifest).documents)


class TestTheArchiveEachCallNames:
    def test_a_github_port_names_the_archive_of_its_ref_with_the_version_filled_in(
        self,
    ) -> None:
        found = Kit.located(
            f"vcpkg_from_github(OUT_SOURCE_PATH P REPO owner/${{PORT}} REF v${{VERSION}} SHA512 {SHA512})"
        )
        assert found is not None
        assert found.url == "https://github.com/owner/demo/archive/v2.0.1.tar.gz"
        assert found.digests == (("sha512", SHA512),)
        assert found.filename == "v2.0.1.tar.gz"

    def test_a_port_whose_manifest_has_no_readable_version_uses_the_listed_one_without_its_revision(
        self,
    ) -> None:
        for manifest in (None, "{not json", "{}"):
            found = Kit.located(
                f"vcpkg_from_github(REPO o/r REF v${{VERSION}} SHA512 {SHA512})",
                manifest,
            )
            assert found is not None and found.url.endswith("/archive/v2.0.1.tar.gz")

    def test_the_manifest_may_name_its_version_under_any_of_its_four_keys(self) -> None:
        for key in ("version", "version-semver", "version-date", "version-string"):
            found = Kit.located(
                f"vcpkg_from_github(REPO o/r REF ${{VERSION}} SHA512 {SHA512})",
                json.dumps({key: "9.9"}),
            )
            assert found is not None and found.url.endswith("/archive/9.9.tar.gz")

    @pytest.mark.parametrize("repo", ["owner", "a/b/c", ""])
    def test_a_github_repo_that_is_not_owner_slash_name_has_no_archive(
        self, repo: str
    ) -> None:
        assert Kit.located(f"vcpkg_from_github(REPO {repo} REF v1 SHA512 {SHA512})") is None

    @pytest.mark.parametrize("ref", ["", "a..b", "x?y=1"])
    def test_a_ref_that_is_empty_climbs_or_carries_a_query_has_no_archive(
        self, ref: str
    ) -> None:
        assert Kit.located(f"vcpkg_from_github(REPO o/r REF {ref} SHA512 {SHA512})") is None

    def test_a_ref_with_a_slash_is_kept_as_one_path_segment(self) -> None:
        found = Kit.located(f"vcpkg_from_github(REPO o/r REF release/1.0 SHA512 {SHA512})")
        assert (
            found is not None
            and found.url == "https://github.com/o/r/archive/release%2F1.0.tar.gz"
        )

    def test_a_gitlab_port_names_the_archive_on_its_own_host_or_gitlab_com(
        self,
    ) -> None:
        own = Kit.located(
            f"vcpkg_from_gitlab(GITLAB_URL https://gitlab.example.org/ REPO group/proj REF v1 SHA512 {SHA512})"
        )
        assert own is not None
        assert (
            own.url
            == "https://gitlab.example.org/group/proj/-/archive/v1/proj-v1.tar.gz"
        )
        public = Kit.located(f"vcpkg_from_gitlab(REPO group/proj REF v1 SHA512 {SHA512})")
        assert public is not None and public.url.startswith(
            "https://gitlab.com/group/proj/-/archive/v1/"
        )

    @pytest.mark.parametrize(
        "arguments",
        [
            "REPO g/p REF a..b",
            "REPO g/../p REF v1",
            "REF v1",
            "REPO g/p",
            "REPO g/p REF a?b",
        ],
    )
    def test_a_gitlab_port_with_a_missing_or_climbing_repo_or_ref_has_no_archive(
        self, arguments: str
    ) -> None:
        assert Kit.located(f"vcpkg_from_gitlab({arguments} SHA512 {SHA512})") is None

    def test_a_distfile_port_names_the_first_https_url_with_its_own_file_name(
        self,
    ) -> None:
        found = Kit.located(
            f"vcpkg_download_distfile(ARCHIVE URLS http://insecure.example/a.tgz https://example.org/${{PORT}}-${{VERSION}}.tar.gz "
            f"FILENAME demo-${{VERSION}}.tgz SHA512 {SHA512})"
        )
        assert found is not None
        assert found.url == "https://example.org/demo-2.0.1.tar.gz"
        assert found.filename == "demo-2.0.1.tgz"

    def test_a_distfile_port_with_no_https_url_or_an_unresolved_variable_has_no_archive(
        self,
    ) -> None:
        assert (
            Kit.located(
                f"vcpkg_download_distfile(A URLS http://example.org/a.tgz SHA512 {SHA512})"
            )
            is None
        )
        assert (
            Kit.located(
                f"vcpkg_download_distfile(A URLS https://example.org/${{OTHER}}.tgz SHA512 {SHA512})"
            )
            is None
        )

    def test_a_distfile_without_a_filename_is_named_after_its_url(self) -> None:
        found = Kit.located(
            f"vcpkg_download_distfile(A URLS https://example.org/dl/x%20y.tgz SHA512 {SHA512})"
        )
        assert found is not None and found.filename == "x y.tgz"

    @pytest.mark.parametrize("digest", ["", "ab" * 63, "zz" * 64, "${SHA}"])
    def test_a_port_with_no_sha512_of_the_right_width_has_no_archive(
        self, digest: str
    ) -> None:
        assert Kit.located(f"vcpkg_from_github(REPO o/r REF v1 SHA512 {digest})") is None

    def test_a_portfile_with_no_download_call_or_no_portfile_has_no_archive(
        self,
    ) -> None:
        assert Kit.located("message(nothing)") is None
        assert SOURCE.locate("demo", "1.0", {}) is None

    def test_a_tree_without_a_portfile_blob_has_no_archive(self) -> None:
        tree = Tree("x")
        tree.documents = {u: d for u, d in tree.documents.items() if "/trees/" in u}
        assert SOURCE.locate("demo", "1.0", tree.documents) is None


class TestBlobsAreOnlyKeptWhenTheyAreTheirHash:
    def blob(self, raw: bytes, sha: str | None = None) -> dict[str, Any]:
        sha = (
            sha
            or hashlib.sha1(
                b"blob %d\0" % len(raw) + raw, usedforsecurity=False
            ).hexdigest()
        )
        return {
            f"{VcpkgArchive.API}/blobs/{sha}": {
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
            }
        }

    def test_a_blob_that_hashes_to_its_name_is_kept(self) -> None:
        documents = self.blob(b"text")
        assert list(VcpkgArchive.blobs(documents).values()) == ["text"]

    def test_a_blob_under_another_name_is_dropped(self) -> None:
        assert VcpkgArchive.blobs(self.blob(b"text", "0" * 40)) == {}

    def test_a_blob_that_is_not_base64_text_or_not_a_document_is_dropped(self) -> None:
        url = f"{VcpkgArchive.API}/blobs/{'0' * 40}"
        for document in (
            {"encoding": "utf-8", "content": "x"},
            "text",
            {"encoding": "base64", "content": "!!!"},
            None,
        ):
            assert VcpkgArchive.blobs({url: document}) == {}

    def test_a_document_that_is_not_under_the_blobs_path_is_ignored(self) -> None:
        assert (
            VcpkgArchive.blobs(
                {"https://example.org/x": {"encoding": "base64", "content": "eA=="}}
            )
            == {}
        )

    def test_a_blob_larger_than_a_port_file_is_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_PORT_BYTES", 3)
        assert VcpkgArchive.blobs(self.blob(b"text")) == {}
        assert list(VcpkgArchive.blobs(self.blob(b"abc")).values()) == ["abc"]


class TestWhatIsAskedAndFollowed:
    def test_a_name_with_a_character_outside_the_port_alphabet_asks_for_nothing(
        self,
    ) -> None:
        assert SOURCE.documents("zlib", "1.4")[0].url.endswith("/z-/zlib.json")
        assert SOURCE.documents("zlib", "1.4#3")[0].url.endswith("/z-/zlib.json")
        assert SOURCE.documents("zlib", "../1") == ()
        assert SOURCE.documents("-zlib", "1.4") == ()
        assert SOURCE.documents("zlib_x", "1.4") == ()

    def test_a_listing_entry_that_is_not_a_table_or_has_a_tree_that_is_not_a_git_id_gives_no_tree(
        self,
    ) -> None:
        listing = {
            "versions": [
                "junk",
                {"version": "1.0", "git-tree": "not-a-sha", "port-version": 0},
            ]
        }
        assert VcpkgArchive.tree("1.0", listing) == ""
        assert VcpkgArchive.tree("1.0", "not a mapping") == ""

    def test_a_tree_is_named_under_whichever_version_key_the_entry_uses(self) -> None:
        tree = "a" * 40
        for key in ("version", "version-semver", "version-date", "version-string"):
            assert (
                VcpkgArchive.tree(
                    "1.0#2",
                    {"versions": [{key: "1.0", "git-tree": tree, "port-version": 2}]},
                )
                == tree
            )

    def test_only_the_portfile_and_the_manifest_blobs_of_a_tree_are_followed(
        self,
    ) -> None:
        tree_url = f"{VcpkgArchive.API}/trees/{'1' * 40}"
        listing_url = f"{VcpkgArchive.RAW}/d-/demo.json"
        sha = "2" * 40
        tree = {
            "tree": [
                {"path": "portfile.cmake", "type": "blob", "sha": sha},
                {"path": "vcpkg.json", "type": "blob", "sha": "3" * 40},
                {"path": "usage", "type": "blob", "sha": "4" * 40},
                {"path": "vcpkg.json", "type": "tree", "sha": "5" * 40},
                {"path": "portfile.cmake", "type": "blob", "sha": "short"},
                "junk",
            ]
        }
        followed = SOURCE.followed("demo", "1.0", {listing_url: {}, tree_url: tree})
        assert [d.url.rsplit("/", 1)[-1] for d in followed] == [sha, "3" * 40]

    def test_three_documents_or_a_tree_that_is_not_a_table_follow_nothing(self) -> None:
        assert SOURCE.followed("demo", "1.0", {"a": {}, "b": {}, "c": {}}) == ()
        assert (
            SOURCE.followed(
                "demo", "1.0", {"a": {}, f"{VcpkgArchive.API}/git/trees/x": []}
            )
            == ()
        )
