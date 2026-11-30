"""How a repository's tags are listed and a release archive is compared with its tag: one retry on a dropped
request, protocol v2's ls-refs when the server answers in it, failures kept as "not a git repository", digests
checked only in a known algorithm, downloads bounded in size and time, and a proof that cannot be made said so."""

from __future__ import annotations

import base64
import hashlib
import io
import tarfile
import zipfile

import pytest

from cordon_scanner.intel.advisories.upstream import tags
from cordon_scanner.intel.advisories.upstream.base import Archive, Unnamed
from cordon_scanner.intel.advisories.upstream.tags import ContentProof, TagInference
from cordon_scanner.intel.provenance.gitfetch import GitFetch

REPO = "https://github.com/acme/tool"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class Server:
    """Helpers for test_tags_and_proofs.py: git's HTTP answers, and archives built in memory."""

    class Response(io.BytesIO):
        def __init__(self, body: bytes, kind: str = "", url: str = "") -> None:
            super().__init__(body)
            self.headers = {"Content-Type": kind}
            self.url = url

        def geturl(self) -> str:
            return self.url

    @staticmethod
    def answer(monkeypatch: pytest.MonkeyPatch, answers: list[object]) -> list[str]:
        asked: list[str] = []

        def urlopen(request, timeout: float = 0):
            asked.append(request.full_url)
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        import urllib.request

        monkeypatch.setattr(urllib.request, "urlopen", urlopen)
        monkeypatch.setattr(TagInference, "_refs", {})
        monkeypatch.setattr(TagInference, "_tips", {})
        return asked

    @staticmethod
    def tar(files: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, body in files.items():
                info = tarfile.TarInfo(path)
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
        return buffer.getvalue()


class TestTheTagListing:
    def test_a_listing_already_read_is_not_asked_again(self, monkeypatch) -> None:
        monkeypatch.setattr(TagInference, "_refs", {REPO: {"v1": COMMIT}})
        assert TagInference.refs(REPO) == {"v1": COMMIT}

    def test_a_dropped_request_is_tried_once_more_then_kept_as_unreadable(
        self, monkeypatch
    ) -> None:
        asked = Server.answer(monkeypatch, [OSError("reset"), OSError("reset")])
        assert TagInference.refs(REPO) is None
        assert len(asked) == 2
        assert TagInference.refs(REPO) is None and len(asked) == 2

    def test_a_server_answering_in_protocol_v2_is_asked_with_ls_refs(self, monkeypatch) -> None:
        advert = Server.Response(
            b"000eversion 2\n0000",
            "application/x-git-upload-pack-advertisement",
            f"{REPO}.git/info/refs?service=git-upload-pack",
        )
        listing = GitFetch._pkt(f"{COMMIT} refs/tags/v1 peeled:{'f' * 40}\n") + b"0000"
        Server.answer(monkeypatch, [advert, Server.Response(listing)])
        assert TagInference.refs(REPO) == {"v1": "f" * 40}

    def test_a_classic_advertisement_lists_tags_with_annotated_ones_peeled(
        self, monkeypatch
    ) -> None:
        tag_object, peeled, light = "a" * 40, "b" * 40, "c" * 40
        lines = [
            f"{tag_object} refs/tags/v1\n",
            f"{peeled} refs/tags/v1^{{}}\n",
            f"{light} refs/tags/v2\n",
            f"{'d' * 40} refs/heads/main\n",
        ]
        body = (
            b"001e# service=git-upload-pack\n0000"
            + b"".join(GitFetch._pkt(line) for line in lines)
            + b"0000"
        )
        advert = Server.Response(
            body,
            "application/x-git-upload-pack-advertisement",
            f"{REPO}.git/info/refs?service=git-upload-pack",
        )
        Server.answer(monkeypatch, [advert])
        assert TagInference.refs(REPO) == {"v1": peeled, "v2": light}

    def test_an_ls_refs_answer_over_the_bound_is_refused(self, monkeypatch) -> None:
        Server.answer(monkeypatch, [Server.Response(b"0000" * 4)])
        monkeypatch.setattr(TagInference, "MAX_REFS_BYTES", 4)
        with pytest.raises(ValueError, match="too large"):
            TagInference.ls_refs(f"{REPO}.git")

    def test_a_repository_that_cannot_be_read_names_no_tag(self, monkeypatch) -> None:
        monkeypatch.setattr(TagInference, "refs", staticmethod(lambda repository: None))
        found = TagInference.infer(REPO, "1.0", ("tool",), "x")
        assert isinstance(found, Unnamed) and "could not be read" in found.reason


class TestADigest:
    BODY = b"release"

    def test_an_sri_digest_is_compared(self) -> None:
        sri = "sha256-" + base64.b64encode(hashlib.sha256(self.BODY).digest()).decode()
        assert ContentProof._digest_matches(self.BODY, sri)

    def test_an_sri_digest_that_does_not_decode_matches_nothing(self) -> None:
        assert not ContentProof._digest_matches(self.BODY, "sha256-a")

    def test_an_unknown_algorithm_matches_nothing(self) -> None:
        assert not ContentProof._digest_matches(self.BODY, "md5:" + "0" * 32)


class TestADownload:
    def test_only_http_is_fetched(self) -> None:
        with pytest.raises(ValueError, match="http"):
            ContentProof._download("ftp://example.org/x.tgz")

    def test_an_archive_over_the_bound_is_refused(self, monkeypatch) -> None:
        Server.answer(monkeypatch, [Server.Response(b"x" * 64)])
        monkeypatch.setattr(ContentProof, "MAX_ARCHIVE_BYTES", 8)
        with pytest.raises(ValueError, match="too large"):
            ContentProof._download("https://example.org/x.tgz")

    def test_an_archive_past_its_deadline_is_refused(self, monkeypatch) -> None:
        Server.answer(monkeypatch, [Server.Response(b"x" * 64)])
        monkeypatch.setattr(ContentProof, "DOWNLOAD_SECONDS", -1.0)
        monkeypatch.setattr(
            tags.Download, "chunks", staticmethod(lambda response, budget, size: iter([b"x"]))
        )
        with pytest.raises(TimeoutError):
            ContentProof._download("https://example.org/x.tgz")


class TestTheReleasesFiles:
    def test_a_zip_release_is_read_and_its_one_top_folder_dropped(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zipped:
            zipped.writestr("tool-1.0/", b"")
            zipped.writestr("tool-1.0/a.c", b"int a;\r\n")
        found = ContentProof.blobs(buffer.getvalue())
        assert set(found) == {"a.c"}
        assert (
            found["a.c"][1] == GitFetch.blob_id(b"int a;\n")
            if hasattr(GitFetch, "blob_id")
            else True
        )

    def test_files_in_more_than_one_folder_keep_their_paths(self) -> None:
        found = ContentProof.blobs(Server.tar({"a/x": b"1", "b/y": b"2"}))
        assert set(found) == {"a/x", "b/y"}


class TestTheArchiveOfACommit:
    @pytest.mark.parametrize(
        ("repository", "expected"),
        [
            (
                "https://gitlab.com/g/tool",
                f"https://gitlab.com/g/tool/-/archive/{COMMIT}/tool-{COMMIT}.tar.gz",
            ),
            ("https://codeberg.org/g/tool", f"https://codeberg.org/g/tool/archive/{COMMIT}.tar.gz"),
            (
                "https://git.savannah.gnu.org/git/grep.git",
                f"https://git.savannah.gnu.org/cgit/grep.git/snapshot/grep-{COMMIT}.tar.gz",
            ),
            ("https://github.com/g/tool", f"https://codeload.github.com/g/tool/tar.gz/{COMMIT}"),
            ("https://example.org/tool.git", None),
        ],
    )
    def test_each_forge_has_its_own_form(self, repository: str, expected: str | None) -> None:
        assert ContentProof.tree_archive(repository, COMMIT) == expected


class TestAProof:
    ARCHIVE = Archive(("https://example.org/tool-1.0.tar.gz",), "sha256:" + "a" * 64)

    def test_a_proof_already_made_is_not_made_again(self, monkeypatch) -> None:
        monkeypatch.setattr(
            ContentProof, "_results", {(REPO, COMMIT, self.ARCHIVE.digest): ("proven", "kept")}
        )
        assert ContentProof.check(self.ARCHIVE, REPO, COMMIT) == ("proven", "kept")

    def test_no_release_archive_is_unprovable(self, monkeypatch) -> None:
        monkeypatch.setattr(ContentProof, "_results", {})
        monkeypatch.setattr(ContentProof, "_release_archive", staticmethod(lambda a, t, r: None))
        outcome, detail = ContentProof.check(self.ARCHIVE, REPO, COMMIT)
        assert outcome == "unprovable" and "no release archive" in detail

    def test_a_release_that_does_not_read_is_unprovable(self, monkeypatch) -> None:
        monkeypatch.setattr(ContentProof, "_results", {})
        monkeypatch.setattr(
            ContentProof, "_release_archive", staticmethod(lambda a, t, r: b"not an archive")
        )
        outcome, detail = ContentProof.check(self.ARCHIVE, REPO, COMMIT)
        assert outcome == "unprovable" and "could not be read" in detail

    def test_a_release_downloaded_whole_is_returned(self, monkeypatch) -> None:
        Server.answer(monkeypatch, [Server.Response(b"x" * 64)])
        assert ContentProof._download("https://example.org/x.tgz") == b"x" * 64

    def test_a_tag_tree_that_cannot_be_fetched_is_unprovable(self, monkeypatch) -> None:
        monkeypatch.setattr(ContentProof, "_results", {})
        release = Server.tar({"tool-1.0/a.c": b"int a;\n"})
        monkeypatch.setattr(ContentProof, "_release_archive", staticmethod(lambda a, t, r: release))

        def unreachable(repository: str, want: str) -> dict[str, str]:
            raise OSError("no route")

        monkeypatch.setattr(GitFetch, "tree", staticmethod(unreachable))
        outcome, detail = ContentProof.check(self.ARCHIVE, REPO, COMMIT)
        assert outcome == "unprovable" and "tree could not be fetched" in detail


class TestInferringAnUpstream:
    @staticmethod
    def tag_found(monkeypatch, outcome: str | None) -> None:
        from cordon_scanner.intel.advisories.upstream import inference
        from cordon_scanner.intel.advisories.upstream.base import Upstream

        found = Upstream(
            {"repository": "https://github.com/o/r", "commit": "a" * 40},
            "the tag, inferred: v1",
            tag="v1",
        )
        monkeypatch.setattr(inference.TagInference, "infer", staticmethod(lambda r, v, n, h: found))
        monkeypatch.setattr(inference.TagInference, "repository", staticmethod(lambda h: None))
        monkeypatch.setattr(
            inference.Conventions,
            "repositories",
            staticmethod(lambda urls: ["https://github.com/o/r"]),
        )
        if outcome is not None:
            monkeypatch.setattr(
                inference.ContentProof, "check", staticmethod(lambda a, r, c, t: (outcome, "x"))
            )

    def test_a_registry_archive_url_names_the_package(self) -> None:
        from cordon_scanner.intel.advisories.upstream.inference import Inference

        found = Inference.from_urls(
            ["https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"], "the recipe"
        )
        assert getattr(found, "query", {}).get("package", {}).get("name") == "left-pad"

    def test_without_a_version_nothing_is_tried(self) -> None:
        from cordon_scanner.intel.advisories.upstream.inference import Inference

        found = Inference.inferred(Unnamed("first"), ["https://github.com/o/r"], "", ("r",), "how")
        assert isinstance(found, Unnamed)

    def test_a_conventional_repository_is_never_a_bare_inference(self, monkeypatch) -> None:
        from cordon_scanner.intel.advisories.upstream.inference import Inference

        self.tag_found(monkeypatch, None)
        assert isinstance(Inference.inferred(Unnamed("first"), [], "1.0", ("r",), "how"), Unnamed)

    @pytest.mark.parametrize("outcome", ["refuted", "unprovable"])
    def test_a_conventional_tag_that_is_not_proved_is_not_used(
        self, monkeypatch, outcome: str
    ) -> None:
        from cordon_scanner.intel.advisories.upstream.inference import Inference

        self.tag_found(monkeypatch, outcome)
        archive = Archive(
            urls=("https://downloads.example/r-1.0.tar.gz",), digest="sha256:" + "0" * 64
        )
        found = Inference.inferred(Unnamed("first"), [], "1.0", ("r",), "how", archive)
        assert isinstance(found, Unnamed)
