"""Where a Homebrew formula's source is found: an alias or a renamed formula followed to its record, a HEAD build's
abbreviated commit resolved by its forge, a cask's homepage kept, a third-party tap's formula read from its own
repository, the formula a bottle carries, and the revision of homebrew-core's history that holds a bottle's
digest. What does not resolve exactly names no source, with why."""

from __future__ import annotations

import io
import json
import tarfile
from typing import ClassVar

import pytest

from cordon_scanner.foundation.results import Dependency
from cordon_scanner.intel.advisories.upstream.base import Unnamed, Upstream
from cordon_scanner.intel.advisories.upstream.fetch import Fetch
from cordon_scanner.intel.advisories.upstream.homebrew import (
    HOMEBREW_API,
    HomebrewBottles,
    HomebrewHistory,
)
from cordon_scanner.intel.advisories.upstream.inference import TagInference
from cordon_scanner.intel.provenance.homebrew_provenance import HomebrewProvenance
from cordon_scanner.intel.registries.registry_request import PackageNotFound

COMMIT = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "a" * 64
RAW = "https://raw.githubusercontent.com/Homebrew/homebrew-core/HEAD"
FORMULA = 'class Jq < Formula\n  url "https://github.com/jqlang/jq/releases/download/jq-1.7/jq-1.7.tar.gz"\n  sha256 "{}"\nend\n'


class Brew:
    """Helpers for test_homebrew_sources.py: the network served from dicts, bottles built in memory."""

    @staticmethod
    def serve(monkeypatch: pytest.MonkeyPatch, pages: dict[str, object]) -> list[str]:
        asked: list[str] = []

        def get(url: str, limit: int = 0) -> bytes:
            asked.append(url)
            if url not in pages:
                raise PackageNotFound(url)
            page = pages[url]
            if isinstance(page, BaseException):
                raise page
            return page if isinstance(page, bytes) else json.dumps(page).encode()

        monkeypatch.setattr(Fetch, "get", staticmethod(get))
        monkeypatch.setattr(HomebrewBottles, "_renames", None)
        monkeypatch.setattr(TagInference, "refs", staticmethod(lambda repository: {}))
        return asked

    @staticmethod
    def github(monkeypatch: pytest.MonkeyPatch, pages: dict[str, object]) -> None:
        def get(url: str) -> object:
            page = pages.get(url, [])
            if isinstance(page, BaseException):
                raise page
            return page

        monkeypatch.setattr(HomebrewProvenance, "_get", staticmethod(get))

    @staticmethod
    def bottle(files: dict[str, str]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, text in files.items():
                body = text.encode()
                info = tarfile.TarInfo(path)
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
        return buffer.getvalue()

    @staticmethod
    def ghcr(
        monkeypatch: pytest.MonkeyPatch, layers: list[dict[str, object]], blob: bytes = b""
    ) -> None:
        def answer(path: str, accept: str, token: str | None) -> bytes:
            if path.startswith("/token"):
                return json.dumps({"token": "t"}).encode()
            if "image.index" in accept:
                return json.dumps({"manifests": [{"digest": "sha256:" + "b" * 64}]}).encode()
            return json.dumps({"layers": layers}).encode()

        monkeypatch.setattr(HomebrewBottles, "_ghcr", staticmethod(answer))
        import urllib.request

        monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout=0: io.BytesIO(blob))

    @staticmethod
    def dep(name: str, version: str | None, integrity: str | None = None) -> Dependency:
        return Dependency(
            purl=f"pkg:brew/{name}@{version}",
            ecosystem="homebrew",
            name=name,
            version=version,
            direct=True,
            integrity=integrity,
        )


class TestTheFormulaRecord:
    def test_a_renamed_formula_is_followed_and_a_failed_rename_list_reads_as_none(
        self, monkeypatch
    ) -> None:
        Brew.serve(
            monkeypatch,
            {
                f"{RAW}/formula_renames.json": {"oldjq": "jq", "bad": 1},
                f"{HOMEBREW_API}/jq.json": {"name": "jq"},
            },
        )
        assert HomebrewBottles.formula_data("oldjq", "1.7") == ("jq", {"name": "jq"})
        Brew.serve(monkeypatch, {f"{RAW}/formula_renames.json": b"not json"})
        found = HomebrewBottles.formula_data("gone", "1")
        assert isinstance(found, Unnamed) and "no longer has" in found.reason

    def test_an_alias_to_a_series_is_read_at_the_installed_series_first(self, monkeypatch) -> None:
        asked = Brew.serve(
            monkeypatch,
            {
                f"{RAW}/Aliases/python3": b"../Formula/p/python@3.15.rb\n",
                f"{HOMEBREW_API}/python@3.15.json": {"name": "python@3.15"},
            },
        )
        found = HomebrewBottles.formula_data("python3", "3.13.1")
        assert found == ("python@3.15", {"name": "python@3.15"})
        assert (
            f"{HOMEBREW_API}/python@3.13.json" in asked and f"{HOMEBREW_API}/python@3.json" in asked
        )

    def test_an_alias_to_an_unreadable_record_is_unnamed(self, monkeypatch) -> None:
        Brew.serve(
            monkeypatch,
            {f"{RAW}/Aliases/gpg": b"../Formula/gnupg.rb", f"{HOMEBREW_API}/gnupg.json": [1]},
        )
        found = HomebrewBottles.formula_data("gpg", "2")
        assert isinstance(found, Unnamed) and "could not be read" in found.reason


class TestAHeadBuild:
    DATA: ClassVar[dict[str, object]] = {
        "urls": {"head": {"url": "https://github.com/jqlang/jq.git"}}
    }

    def test_a_forge_that_cannot_resolve_the_commit_is_unnamed(self, monkeypatch) -> None:
        Brew.github(
            monkeypatch, {"https://api.github.com/repos/jqlang/jq/commits/0123456": OSError("down")}
        )
        found = HomebrewBottles.head(self.DATA, "HEAD-0123456", "jq")
        assert isinstance(found, Unnamed) and "could not resolve" in found.reason

    def test_an_answer_that_is_not_that_commit_is_unnamed(self, monkeypatch) -> None:
        Brew.github(
            monkeypatch,
            {"https://api.github.com/repos/jqlang/jq/commits/0123456": {"sha": "f" * 40}},
        )
        found = HomebrewBottles.head(self.DATA, "HEAD-0123456", "jq")
        assert isinstance(found, Unnamed) and "names no one commit" in found.reason

    def test_a_gitlab_head_is_resolved_by_its_api(self, monkeypatch) -> None:
        data = {"urls": {"head": {"url": "https://gitlab.com/qemu-project/qemu.git"}}}
        Brew.serve(
            monkeypatch,
            {
                "https://gitlab.com/api/v4/projects/qemu-project%2Fqemu/repository/commits/0123456": {
                    "id": COMMIT
                }
            },
        )
        found = HomebrewBottles.head(data, "HEAD-0123456_1", "qemu")
        assert isinstance(found, Upstream) and found.query == {"commit": COMMIT}


class TestACask:
    def test_its_homepage_and_download_are_kept(self, monkeypatch) -> None:
        Brew.serve(
            monkeypatch,
            {
                "https://formulae.brew.sh/api/cask/firefox.json": {
                    "homepage": "https://mozilla.org",
                    "url": 1,
                }
            },
        )
        assert HomebrewBottles.cask("firefox").homes == ("https://mozilla.org",)

    def test_an_unreadable_or_odd_record_keeps_only_the_reason(self, monkeypatch) -> None:
        Brew.serve(monkeypatch, {"https://formulae.brew.sh/api/cask/odd.json": [1]})
        assert HomebrewBottles.cask("odd").homes == ()
        assert HomebrewBottles.cask("missing").homes == ()


class TestATapsFormula:
    def test_a_formula_naming_the_installed_version_gives_its_source(self, monkeypatch) -> None:
        base = "https://raw.githubusercontent.com/acme/homebrew-tools/HEAD"
        Brew.serve(monkeypatch, {f"{base}/Formula/j/jq.rb": FORMULA.format(DIGEST).encode()})
        found = HomebrewBottles.tap_formula("acme/tools", "jq", "1.7_1")
        assert isinstance(found, Upstream)

    def test_a_tap_without_the_formula_is_unnamed(self, monkeypatch) -> None:
        Brew.serve(monkeypatch, {})
        found = HomebrewBottles.tap_formula("acme/homebrew-tools", "jq", "1.7")
        assert isinstance(found, Unnamed) and "holds no formula" in found.reason

    def test_the_current_formula_needs_a_commit_and_a_formula_path(self, monkeypatch) -> None:
        assert HomebrewBottles.current_formula({"tap_git_head": "nope"}) == ""
        Brew.serve(
            monkeypatch,
            {
                f"https://raw.githubusercontent.com/Homebrew/homebrew-core/{COMMIT}/Formula/j/jq.rb": b"text"
            },
        )
        data = {"tap_git_head": COMMIT, "ruby_source_path": "Formula/j/jq.rb"}
        assert HomebrewBottles.current_formula(data) == "text"


class TestTheBottlesFormula:
    LAYER: ClassVar[dict[str, object]] = {"size": 10, "digest": "sha256:" + "c" * 64}

    def test_the_formula_inside_the_smallest_bottle_is_read(self, monkeypatch) -> None:
        blob = Brew.bottle({"jq/1.7/README": "x", "jq/1.7/.brew/jq.rb": "formula text"})
        Brew.ghcr(monkeypatch, [self.LAYER, {"size": 1, "digest": "bad"}], blob)
        assert HomebrewBottles.formula("jq", "1.7") == "formula text"

    def test_a_bottle_without_a_formula_is_refused(self, monkeypatch) -> None:
        Brew.ghcr(monkeypatch, [self.LAYER], Brew.bottle({"jq/1.7/README": "x"}))
        with pytest.raises(ValueError, match="carries no formula"):
            HomebrewBottles.formula("jq", "1.7")

    def test_a_bottle_without_layers_or_too_large_is_refused(self, monkeypatch) -> None:
        Brew.ghcr(monkeypatch, [])
        with pytest.raises(ValueError, match="no layer"):
            HomebrewBottles.formula("jq", "1.7")
        Brew.ghcr(monkeypatch, [{"size": 1 << 40, "digest": "sha256:" + "c" * 64}])
        with pytest.raises(ValueError, match="too large"):
            HomebrewBottles.formula("jq", "1.7")


class TestAFormulasSource:
    def test_a_formula_without_a_pinned_archive_has_none(self) -> None:
        assert HomebrewBottles.archive('url "https://x/y.tgz"\n') is None

    def test_a_formula_with_no_stable_source_is_unnamed(self) -> None:
        found = HomebrewBottles.source('class X < Formula\n  head "https://x"\nend\n', "x")
        assert isinstance(found, Unnamed) and "no stable source" in found.reason

    def test_a_git_source_with_a_tag_names_it(self) -> None:
        text = (
            'class X < Formula\n  url "https://github.com/a/b.git", tag: "v1.2", revision: "'
            + COMMIT
            + '"\nend\n'
        )
        found = HomebrewBottles.source(text, "x")
        assert isinstance(found, Upstream) and found.query == {"commit": COMMIT}


class TestTheHistory:
    PATH = "Formula/jq.rb"

    def history(self, monkeypatch, commits: list[object], files: dict[str, object]) -> None:
        Brew.github(
            monkeypatch,
            {f"{HomebrewHistory.COMMITS}?path={self.PATH}&per_page=100&page=1": commits},
        )
        Brew.serve(
            monkeypatch,
            {f"{HomebrewHistory.RAW}/{sha}/{self.PATH}": text for sha, text in files.items()},
        )

    def test_a_bad_digest_or_name_is_not_looked_up(self) -> None:
        assert HomebrewHistory.formula("jq", "1.7", "short") is None
        assert HomebrewHistory.formula("j q", "1.7", "") is None

    def test_a_revision_deleted_or_without_the_digest_is_passed_over(self, monkeypatch) -> None:
        other = "f" * 40
        commits = [
            {"sha": COMMIT, "commit": {"message": "jq: update 1.7 bottle."}},
            {"sha": other, "commit": {"message": "jq: update 1.7 bottle."}},
            {"sha": "nope", "commit": {"message": "jq 1.7"}},
        ]
        self.history(monkeypatch, commits, {other: b"no digest here"})
        assert HomebrewHistory.formula("jq", "1.7", DIGEST) is None

    def test_a_version_that_does_not_parse_builds_nothing(self) -> None:
        assert HomebrewHistory.builds("", "") is False

    def test_a_head_build_or_no_version_keeps_the_reason_given(self) -> None:
        otherwise = Unnamed("no bottle")
        assert HomebrewHistory.upstream(Brew.dep("jq", "HEAD-0123456"), otherwise) is otherwise
        assert HomebrewHistory.upstream(Brew.dep("jq", None), otherwise) is otherwise


class TestTheRegistryRequest:
    def test_ghcr_is_asked_with_the_token_and_without_following_redirects(
        self, monkeypatch
    ) -> None:
        sent: list[dict[str, str]] = []

        class Opener:
            def open(self, request, timeout: float = 0) -> io.BytesIO:
                sent.append(dict(request.header_items()))
                return io.BytesIO(b"{}")

        import urllib.request

        monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())
        assert HomebrewBottles._ghcr("/v2/x", "application/json", "t") == b"{}"
        assert HomebrewBottles._ghcr("/v2/x", "application/json", None) == b"{}"
        assert sent[0]["Authorization"] == "Bearer t" and "Authorization" not in sent[1]
