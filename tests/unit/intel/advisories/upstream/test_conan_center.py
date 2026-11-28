"""How a Conan package's source is found in conan-center-index: every URL under a version's source however it
is keyed, a source cloned at a commit, the one repository its forge URLs agree on, the index read across recipe
folders (a missing recipe file costing only the homepage, not the index), and a version Conan Center no longer
serves found in the current recipe or inferred from its one repository."""

from __future__ import annotations

import pytest

from cordon_scanner.intel.advisories.upstream.base import Unnamed, Upstream
from cordon_scanner.intel.advisories.upstream.conan import ConanCenter
from cordon_scanner.intel.advisories.upstream.fetch import Fetch
from cordon_scanner.intel.advisories.upstream.inference import TagInference
from cordon_scanner.intel.registries.registry_request import PackageNotFound

COMMIT = "0123456789abcdef0123456789abcdef01234567"
BASE = f"{ConanCenter.INDEX}/zlib"
TAR = "https://github.com/madler/zlib/archive/refs/tags/v{}.tar.gz"


class Index:
    """Helpers for test_conan_center.py: conan-center-index served from a dict."""

    @staticmethod
    def serve(monkeypatch: pytest.MonkeyPatch, pages: dict[str, str]) -> list[str]:
        asked: list[str] = []

        def get(url: str, limit: int = 0) -> bytes:
            asked.append(url)
            if url not in pages:
                raise PackageNotFound(url)
            return pages[url].encode()

        monkeypatch.setattr(Fetch, "get", staticmethod(get))
        monkeypatch.setattr(ConanCenter, "_index", {})
        monkeypatch.setattr(ConanCenter, "_homepages", {})
        monkeypatch.setattr(TagInference, "refs", staticmethod(lambda repository: {}))
        return asked

    @staticmethod
    def recipe(versions: dict[str, str]) -> dict[str, str]:
        sources = "\n".join(
            f'  "{v}":\n    url: "{u}"\n    sha256: "{"a" * 64}"' for v, u in versions.items()
        )
        return {
            f"{BASE}/config.yml": 'versions:\n  "1.3":\n    folder: all\n  "1.2":\n    folder: all\n',
            f"{BASE}/all/conandata.yml": f"sources:\n{sources}\n",
        }


class TestASourcesUrls:
    def test_every_url_is_found_however_it_is_keyed(self) -> None:
        source = {
            "Linux": {"armv8": {"url": ["https://a/x.tgz", 1], "sha256": "s"}},
            "Windows": [{"url": "https://b/y.zip"}],
        }
        urls, archive = ConanCenter.leaves(source)
        assert set(urls) == {"https://a/x.tgz", "https://b/y.zip"}
        assert archive is not None and archive.digest == "sha256:s"

    def test_a_source_cloned_at_a_commit_is_that_commit(self) -> None:
        found = ConanCenter.committed({"url": "https://git.example/x.git", "commit": COMMIT}, "x")
        assert isinstance(found, Upstream) and found.query == {"commit": COMMIT}
        assert ConanCenter.committed({"commit": "short"}, "x") is None
        assert ConanCenter.committed("not a mapping", "x") is None

    def test_forge_urls_that_disagree_name_none(self) -> None:
        found = ConanCenter.exact(
            [TAR.format("1.3"), "https://github.com/other/zlib/archive/refs/tags/v1.3.tar.gz"], "x"
        )
        assert isinstance(found, Unnamed) and "different repositories" in found.reason


class TestTheIndex:
    def test_a_missing_recipe_file_costs_only_the_homepage(self, monkeypatch) -> None:
        Index.serve(monkeypatch, Index.recipe({"1.3": TAR.format("1.3")}))
        assert ConanCenter.index("zlib") == {"1.3": {"url": TAR.format("1.3"), "sha256": "a" * 64}}
        assert "zlib" not in ConanCenter._homepages

    def test_the_homepage_is_kept_and_the_index_read_once(self, monkeypatch) -> None:
        pages = Index.recipe({"1.3": TAR.format("1.3")})
        pages[f"{BASE}/all/conanfile.py"] = 'class Zlib:\n    homepage = "https://zlib.net"\n'
        asked = Index.serve(monkeypatch, pages)
        ConanCenter.index("zlib")
        ConanCenter.index("zlib")
        assert ConanCenter._homepages["zlib"] == "https://zlib.net"
        assert len([u for u in asked if u.endswith("config.yml")]) == 1

    def test_an_index_that_cannot_be_read_is_none(self, monkeypatch) -> None:
        Index.serve(monkeypatch, {})
        assert ConanCenter.index("zlib") is None
        found = ConanCenter.removed("zlib", "1.0")
        assert isinstance(found, Unnamed) and "could not be read" in found.reason


class TestARemovedVersion:
    def test_a_version_the_current_recipe_still_lists_is_read_from_it(self, monkeypatch) -> None:
        pages = Index.recipe({"1.2": TAR.format("1.2"), "1.3": TAR.format("1.3")})
        pages[f"{BASE}/all/conanfile.py"] = 'homepage = "https://zlib.net"\n'
        Index.serve(monkeypatch, pages)
        found = ConanCenter.removed("zlib", "1.2")
        assert isinstance(found, Upstream) and found.query["version"] == "v1.2"

    def test_a_version_gone_from_a_recipe_with_one_repository_is_inferred_there(
        self, monkeypatch
    ) -> None:
        Index.serve(monkeypatch, Index.recipe({"1.3": TAR.format("1.3")}))
        found = ConanCenter.removed("zlib", "1.0")
        assert isinstance(found, Unnamed) and "https://github.com/madler/zlib" in found.homes

    def test_a_version_gone_from_a_recipe_naming_no_repository_is_unnamed(
        self, monkeypatch
    ) -> None:
        Index.serve(monkeypatch, Index.recipe({"1.3": "https://zlib.net/zlib-1.3.tar.gz"}))
        found = ConanCenter.removed("zlib", "1.0")
        assert isinstance(found, Unnamed) and "no repository" in found.reason

    def test_the_homepage_is_added_to_what_an_unnamed_answer_offers(self, monkeypatch) -> None:
        pages = Index.recipe({"1.3": "https://zlib.net/zlib-1.3.tar.gz"})
        pages[f"{BASE}/all/conanfile.py"] = 'homepage = "https://zlib.net"\n'
        Index.serve(monkeypatch, pages)
        found = ConanCenter.removed("zlib", "1.0")
        assert isinstance(found, Unnamed) and "https://zlib.net" in found.homes


class TestOneRepository:
    def test_forge_urls_that_agree_name_their_tag(self) -> None:
        found = ConanCenter.exact([TAR.format("1.3"), TAR.format("1.3")], "x")
        assert isinstance(found, Upstream) and found.query["version"] == "v1.3"

    def test_an_unreadable_index_names_no_repositories(self, monkeypatch) -> None:
        Index.serve(monkeypatch, {})
        assert ConanCenter.repositories("zlib") is None
