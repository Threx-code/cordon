"""Where a CocoaPods pod's source is found beyond its trunk record: a binary pod published from a sibling pod's
repository (its podspec at a release tag naming the very download trunk gives), and a podspec inside an npm
package (the registry's tarball, checked against its SHA-512, declaring the locked version). Anything that does
not match exactly names no source."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile

import pytest

from cordon_scanner.foundation.results import Dependency
from cordon_scanner.intel.advisories.upstream import cocoapods
from cordon_scanner.intel.advisories.upstream.base import Unnamed, Upstream
from cordon_scanner.intel.advisories.upstream.cocoapods import (
    HERMES_PIN,
    NpmPodspec,
    PodSiblings,
)
from cordon_scanner.intel.advisories.upstream.fetch import Fetch
from cordon_scanner.intel.registries.package_registries import PackageRegistries
from cordon_scanner.intel.registries.registry_request import PackageNotFound, RegistryError

REPO = "https://github.com/firebase/firebase-ios-sdk"
RAW = "https://raw.githubusercontent.com/firebase/firebase-ios-sdk"
DOWNLOAD = "https://dl.google.com/firebase/ios/analytics/x/FirebaseAnalytics-10.6.0.tar.gz"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
TARBALL = "https://registry.npmjs.org/react-native/-/react-native-0.76.2.tgz"


class Pods:
    """Helpers for test_cocoapods_sources.py: the network served from dicts, and packages built in memory."""

    @staticmethod
    def serve(monkeypatch: pytest.MonkeyPatch, pages: dict[str, object]) -> list[str]:
        asked: list[str] = []

        def get(url: str, limit: int = 0) -> bytes:
            asked.append(url)
            if url not in pages:
                raise PackageNotFound(url)
            page = pages[url]
            return page if isinstance(page, bytes) else json.dumps(page).encode()

        monkeypatch.setattr(Fetch, "get", staticmethod(get))
        monkeypatch.setattr(NpmPodspec, "_packages", {})
        return asked

    @staticmethod
    def trunk(monkeypatch: pytest.MonkeyPatch, spec: object) -> None:
        monkeypatch.setattr(
            PackageRegistries, "cocoapods_shard", staticmethod(lambda name: ("a", "b", "c"))
        )
        monkeypatch.setattr(
            PackageRegistries, "cocoapods_spec", staticmethod(lambda url: json.dumps(spec))
        )

    @staticmethod
    def dep(name: str, version: str | None = "10.6.0") -> Dependency:
        return Dependency(
            purl=f"pkg:cocoapods/{name}@{version}",
            ecosystem="cocoapods",
            name=name,
            version=version,
            direct=True,
        )

    @staticmethod
    def podspec(version: str = "10.6.0", http: str = DOWNLOAD) -> bytes:
        return (
            f"Pod::Spec.new do |s|\n  s.version = '{version}'\n"
            f"  s.source = {{ :http => '{http}' }}\nend\n"
        ).encode()

    @staticmethod
    def tarball(files: dict[str, str]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, text in files.items():
                body = text.encode()
                info = tarfile.TarInfo(f"package/{path}")
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
            archive.addfile(tarfile.TarInfo("package/sub"), None)
        return buffer.getvalue()

    @staticmethod
    def npm(
        monkeypatch: pytest.MonkeyPatch, version: str, files: dict[str, str], *, sha: bytes = b""
    ) -> None:
        body = Pods.tarball(files)
        digest = base64.b64encode(sha or hashlib.sha512(body).digest()).decode()
        Pods.serve(
            monkeypatch,
            {
                f"{NpmPodspec.REGISTRY}/react-native/{version}": {
                    "dist": {"tarball": TARBALL, "integrity": f"sha512-{digest}"}
                }
            },
        )
        monkeypatch.setattr(NpmPodspec, "download", staticmethod(lambda url: body))


class TestASiblingsRelease:
    def test_a_binary_pod_is_found_at_its_siblings_release_tag(self, monkeypatch) -> None:
        Pods.serve(
            monkeypatch, {f"{RAW}/CocoaPods-10.6.0/FirebaseAnalytics.podspec": Pods.podspec()}
        )
        Pods.trunk(monkeypatch, {"source": {"http": DOWNLOAD}})
        core = Upstream(
            {"package": {"name": REPO, "ecosystem": "GIT"}, "version": "CocoaPods-10.6.0"}, "x"
        )
        binary = Unnamed("its source is downloaded from dl.google.com")
        found = PodSiblings.resolve(
            [Pods.dep("FirebaseCore"), Pods.dep("FirebaseAnalytics")], [core, binary]
        )
        assert isinstance(found[1], Upstream) and found[1].query["version"] == "CocoaPods-10.6.0"

    def test_a_failed_lookup_leaves_the_pod_unnamed(self, monkeypatch) -> None:
        def broken(dependency, tags):
            raise RegistryError("HTTP 500 from cdn.cocoapods.org")

        monkeypatch.setattr(PodSiblings, "find", staticmethod(broken))
        core = Upstream({"package": {"name": REPO, "ecosystem": "GIT"}, "version": "v1"}, "x")
        binary = Unnamed("a prebuilt binary")
        found = PodSiblings.resolve([Pods.dep("Core"), Pods.dep("Bin")], [core, binary])
        assert found[1] is binary

    def test_an_unsafe_name_is_not_looked_up(self) -> None:
        assert PodSiblings.find(Pods.dep("a b"), {REPO: {"10.6.0"}}) is None

    def test_no_tag_naming_the_version_is_no_candidate(self) -> None:
        assert PodSiblings.find(Pods.dep("FirebaseAnalytics"), {REPO: {"v9.0.0"}}) is None

    def test_trunk_without_a_download_is_no_match(self, monkeypatch) -> None:
        Pods.trunk(monkeypatch, {"source": {"git": REPO}})
        assert PodSiblings.find(Pods.dep("FirebaseAnalytics"), {REPO: {"10.6.0"}}) is None

    def test_a_tag_without_the_podspec_is_skipped(self, monkeypatch) -> None:
        Pods.serve(monkeypatch, {})
        Pods.trunk(monkeypatch, {"source": {"http": DOWNLOAD}})
        assert PodSiblings.find(Pods.dep("FirebaseAnalytics"), {REPO: {"10.6.0"}}) is None

    def test_a_podspec_naming_another_download_is_no_match(self, monkeypatch) -> None:
        Pods.serve(
            monkeypatch,
            {
                f"{RAW}/10.6.0/FirebaseAnalytics.podspec": Pods.podspec(
                    http="https://example.com/x.zip"
                )
            },
        )
        Pods.trunk(monkeypatch, {"source": {"http": DOWNLOAD}})
        assert PodSiblings.find(Pods.dep("FirebaseAnalytics"), {REPO: {"10.6.0"}}) is None

    def test_a_podspec_without_a_download_source_names_none(self) -> None:
        assert PodSiblings.http("s.version = '1'", "1") is None
        assert PodSiblings.http("s.source = { :git => 'https://x' }", "1") is None


class TestTheNpmTarball:
    def test_only_https_is_downloaded(self) -> None:
        with pytest.raises(ValueError, match="https"):
            NpmPodspec.download("http://registry.npmjs.org/x.tgz")

    def test_a_tarball_over_the_ceiling_is_refused(self, monkeypatch) -> None:
        monkeypatch.setattr(
            cocoapods.Download, "read", staticmethod(lambda response, limit: b"x" * limit)
        )
        monkeypatch.setattr(NpmPodspec, "MAX_TARBALL", 4)

        class Response(io.BytesIO):
            pass

        import urllib.request

        monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout=0: Response(b""))
        with pytest.raises(ValueError, match="too large"):
            NpmPodspec.download(TARBALL)

    def test_a_tarball_is_served_as_its_bytes(self, monkeypatch) -> None:
        import urllib.request

        monkeypatch.setattr(
            urllib.request, "urlopen", lambda request, timeout=0: io.BytesIO(b"tgz")
        )
        assert NpmPodspec.download(TARBALL) == b"tgz"

    def test_the_podspecs_and_ruby_of_a_matching_tarball_are_read_once(self, monkeypatch) -> None:
        Pods.npm(monkeypatch, "0.76.2", {"x.podspec": "spec", "a.rb": "ruby", "README.md": "no"})
        files = NpmPodspec.package("react-native", "0.76.2")
        assert files == {"x.podspec": "spec", "a.rb": "ruby"}
        assert NpmPodspec.package("react-native", "0.76.2") is files

    def test_a_tarball_that_fails_its_digest_is_not_read(self, monkeypatch) -> None:
        Pods.npm(monkeypatch, "0.76.2", {"x.podspec": "spec"}, sha=b"\x00" * 64)
        assert NpmPodspec.package("react-native", "0.76.2") is None


class TestAPodspecInsideAPackage:
    SPEC = "third-party-podspecs/glog.podspec"

    def answer(self, monkeypatch, files: dict[str, str], locked: str = "0.3.5", inside: str = SPEC):
        Pods.npm(monkeypatch, "0.76.2", files)
        return NpmPodspec.read("react-native", inside, ["0.76.2"], locked, "the podspec")

    def test_a_podspec_declaring_the_locked_version_names_its_tag(self, monkeypatch) -> None:
        spec = "s.version = '0.3.5'\ns.source = { :git => 'https://github.com/google/glog.git', :tag => 'v0.3.5' }\n"
        found = self.answer(monkeypatch, {self.SPEC: spec})
        assert isinstance(found, Upstream) and found.query["version"] == "v0.3.5"

    def test_a_version_built_from_a_variable_and_a_suffix_is_read(self, monkeypatch) -> None:
        spec = (
            "folly_release_version = '2024.01.01.00'\n"
            "s.version = folly_release_version + '-v2'\n"
            "s.source = { :git => 'https://github.com/facebook/folly.git', :tag => \"v#{s.version}\" }\n"
        )
        found = self.answer(monkeypatch, {self.SPEC: spec}, locked="2024.01.01.00-v2")
        assert isinstance(found, Upstream) and found.query["version"] == "v2024.01.01.00-v2"

    def test_a_version_from_a_variable_or_the_package_is_read(self) -> None:
        assert NpmPodspec.declared("s.version = v\n", "1", {"v": "2"}) == "2"
        assert NpmPodspec.declared("s.version = package['version']\n", "1", {}) == "1"
        assert NpmPodspec.declared("nothing here", "1", {}) is None

    def test_a_podspec_at_another_version_is_skipped(self, monkeypatch) -> None:
        found = self.answer(monkeypatch, {self.SPEC: "s.version = '9.9.9'\n"})
        assert isinstance(found, Unnamed) and "holds" in found.reason

    def test_a_package_without_the_podspec_names_nothing(self, monkeypatch) -> None:
        found = self.answer(monkeypatch, {"other.podspec": "s.version = '0.3.5'\n"})
        assert isinstance(found, Unnamed)

    def test_a_release_the_registry_lacks_is_skipped(self, monkeypatch) -> None:
        Pods.serve(monkeypatch, {})
        found = NpmPodspec.read("react-native", self.SPEC, ["0.76.2"], "0.3.5", "x")
        assert isinstance(found, Unnamed)

    def test_releases_naming_different_sources_name_none(self, monkeypatch) -> None:
        answers = [
            Upstream({"commit": COMMIT}, "a"),
            Upstream({"commit": "f" * 40}, "b"),
        ]
        monkeypatch.setattr(NpmPodspec, "_answers", staticmethod(lambda *a: answers))
        found = NpmPodspec.read("react-native", self.SPEC, ["1", "2"], "1", "x")
        assert isinstance(found, Unnamed) and "different sources" in found.reason

    def test_releases_naming_no_source_give_their_reason(self, monkeypatch) -> None:
        answers = [Upstream({"commit": COMMIT}, "a"), Unnamed("computed")]
        monkeypatch.setattr(NpmPodspec, "_answers", staticmethod(lambda *a: answers))
        found = NpmPodspec.read("react-native", self.SPEC, ["1", "2"], "1", "x")
        assert isinstance(found, Unnamed) and found.reason == "computed"

    def test_hermes_at_the_packages_own_version_is_its_pinned_tag(self, monkeypatch) -> None:
        files = {
            HERMES_PIN: f"hermes-2024-11-12-RNv0.76.2-{COMMIT}\n",
            "sdks/hermes-engine/hermes-engine.podspec": "",
        }
        found = self.answer(
            monkeypatch, files, locked="0.76.2", inside="sdks/hermes-engine/hermes-engine.podspec"
        )
        assert isinstance(found, Upstream) and found.query == {"commit": COMMIT}


class TestAPodspecSource:
    def test_a_source_named_by_an_unknown_variable_is_unnamed(self) -> None:
        found = NpmPodspec.source("s.source = { :git => glog_url, :tag => 'v1' }", "1", {}, "x")
        assert isinstance(found, Unnamed) and "computed elsewhere" in found.reason

    def test_a_source_left_interpolated_is_unnamed(self) -> None:
        found = NpmPodspec.source(
            "s.source = { :git => 'https://github.com/a/b', :tag => \"#{other}\" }", "1", {}, "x"
        )
        assert isinstance(found, Unnamed) and "computed elsewhere" in found.reason

    def test_a_download_names_its_repository_or_keeps_the_homepage(self) -> None:
        text = "s.homepage = 'https://example.org'\ns.source = { :http => 'https://example.org/x-1.zip' }"
        found = NpmPodspec.source(text, "1", {}, "x")
        assert isinstance(found, Unnamed) and found.homes == (
            "https://example.org/x-1.zip",
            "https://example.org",
        )
        archive = "s.source = { :http => 'https://github.com/a/b/archive/refs/tags/v1.tar.gz' }"
        named = NpmPodspec.source(archive, "1", {}, "x")
        assert isinstance(named, Upstream)

    def test_a_source_with_no_ref_or_download_is_unnamed(self) -> None:
        found = NpmPodspec.source("s.source = { :git => 'https://github.com/a/b' }", "1", {}, "x")
        assert isinstance(found, Unnamed) and "no git tag" in found.reason


class TestValuesFromThePackagesRuby:
    def test_a_config_hash_and_a_package_version_resolve_the_source(self, monkeypatch) -> None:
        helpers = "@@glog_config = { :git => 'https://github.com/google/glog.git', tag: 'v0.3.5' }"
        spec = (
            "glog_config = get_glog_config()\n"
            "glog_url = glog_config[:git]\n"
            "rn_version = package['version']\n"
            "s.version = '0.3.5'\n"
            "s.source = { :git => glog_url, :tag => 'v0.3.5' }\n"
        )
        Pods.npm(monkeypatch, "0.76.2", {"scripts/helpers.rb": helpers, "glog.podspec": spec})
        found = NpmPodspec.read("react-native", "glog.podspec", ["0.76.2"], "0.3.5", "x")
        assert isinstance(found, Upstream) and found.query["version"] == "v0.3.5"
        assert NpmPodspec.variables(spec, {}, "0.76.2")["rn_version"] == "0.76.2"

    def test_a_podspec_without_a_source_hash_is_computed(self) -> None:
        found = NpmPodspec.source("s.source = source_for(s)", "1", {}, "x")
        assert isinstance(found, Unnamed) and "computed" in found.reason

    def test_the_packages_own_code_is_named_as_the_package(self, monkeypatch) -> None:
        spec = "s.version = '0.76.2'\ns.source = compute_source()\n"
        Pods.npm(monkeypatch, "0.76.2", {"React-Core-prebuilt.podspec": spec})
        found = NpmPodspec.read(
            "react-native", "React-Core-prebuilt.podspec", ["0.76.2"], "0.76.2", "x"
        )
        assert isinstance(found, Upstream) and found.query["package"]["ecosystem"] == "npm"

    def test_hermes_named_in_version_properties_is_inferred_from_its_tag(self, monkeypatch) -> None:
        inside = "sdks/hermes-engine/hermes-engine.podspec"
        files = {
            "sdks/hermes-engine/version.properties": "HERMES_VERSION_NAME=0.14.0\n",
            inside: "",
        }
        Pods.npm(monkeypatch, "0.83.0", files)
        asked: list[str] = []
        monkeypatch.setattr(
            cocoapods.TagInference,
            "infer",
            staticmethod(
                lambda repo, version, names, how: asked.append(version) or Unnamed("no tag")
            ),
        )
        NpmPodspec.read("react-native", inside, ["0.83.0"], "0.14.0", "x")
        assert asked == ["0.14.0"]

    def test_a_release_whose_tarball_is_gone_is_skipped(self, monkeypatch) -> None:
        def gone(package, version):
            raise PackageNotFound(version)

        monkeypatch.setattr(NpmPodspec, "package", staticmethod(gone))
        found = NpmPodspec.read("react-native", "x.podspec", ["0.76.2"], "1.0", "x")
        assert isinstance(found, Unnamed)

    def test_pods_with_no_named_sibling_repository_are_left_as_they_are(self) -> None:
        answers = [Unnamed("its source is downloaded from x")]
        assert PodSiblings.resolve([Pods.dep("Bin")], answers) == answers

    def test_a_release_whose_tarball_fails_its_digest_is_skipped(self, monkeypatch) -> None:
        Pods.npm(monkeypatch, "0.76.2", {"x.podspec": "s.version = '1.0'\n"}, sha=b"\x00" * 64)
        found = NpmPodspec.read("react-native", "x.podspec", ["0.76.2"], "1.0", "x")
        assert isinstance(found, Unnamed) and "holds" in found.reason
