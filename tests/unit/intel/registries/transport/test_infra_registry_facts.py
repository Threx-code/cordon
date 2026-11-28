"""What the infrastructure registries answer for a Helm chart, a Bazel module and a vcpkg port, and how git's ref advertisement is
read: the names and versions that are refused before any request, an index that cannot be read, a registry that lists nothing,
and the digests each kind of entry gives. The vcpkg versions file and the tag list are the registries' real answers.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.registries.infra_registries import InfraRegistries
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import (
    PackageNotFound,
    RegistryError,
)

CAPTURES = Path(__file__).resolve().parents[3] / "cloud/fixes/git_captures"
ZLIB = json.loads((CAPTURES / "vcpkg-versions-z-zlib.json").read_text())
CHECKOUT_TAGS = (CAPTURES / "ls-remote-tags-actions-checkout.txt").read_text()


class Served:
    """The registry in place of the network: every method that reads answers from one URL-keyed table."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]
    ) -> None:
        self.answers = answers
        self.asked: list[str] = []
        for method in ("get", "json", "text", "oci"):
            monkeypatch.setattr(RegistryHttp, method, staticmethod(self.reader(method)))

    def reader(self, method: str):
        def read(url: str, *args: Any, **kwargs: Any) -> Any:
            self.asked.append(url)
            answer = self.answers.get(url, PackageNotFound(f"no {url}"))
            if isinstance(answer, Exception):
                raise answer
            if method == "get":
                return (
                    answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                )
            if method == "text":
                return answer if isinstance(answer, str) else answer.decode()
            return answer

        return read


def pkt(line: str) -> bytes:
    body = line.encode()
    return f"{len(body) + 4:04x}".encode() + body


class TestHelmChartNamesAndRepositories:
    @pytest.mark.parametrize("name", ["", "-x", "has space", "a" * 129, "a/b"])
    def test_a_chart_name_that_is_not_one_is_refused_before_any_request(
        self, name: str
    ) -> None:
        with pytest.raises(RegistryError, match=r"is not a chart name"):
            InfraRegistries.helm(name, None, "https://charts.example.org")

    @pytest.mark.parametrize("version", ["", "-1", "1 0", "1" * 65])
    def test_a_chart_version_that_is_not_one_is_refused(self, version: str) -> None:
        with pytest.raises(RegistryError, match=r"is not a chart version"):
            InfraRegistries.helm("nginx", version, "https://charts.example.org")

    @pytest.mark.parametrize(
        "source", [None, "", "@stable", "http://charts.example.org", "file:///charts"]
    )
    def test_a_chart_with_no_https_or_oci_repository_has_nothing_claimed_about_it(
        self, source: str | None
    ) -> None:
        facts = InfraRegistries.helm("nginx", "1.0.0", source)
        assert (facts.name, facts.version, facts.yanked, facts.digests) == (
            "nginx",
            "1.0.0",
            False,
            (),
        )

    def test_an_index_that_is_not_yaml_is_an_unreadable_index(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(monkeypatch, {"https://charts.example.org/index.yaml": "a: [unclosed"})
        with pytest.raises(
            RegistryError, match=r"an unreadable chart repository index"
        ):
            InfraRegistries.helm("nginx", "1.0.0", "https://charts.example.org/")

    def test_an_index_that_lists_no_such_chart_is_not_found(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(
            monkeypatch,
            {
                "https://charts.example.org/index.yaml": "entries:\n  other:\n    - version: 1.0.0\n"
            },
        )
        with pytest.raises(
            PackageNotFound, match=r"the repository lists no chart nginx"
        ):
            InfraRegistries.helm("nginx", "1.0.0", "https://charts.example.org")

    def test_a_listed_version_gives_its_digest_deprecation_and_the_latest_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        digest = "AB" * 32
        index = f"entries:\n  nginx:\n    - version: 1.0.0\n      digest: {digest}\n      deprecated: true\n    - version: 2.0.0\n"
        Served(monkeypatch, {"https://charts.example.org/index.yaml": index})
        facts = InfraRegistries.helm("nginx", "1.0.0", "https://charts.example.org")
        assert facts.digests == ("sha256:" + "ab" * 32,)
        assert facts.deprecated == "deprecated in its repository"
        assert facts.latest == "2.0.0" and facts.releases == 2 and not facts.yanked

    def test_a_version_the_index_does_not_list_is_withdrawn_with_the_reason_said(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(
            monkeypatch,
            {
                "https://charts.example.org/index.yaml": "entries:\n  nginx:\n    - version: 1.0.0\n      digest: short\n"
            },
        )
        facts = InfraRegistries.helm("nginx", "9.9.9", "https://charts.example.org")
        assert (
            facts.yanked
            and facts.yanked_reason == "not a version the repository's index lists"
        )
        assert facts.digests == () and facts.deprecated is None

    def test_a_digest_that_is_not_sha256_hex_is_not_a_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(
            monkeypatch,
            {
                "https://charts.example.org/index.yaml": "entries:\n  nginx:\n    - version: 1.0.0\n      digest: short\n"
            },
        )
        assert (
            InfraRegistries.helm("nginx", "1.0.0", "https://charts.example.org").digests
            == ()
        )


class TestHelmOnAnOciRegistry:
    @pytest.mark.parametrize(
        "source", ["oci://Bad_Host/charts", "oci://host.example/../x", "oci:///charts"]
    )
    def test_a_reference_that_is_not_a_registry_host_and_path_is_refused_before_any_request(
        self, source: str
    ) -> None:
        with pytest.raises(RegistryError, match=r"not an OCI registry reference"):
            InfraRegistries.helm("nginx", "1.0.0", source)

    def test_a_registry_with_no_tags_for_the_chart_has_no_chart(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(
            monkeypatch,
            {"https://registry.example.org/v2/charts/nginx/tags/list": {"tags": [7]}},
        )
        with pytest.raises(
            PackageNotFound, match=r"registry\.example\.org has no chart charts/nginx"
        ):
            InfraRegistries.helm("nginx", "1.0.0", "oci://registry.example.org/charts")

    def test_a_version_with_a_plus_is_the_tag_with_an_underscore_and_gives_the_chart_layers_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        layer = "sha256:" + "CD" * 32
        served = Served(
            monkeypatch,
            {
                "https://registry.example.org/v2/nginx/tags/list": {
                    "tags": ["1.0.0_build", "2.0.0"]
                },
                "https://registry.example.org/v2/nginx/manifests/1.0.0_build": {
                    "layers": [
                        {
                            "mediaType": "application/vnd.cncf.helm.config.v1+json",
                            "digest": "sha256:" + "00" * 32,
                        },
                        {
                            "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                            "digest": layer,
                        },
                        {"mediaType": "application/tar+gzip", "digest": "not a digest"},
                        {"mediaType": "application/tar+gzip", "digest": 5},
                    ]
                },
            },
        )
        facts = InfraRegistries.helm(
            "nginx", "1.0.0+build", "oci://registry.example.org"
        )
        assert facts.digests == ("sha256:" + "cd" * 32,)
        assert not facts.yanked and facts.releases == 2
        assert (
            "https://registry.example.org/v2/nginx/manifests/1.0.0_build"
            in served.asked
        )

    def test_a_tag_the_registry_does_not_hold_is_withdrawn(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(
            monkeypatch,
            {"https://registry.example.org/v2/nginx/tags/list": {"tags": ["2.0.0"]}},
        )
        facts = InfraRegistries.helm("nginx", "1.0.0", "oci://registry.example.org")
        assert (
            facts.yanked
            and facts.yanked_reason == "not a tag the registry holds"
            and facts.digests == ()
        )


class TestBazelModules:
    METADATA = "https://bcr.bazel.build/modules/rules_go/metadata.json"
    SOURCE = "https://bcr.bazel.build/modules/rules_go/0.50.0/source.json"

    @pytest.mark.parametrize("name", ["", "-x", "Upper", "a b", "x" * 129])
    def test_a_module_name_that_is_not_one_is_refused(self, name: str) -> None:
        with pytest.raises(RegistryError, match=r"is not a Bazel module name"):
            InfraRegistries.bazel(name, None)

    @pytest.mark.parametrize("version", ["", "a b", "x" * 65])
    def test_a_module_version_that_is_not_one_is_refused(self, version: str) -> None:
        with pytest.raises(RegistryError, match=r"is not a module version"):
            InfraRegistries.bazel("rules_go", version)

    def test_the_source_json_is_hashed_and_its_integrity_kept_beside_the_hash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = json.dumps(
            {"integrity": "sha256-AAAA", "url": "https://example.org/x"}
        ).encode()
        Served(
            monkeypatch,
            {
                self.METADATA: {
                    "versions": ["0.50.0"],
                    "repository": ["github:bazelbuild/rules_go"],
                },
                self.SOURCE: source,
            },
        )
        facts = InfraRegistries.bazel("rules_go", "0.50.0")
        assert facts.digests == (
            f"sha256:{hashlib.sha256(source).hexdigest()}",
            "sha256-AAAA",
        )
        assert facts.repository == "https://github.com/bazelbuild/rules_go"

    def test_a_source_json_that_is_not_json_still_gives_the_hash_of_its_bytes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(
            monkeypatch,
            {self.METADATA: {"versions": ["0.50.0"]}, self.SOURCE: b"not json"},
        )
        facts = InfraRegistries.bazel("rules_go", "0.50.0")
        assert facts.digests == (f"sha256:{hashlib.sha256(b'not json').hexdigest()}",)


class TestVcpkgPorts:
    URL = (
        "https://raw.githubusercontent.com/microsoft/vcpkg/master/versions/z-/zlib.json"
    )

    @pytest.mark.parametrize("name", ["", "-a", "a--b", "A", "a_b", "a" * 129])
    def test_a_port_name_that_is_not_one_is_refused(self, name: str) -> None:
        with pytest.raises(RegistryError, match=r"is not a vcpkg port name"):
            InfraRegistries.vcpkg(name, None)

    def test_a_listed_version_gives_its_git_tree_and_the_newest_is_the_first_listed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(monkeypatch, {self.URL: ZLIB})
        facts = InfraRegistries.vcpkg("zlib", "1.4")
        assert facts.digests == (
            "git-tree-sha1:318707972085eef7ea54f533c69040b05e3bf6b6",
        )
        assert (
            facts.latest == "1.4"
            and not facts.yanked
            and facts.releases
            == len(
                {
                    next(
                        v[k]
                        for k in (
                            "version",
                            "version-semver",
                            "version-date",
                            "version-string",
                        )
                        if k in v
                    )
                    for v in ZLIB["versions"]
                }
            )
        )

    def test_a_version_the_registry_does_not_hold_is_withdrawn(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Served(monkeypatch, {self.URL: ZLIB})
        facts = InfraRegistries.vcpkg("zlib", "9.9.9")
        assert (
            facts.yanked
            and facts.yanked_reason == "not a version the vcpkg registry holds"
            and facts.digests == ()
        )

    def test_a_version_may_be_named_under_any_of_the_four_keys_and_a_bad_tree_is_no_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        versions = [
            {"version-semver": "1.0.0", "git-tree": "A" * 40},
            {"version-date": "2026-01-01", "git-tree": "not a tree"},
            {"version-string": "abc", "git-tree": 5},
            {"port-version": 1},
        ]
        Served(monkeypatch, {self.URL: {"versions": versions}})
        assert InfraRegistries.vcpkg("zlib", "1.0.0").digests == (
            "git-tree-sha1:" + "a" * 40,
        )
        assert InfraRegistries.vcpkg("zlib", "2026-01-01").digests == ()
        assert InfraRegistries.vcpkg("zlib", "abc").digests == ()
        assert InfraRegistries.vcpkg("zlib", None).latest == "1.0.0"


class TestGitRefAdvertisement:
    def test_each_release_tag_names_its_commit_and_an_annotated_tag_names_the_commit_it_peels_to(
        self,
    ) -> None:
        advertisement = (
            b"".join(
                pkt(line.replace("\t", " ") + "\n")
                for line in CHECKOUT_TAGS.splitlines()
            )
            + b"0000"
        )
        tags = InfraRegistries.tags(advertisement)
        assert tags["v1.2.0"] == "50fbc622fc4ef5163becd7fab6573eac35f8462e"
        assert tags["v1.0.0"] == "af513c7a016048ae468971c52ed77d9562c7c819"
        assert all(not name.endswith("^{}") for name in tags)

    def test_a_service_line_a_branch_and_a_line_with_no_commit_are_not_tags(
        self,
    ) -> None:
        sha = "ab" * 20
        advertisement = (
            pkt("# service=git-upload-pack\n")
            + b"0000"
            + pkt(f"{sha} HEAD\0multi_ack thin-pack\n")
            + pkt(f"{sha} refs/heads/main\n")
            + pkt(f"{'zz' * 20} refs/tags/bad\n")
            + pkt(f"{sha} refs/tags/v1\n")
            + b"0000"
        )
        assert InfraRegistries.tags(advertisement) == {"v1": sha}

    def test_the_first_line_for_a_tag_wins_until_the_peeled_one_replaces_it(
        self,
    ) -> None:
        a, b = "aa" * 20, "bb" * 20
        advertisement = (
            pkt(f"{a} refs/tags/v1\n")
            + pkt(f"{b} refs/tags/v1\n")
            + pkt(f"{b} refs/tags/v1^{{}}\n")
        )
        assert InfraRegistries.tags(advertisement) == {"v1": b}
        assert InfraRegistries.tags(
            pkt(f"{a} refs/tags/v1\n") + pkt(f"{b} refs/tags/v1\n")
        ) == {"v1": a}

    @pytest.mark.parametrize(
        "advertisement", [b"zzzz", b"0003x", b"0010short", b"ffffabc"]
    )
    def test_a_length_that_is_not_hex_too_small_or_past_the_end_is_an_unreadable_advertisement(
        self, advertisement: bytes
    ) -> None:
        with pytest.raises(RegistryError, match=r"an unreadable ref advertisement"):
            InfraRegistries.tags(advertisement)
