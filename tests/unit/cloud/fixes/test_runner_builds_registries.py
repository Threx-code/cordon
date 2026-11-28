"""The Runner's builders for composer, gomod, hex and pub, against the public registries' own captured answers served as if
a private registry gave them (these four registries' protocols are the same for a private one): the values built are the
ones the platform's shared fixtures carry. Two things are derived from the captures, and said so: pub's archive addresses
are rewritten to the private host (the check is that an archive is on the registry itself), and the go.mod file of
github.com/pkg/errors v0.9.1 is the one-line file the proxy synthesises for a module without one (the captured checksum
database line proves it: its hash is the hash of exactly these bytes)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_runner_builds import BASE, HOST, FakeRegistry
from test_runner_builds import Kit as Runs

from cordon_scanner.cloud import runner
from support import ROOT

FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
CAPTURED = FIXES / "fix_captures"


class Kit:
    @staticmethod
    def shared(ecosystem: str) -> dict[str, Any]:
        return json.loads((FIXES / "payloads" / f"{ecosystem}.json").read_text(encoding="utf-8"))

    @staticmethod
    def built(
        tmp_path: Path, ecosystem: str, name: str, current: str, target: str
    ) -> dict[str, Any]:
        out = runner.CloudRunner.execute_build(
            Runs.job("payload", ecosystem, name, current, target), Runs.config(tmp_path)
        )
        assert out["status"] == "succeeded", out
        return out["built"]["payload"]


class TestComposerGomodHexAndPub:
    def test_composer_reads_the_p2_metadata_and_builds_the_shared_values(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected = Kit.shared("composer")
        FakeRegistry(
            monkeypatch,
            {"/p2/monolog/monolog.json": (CAPTURED / "composer-monolog-p2.json").read_bytes()},
        )
        versions = runner.CloudRunner.execute_build(
            Runs.job("versions", "composer", expected["name"], expected["from_version"]),
            Runs.config(tmp_path),
        )
        assert {expected["from_version"], expected["to_version"]} <= set(
            versions["built"]["versions"]
        )
        assert (
            Kit.built(
                tmp_path,
                "composer",
                expected["name"],
                expected["from_version"],
                expected["to_version"],
            )
            == expected["payload"]
        )

    def test_hex_reads_the_signed_protobuf_registry_and_builds_the_shared_values(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected = Kit.shared("hex")
        FakeRegistry(
            monkeypatch, {"/packages/jason": (CAPTURED / "hex-jason-package.bin").read_bytes()}
        )
        assert (
            Kit.built(
                tmp_path, "hex", expected["name"], expected["from_version"], expected["to_version"]
            )
            == expected["payload"]
        )

    def test_pub_reads_the_package_document_and_builds_the_shared_values(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected = Kit.shared("pub")
        text = (
            (CAPTURED / "pub-path-listing.json")
            .read_text(encoding="utf-8")
            .replace("pub.dev", HOST)
        )
        FakeRegistry(monkeypatch, {"/api/packages/path": text.encode()})
        assert (
            Kit.built(
                tmp_path, "pub", expected["name"], expected["from_version"], expected["to_version"]
            )
            == expected["payload"]
        )

    def test_pub_leaves_out_a_version_whose_archive_is_not_on_the_registry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch, {"/api/packages/path": (CAPTURED / "pub-path-listing.json").read_bytes()}
        )
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "pub", "path", "1.8.3"), Runs.config(tmp_path)
        )
        assert out["status"] == "succeeded" and out["built"]["versions"] == []

    def test_gomod_computes_both_go_sum_hashes_from_the_archive_and_the_mod_file_it_is_served(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected = Kit.shared("gomod")
        module = "github.com/pkg/errors"
        FakeRegistry(
            monkeypatch,
            {
                f"/{module}/@v/list": (CAPTURED / "gomod-pkg-errors-list.txt").read_bytes(),
                f"/{module}/@v/v0.9.1.zip": (CAPTURED / "gomod-pkg-errors-v0.9.1.zip").read_bytes(),
                f"/{module}/@v/v0.9.1.mod": b"module github.com/pkg/errors\n",
            },
        )
        assert Kit.built(tmp_path, "gomod", module, "v0.9.0", "v0.9.1") == expected["payload"]

    def test_gomod_spells_a_capital_in_the_path_as_the_proxy_does(self) -> None:
        from cordon_scanner.cloud.fix_builders.gomod import GomodBuilder

        assert GomodBuilder.escape("github.com/Azure/go-x") == "github.com/!azure/go-x"

    def test_a_module_archive_that_is_not_a_zip_is_refused_not_hashed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch,
            {
                "/a.b/c/@v/list": b"v1.0.0\n",
                "/a.b/c/@v/v1.0.0.zip": b"nope",
                "/a.b/c/@v/v1.0.0.mod": b"module a.b/c\n",
            },
        )
        out = runner.CloudRunner.execute_build(
            Runs.job("payload", "gomod", "a.b/c", "v0.9.0", "v1.0.0"), Runs.config(tmp_path)
        )
        assert out["status"] == "refused" and "not a zip" in out["error"]

    @pytest.mark.parametrize(
        ("ecosystem", "name"),
        [("composer", "NotAVendor"), ("gomod", "a b"), ("hex", "Bad-Name"), ("pub", "../x")],
    )
    def test_a_name_that_is_not_the_ecosystems_is_refused_before_the_registry_is_asked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ecosystem: str, name: str
    ) -> None:
        registry = FakeRegistry(monkeypatch, {})
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", ecosystem, name, "1.0.0"), Runs.config(tmp_path)
        )
        assert out["status"] == "refused" and registry.asked == []


class TestAComposerDistAddressOnTheRunnersOwnRegistry:
    def options(self, dist: str) -> dict[str, Any]:
        expected = Kit.shared("composer")
        return {
            "ecosystem": "composer",
            "name": expected["name"],
            "from_version": expected["from_version"],
            "to_version": expected["to_version"],
            "branch": "cordon/fix-monolog-2.9.1",
            "commit_message": "Bump monolog/monolog",
            "payload": {**expected["payload"], "dist_url": dist},
        }

    def test_an_address_on_a_configured_registry_is_written_and_any_other_host_is_still_refused(
        self,
    ) -> None:
        from cordon_scanner.cloud.fixer import FixRefused, FixSpec

        ours = f"https://{HOST}/dist/monolog.zip"
        assert (
            FixSpec.from_options(self.options(ours), private_hosts=frozenset({HOST})).payload[
                "dist_url"
            ]
            == ours
        )
        with pytest.raises(FixRefused, match="dist address"):
            FixSpec.from_options(self.options(ours))
        with pytest.raises(FixRefused, match="dist address"):
            FixSpec.from_options(
                self.options("https://elsewhere.example/a.zip"), private_hosts=frozenset({HOST})
            )


class TestHackageAndAnsible:
    def test_hackage_lists_the_normal_versions_and_leaves_out_the_deprecated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listed = json.loads((CAPTURED / "hackage-random-versions.json").read_text(encoding="utf-8"))
        FakeRegistry(
            monkeypatch,
            {"/package/random.json": (CAPTURED / "hackage-random-versions.json").read_bytes()},
        )
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "hackage", "random", "1.2.0"), Runs.config(tmp_path)
        )
        assert set(out["built"]["versions"]) == {
            v for v, status in listed.items() if status == "normal"
        }
        assert "1.0.1.3" not in out["built"]["versions"] and listed["1.0.1.3"] == "deprecated"
        assert (
            Kit.built(tmp_path, "hackage", "random", "1.2.0", "1.2.1")
            == Kit.shared("hackage")["payload"]
            == {}
        )

    def galaxy(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        index = (
            "/api/v3/plugin/ansible/content/published/collections/index/community/general/versions/"
        )
        registry = FakeRegistry(monkeypatch, {})
        origin = f"https://{HOST}"
        registry.answers[f"{origin}{index}?limit=100"] = (
            CAPTURED / "galaxy-community-general-versions.json"
        ).read_bytes()
        registry.answers[f"{origin}{index}?limit=5&offset=5"] = (
            CAPTURED / "galaxy-page2.json"
        ).read_bytes()
        registry.answers[f"{origin}{index}?limit=5&offset=10"] = (
            CAPTURED / "galaxy-last.json"
        ).read_bytes()
        return registry

    def test_ansible_follows_the_listings_next_links_on_the_server_and_builds_the_empty_payload(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.galaxy(monkeypatch)
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "ansible", "community.general", "14.0.0"), Runs.config(tmp_path)
        )
        assert out["status"] == "succeeded" and len(out["built"]["versions"]) >= 10
        assert (
            Kit.built(tmp_path, "ansible", "community.general", "14.0.0", "14.0.1")
            == Kit.shared("ansible")["payload"]
            == {}
        )

    def test_a_next_link_to_another_collection_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = self.galaxy(monkeypatch)
        first = f"https://{HOST}/api/v3/plugin/ansible/content/published/collections/index/community/general/versions/?limit=100"
        page = json.loads(registry.answers[first])
        page["links"]["next"] = (
            "/api/v3/plugin/ansible/content/published/collections/index/other/thing/versions/?offset=5"
        )
        registry.answers[first] = json.dumps(page).encode()
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "ansible", "community.general", "14.0.0"), Runs.config(tmp_path)
        )
        assert out["status"] == "refused" and "another collection" in out["error"]


class TestCran:
    """A CRAN-style repository: `PACKAGES` is CRAN's own stanza for R6 (the current release), the listing is CRAN's own
    `Archive/R6/` directory page, and the tarball is the real R6_2.5.1 whose renv hash the shared fixture carries."""

    def serve(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        return FakeRegistry(
            monkeypatch,
            {
                "/src/contrib/PACKAGES": (CAPTURED / "cran-R6-PACKAGES-stanza.txt").read_bytes(),
                "/src/contrib/Archive/R6/": (
                    CAPTURED / "cran-archive-R6-listing.html"
                ).read_bytes(),
                "/src/contrib/Archive/R6/R6_2.5.1.tar.gz": (
                    CAPTURED / "cran-R6_2.5.1.tar.gz"
                ).read_bytes(),
            },
        )

    def test_the_current_and_the_archived_versions_are_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch)
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "cran", "R6", "2.5.0"), Runs.config(tmp_path)
        )
        versions = set(out["built"]["versions"])
        assert {"2.6.1", "2.5.0", "2.5.1"} <= versions and len(versions) == 17

    def test_the_hash_is_renvs_hash_of_the_tarballs_description_as_the_shared_fixture_has_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch)
        expected = Kit.shared("cran")
        assert Kit.built(tmp_path, "cran", "R6", "2.5.0", "2.5.1") == expected["payload"]

    def test_a_description_with_remote_fields_is_not_hashed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.cloud.fix_builders.renv_hash import RenvHash

        assert RenvHash.of("Package: x\nVersion: 1\nRemoteType: github\n") is None


class TestCondaChannel:
    """A private conda channel serving conda-forge's own noarch repodata (the real `packages` and `packages.conda` entries
    of every tzdata release, the rest of the file left out): the files built are the shared fixture's, at the channel's
    own address, and the writer puts that address in a lock that already named the channel's host."""

    def serve(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        return FakeRegistry(
            monkeypatch,
            {
                "/noarch/repodata.json": (
                    CAPTURED / "conda-forge-noarch-repodata-tzdata.json"
                ).read_bytes()
            },
        )

    def test_the_files_are_the_shared_ones_on_the_registrys_own_channel_address(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch)
        expected = Kit.shared("conda")
        got = Kit.built(tmp_path, "conda", "tzdata", "2026c", "2026e")
        own = f"https://{HOST}/repo/noarch/"
        want = json.loads(
            json.dumps(expected["payload"]).replace(
                "https://conda.anaconda.org/conda-forge/noarch/", own
            )
        )
        want["channel"] = "repo"
        assert got == want

    def test_a_lock_on_the_channels_host_takes_the_new_file_at_the_same_place(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.cloud.fixer import DependencyFixer, FixSpec

        self.serve(monkeypatch)
        expected = Kit.shared("conda")
        payload = Kit.built(tmp_path, "conda", "tzdata", "2026c", "2026e")
        spec = FixSpec.from_options(
            {
                "ecosystem": "conda",
                "name": "tzdata",
                "from_version": "2026c",
                "to_version": "2026e",
                "branch": "cordon/fix-tzdata-2026e",
                "commit_message": "Bump tzdata",
                "payload": payload,
            },
            private_hosts=frozenset({HOST}),
        )
        (tmp_path / "conda-linux.lock").write_text(
            f"# platform: noarch\n@EXPLICIT\nhttps://{HOST}/repo/noarch/tzdata-2026c-h151e31d_0.conda#{'a' * 32}\n",
            encoding="utf-8",
        )
        DependencyFixer.apply(tmp_path, spec, private_hosts=frozenset({HOST}))
        written = (tmp_path / "conda-linux.lock").read_text(encoding="utf-8")
        md5 = expected["payload"]["files"][0]["md5"]
        assert f"https://{HOST}/repo/noarch/tzdata-2026e-h5d301ff_0.conda#{md5}\n" in written

    def test_an_address_on_another_host_is_refused_by_the_writer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.cloud.fixer import FixRefused, FixSpec

        self.serve(monkeypatch)
        payload = Kit.built(tmp_path, "conda", "tzdata", "2026c", "2026e")
        options = {
            "ecosystem": "conda",
            "name": "tzdata",
            "from_version": "2026c",
            "to_version": "2026e",
            "branch": "cordon/fix-tzdata-2026e",
            "commit_message": "Bump tzdata",
            "payload": payload,
        }
        with pytest.raises(FixRefused, match="own address"):
            FixSpec.from_options(options)
        with pytest.raises(FixRefused, match="own address"):
            FixSpec.from_options(options, private_hosts=frozenset({"other.example"}))


class TestTerraform:
    """A private provider registry serving the public registry's own answers for hashicorp/null (the release's checksums
    file and the linux_amd64 zip are the real ones): the hashes built are the shared fixture's. The addresses in the
    answers are rewritten from releases.hashicorp.com to the registry's own host, which is all that is derived."""

    def serve(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        own = f"https://{HOST}/repo/files"
        download = (CAPTURED / "terraform-null-3.2.1-download-linux-amd64.json").read_text(
            encoding="utf-8"
        )
        download = download.replace(
            "https://releases.hashicorp.com/terraform-provider-null/3.2.1", own
        )
        registry = FakeRegistry(
            monkeypatch,
            {
                "/v1/providers/hashicorp/null/versions": (
                    CAPTURED / "terraform-null-provider-versions.json"
                ).read_bytes(),
                "/v1/providers/hashicorp/null/3.2.1/download/linux/amd64": download.encode(),
                "/files/terraform-provider-null_3.2.1_SHA256SUMS": (
                    CAPTURED / "terraform-provider-null_3.2.1_SHA256SUMS"
                ).read_bytes(),
                "/files/terraform-provider-null_3.2.1_linux_amd64.zip": (
                    CAPTURED / "terraform-provider-null_3.2.1_linux_amd64.zip"
                ).read_bytes(),
                "/v1/modules/terraform-aws-modules/vpc/aws/versions": (
                    CAPTURED / "terraform-vpc-module-versions.json"
                ).read_bytes(),
            },
        )
        from cordon_scanner.cloud.fix_builders.infra.terraform import TerraformBuilder

        monkeypatch.setattr(TerraformBuilder, "PLATFORMS", (("linux", "amd64"),))
        return registry

    def test_a_provider_gets_its_zh_hashes_from_the_checksums_and_its_h1_from_the_zip(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch)
        expected = Kit.shared("terraform")
        assert (
            Kit.built(tmp_path, "terraform", "hashicorp/null", "3.2.0", "3.2.1")
            == expected["payload"]
        )

    def test_a_module_is_pinned_by_version_alone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch)
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "terraform", "terraform-aws-modules/vpc/aws", "5.0.0"),
            Runs.config(tmp_path),
        )
        assert out["status"] == "succeeded" and "5.0.0" in out["built"]["versions"]
        assert (
            Kit.built(tmp_path, "terraform", "terraform-aws-modules/vpc/aws", "5.0.0", "5.1.0")
            == {}
        )

    def test_an_address_on_another_host_in_the_answer_is_never_followed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = self.serve(monkeypatch)
        public = (CAPTURED / "terraform-null-3.2.1-download-linux-amd64.json").read_bytes()
        registry.answers[f"{BASE}/v1/providers/hashicorp/null/3.2.1/download/linux/amd64"] = public
        out = runner.CloudRunner.execute_build(
            Runs.job("payload", "terraform", "hashicorp/null", "3.2.0", "3.2.1"),
            Runs.config(tmp_path),
        )
        assert out["status"] == "refused" and "another host" in out["error"]
        assert not any("releases.hashicorp.com" in url for url, _ in registry.asked)


class TestBazel:
    """A private Bazel registry serving the Bazel Central Registry's own files for abseil-cpp (its metadata, and the
    MODULE.bazel and source.json of 20240116.2; the older version's MODULE.bazel was not captured, so its dependencies are
    reported as unknown, which is what the shared fixture records)."""

    def serve(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        return FakeRegistry(
            monkeypatch,
            {
                "/modules/abseil-cpp/metadata.json": (
                    CAPTURED / "bazel-abseil-cpp-metadata.json"
                ).read_bytes(),
                "/modules/abseil-cpp/20240116.2/MODULE.bazel": (
                    CAPTURED / "bazel-abseil-cpp-20240116.2-MODULE.bazel"
                ).read_bytes(),
                "/modules/abseil-cpp/20240116.2/source.json": (
                    CAPTURED / "bazel-abseil-cpp-20240116.2-source.json"
                ).read_bytes(),
            },
        )

    def test_the_file_hashes_and_dependencies_are_the_shared_fixtures(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch)
        expected = Kit.shared("bazel")
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "bazel", "abseil-cpp", "20240116.1"), Runs.config(tmp_path)
        )
        assert {expected["from_version"], expected["to_version"]} <= set(out["built"]["versions"])
        assert (
            Kit.built(
                tmp_path, "bazel", "abseil-cpp", expected["from_version"], expected["to_version"]
            )
            == expected["payload"]
        )

    def test_a_module_name_that_is_not_a_bazel_module_is_refused_before_the_registry_is_asked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = self.serve(monkeypatch)
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "bazel", "../x", "1"), Runs.config(tmp_path)
        )
        assert out["status"] == "refused" and registry.asked == []


class TestHelmAndImages:
    """Helm's own `index.yaml` for metrics-server (as the chart repository served it) and nginx's real tag list and index
    manifests, served as a private repository and registry: the values are the shared fixtures'."""

    def test_a_chart_repositorys_index_lists_the_chart_versions_as_helm_wrote_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch, {"/index.yaml": (CAPTURED / "helm-metrics-server-index.yaml").read_bytes()}
        )
        expected = Kit.shared("helm")
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "helm", "metrics-server", expected["from_version"]),
            Runs.config(tmp_path),
        )
        assert {expected["from_version"], expected["to_version"]} <= set(out["built"]["versions"])
        assert (
            Kit.built(
                tmp_path, "helm", "metrics-server", expected["from_version"], expected["to_version"]
            )
            == {}
        )

    def test_a_chart_the_index_does_not_list_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch, {"/index.yaml": (CAPTURED / "helm-metrics-server-index.yaml").read_bytes()}
        )
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "helm", "other-chart", "1.0.0"), Runs.config(tmp_path)
        )
        assert out["status"] == "refused" and "does not list this chart" in out["error"]

    def test_an_index_with_yaml_anchors_is_refused(self) -> None:
        from cordon_scanner.cloud.fix_builders.infra.helm import HelmBuilder

        with pytest.raises(Exception, match="anchors"):
            HelmBuilder.index_versions("entries:\n  x: &a\n  - version: 1.0.0\n", "x")

    def registry(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        from cordon_scanner.intel.registries.private_registries import PrivateRegistries

        registry = FakeRegistry(monkeypatch, {})
        monkeypatch.setattr(
            PrivateRegistries, "_oci_authorization", staticmethod(lambda *a: "Bearer t")
        )
        base = f"https://{HOST}/v2/library/nginx"
        registry.answers[f"{base}/tags/list"] = (
            CAPTURED / "oci-tags-list-library-nginx.json"
        ).read_bytes()
        for version in ("1.27.3", "1.27.4"):
            registry.answers[f"{base}/manifests/{version}"] = (
                CAPTURED / f"oci-nginx-{version}-index.json"
            ).read_bytes()
        return registry

    def test_an_image_gets_its_version_tags_and_the_digest_of_the_target_tags_index(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.registry(monkeypatch)
        expected = Kit.shared("image")
        name = f"{HOST}/library/nginx"
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "image", name, expected["from_version"]), Runs.config(tmp_path)
        )
        assert {expected["from_version"], expected["to_version"]} <= set(out["built"]["versions"])
        assert "latest" not in out["built"]["versions"]
        assert (
            Kit.built(tmp_path, "image", name, expected["from_version"], expected["to_version"])
            == expected["payload"]
        )

    def test_an_image_on_another_registry_than_the_configured_one_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.registry(monkeypatch)
        out = runner.CloudRunner.execute_build(
            Runs.job("versions", "image", "elsewhere.example/library/nginx", "1.27.3"),
            Runs.config(tmp_path),
        )
        assert out["status"] == "refused" and "credential for" in out["error"]
