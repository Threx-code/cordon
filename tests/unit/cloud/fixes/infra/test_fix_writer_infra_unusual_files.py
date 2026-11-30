"""The Bazel, Helm and Terraform fix writers on repositories that are not what a move needs: dependency lists of the wrong
shape, a lock with no record of the package, an unclosed block, a chart file that cannot be read, a lock with no digest, and
the version constraints Helm reads in each of its forms."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.fix_writers.infra.helm import SemverConstraints
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from kits.cloudfixkit import FixWriterKit as WriterKit
from support import ROOT

SUM = "a" * 64
BCR = "https://bcr.bazel.build/modules"


class Specs:
    @staticmethod
    def of(ecosystem: str, name: str, old: str, new: str, payload: dict[str, Any]) -> FixSpec:
        options = WriterKit.options(ecosystem, name, old, new, payload)
        return FixSpec.from_options({**options, "branch": f"cordon/fix-x-{new}"})


class TestBazel:
    MODULE = 'module(name = "app")\nbazel_dep(name = "skylib", version = "1.0")\n'
    PAYLOAD: ClassVar[dict[str, Any]] = {
        "module_sha256": SUM,
        "source_sha256": SUM,
        "dependencies_from": None,
    }

    def lock(self, hashes: Any) -> str:
        return json.dumps({"lockFileVersion": 1, "registryFileHashes": hashes})

    def test_a_dependency_list_that_is_not_a_table_of_text_is_refused(self) -> None:
        payload = {**self.PAYLOAD, "dependencies_to": {"rules": 1}}
        with pytest.raises(FixRefused, match=r"malformed"):
            Specs.of("bazel", "skylib", "1.0", "1.1", payload)

    def test_an_override_that_names_no_version_is_left_as_it_is(self, tmp_path: Path) -> None:
        override = (
            'single_version_override(module_name = "skylib", registry = "https://r.example")\n'
        )
        WriterKit.put(tmp_path, {"MODULE.bazel": self.MODULE + override})
        payload = {**self.PAYLOAD, "dependencies_to": {}}
        changed = DependencyFixer.apply(
            tmp_path, Specs.of("bazel", "skylib", "1.0", "1.1", payload)
        )
        assert changed == ["MODULE.bazel"]
        text = WriterKit.get(tmp_path, "MODULE.bazel")
        assert 'version = "1.1"' in text and override in text

    def test_a_lock_with_no_table_of_registry_files_holds_no_record(self, tmp_path: Path) -> None:
        WriterKit.put(tmp_path, {"MODULE.bazel": self.MODULE, "MODULE.bazel.lock": self.lock([])})
        payload = {**self.PAYLOAD, "dependencies_to": {}}
        with pytest.raises(FixRefused, match=r"holds no record of skylib 1.0"):
            DependencyFixer.apply(tmp_path, Specs.of("bazel", "skylib", "1.0", "1.1", payload))
        assert 'version = "1.0"' in WriterKit.get(tmp_path, "MODULE.bazel")


class TestHelm:
    LOCK = (
        "dependencies:\n- name: memcached\n  repository: https://charts.example\n  version: 7.9.7\n"
        "digest: sha256:old\ngenerated: '2026-01-01T00:00:00Z'\n"
    )
    CHART = (
        "name: app\nversion: 1.0.0\ndependencies:\n- name: memcached\n  version: 7.9.7\n"
        "  repository: https://charts.example\n"
    )

    def apply(self, folder: Path) -> list[str]:
        return DependencyFixer.apply(folder, Specs.of("helm", "memcached", "7.9.7", "7.9.8", {}))

    def test_a_lock_with_no_chart_beside_it_is_refused(self, tmp_path: Path) -> None:
        WriterKit.put(tmp_path, {"Chart.lock": self.LOCK})
        with pytest.raises(FixRefused, match=r"no Chart.yaml beside it"):
            self.apply(tmp_path)

    def test_a_chart_file_that_cannot_be_read_is_refused(self, tmp_path: Path) -> None:
        WriterKit.put(tmp_path, {"Chart.lock": self.LOCK, "Chart.yaml": "a: [unclosed\n"})
        with pytest.raises(FixRefused, match=r"Chart.yaml could not be read"):
            self.apply(tmp_path)

    def test_a_chart_that_lists_no_such_dependency_is_refused(self, tmp_path: Path) -> None:
        chart = "name: app\nversion: 1.0.0\ndependencies:\n- name: other\n  version: 1.0.0\n"
        WriterKit.put(tmp_path, {"Chart.lock": self.LOCK, "Chart.yaml": chart})
        with pytest.raises(FixRefused, match=r"lists no dependency named memcached"):
            self.apply(tmp_path)

    def test_a_lock_that_cannot_be_read_after_the_change_is_refused(self, tmp_path: Path) -> None:
        lock = self.LOCK + "extra: [unclosed\n"
        WriterKit.put(tmp_path, {"Chart.lock": lock, "Chart.yaml": self.CHART})
        with pytest.raises(FixRefused, match=r"could not be read after the change"):
            self.apply(tmp_path)

    def test_a_lock_without_a_digest_is_refused(self, tmp_path: Path) -> None:
        lock = self.LOCK.replace("digest: sha256:old\n", "")
        WriterKit.put(tmp_path, {"Chart.lock": lock, "Chart.yaml": self.CHART})
        with pytest.raises(FixRefused, match=r"no digest to move"):
            self.apply(tmp_path)


class TestHelmConstraints:
    @pytest.mark.parametrize(
        ("constraint", "version", "admitted"),
        [
            ("^0.0.3", "0.0.3", True),
            ("^0.0.3", "0.0.4", False),
            (">1.2", "1.3.0", True),
            (">1.2", "1.2.9", False),
            (">1.2.3", "1.2.4", True),
            (">1.2.3", "1.2.3", False),
            ("1.2.3.4", "1.2.3", False),
            ("", "1.2.3", True),
            ("junk", "1.2.3", False),
            ("*", "1.x", False),
            ("*", "latest", False),
        ],
    )
    def test_a_constraint_admits_the_versions_it_names(
        self, constraint: str, version: str, admitted: bool
    ) -> None:
        assert SemverConstraints.admits(constraint, version) is admitted

    def test_text_that_is_no_version_is_not_parsed(self) -> None:
        assert SemverConstraints.parse("not-a-version!") is None


class TestTerraform:
    HASHES = json.loads(
        (ROOT / "tests/unit/cloud/fixes/payloads/terraform.json").read_text(encoding="utf-8")
    )["payload"]
    HEAD = 'provider "registry.terraform.io/hashicorp/null" {\n'

    def apply(self, folder: Path) -> list[str]:
        return DependencyFixer.apply(
            folder, Specs.of("terraform", "hashicorp/null", "3.2.0", "3.2.1", self.HASHES)
        )

    def test_a_provider_block_that_is_not_closed_is_refused(self, tmp_path: Path) -> None:
        WriterKit.put(tmp_path, {".terraform.lock.hcl": self.HEAD + '  version = "3.2.0"\n'})
        with pytest.raises(FixRefused, match=r"not closed"):
            self.apply(tmp_path)

    def test_a_provider_at_another_version_is_not_moved(self, tmp_path: Path) -> None:
        lock = self.HEAD + '  version = "3.1.0"\n  hashes = [\n    "h1:x",\n  ]\n}\n'
        WriterKit.put(tmp_path, {".terraform.lock.hcl": lock})
        with pytest.raises(FixRefused, match=r"no Terraform file here pins"):
            self.apply(tmp_path)
        assert WriterKit.get(tmp_path, ".terraform.lock.hcl") == lock

    def test_an_entry_with_no_hashes_is_refused(self, tmp_path: Path) -> None:
        lock = self.HEAD + '  version = "3.2.0"\n}\n'
        WriterKit.put(tmp_path, {".terraform.lock.hcl": lock})
        with pytest.raises(FixRefused, match=r"no hashes list"):
            self.apply(tmp_path)

    def test_an_entry_with_no_constraints_still_takes_the_new_version(self, tmp_path: Path) -> None:
        lock = self.HEAD + '  version = "3.2.0"\n  hashes = [\n    "h1:x",\n  ]\n}\n'
        WriterKit.put(tmp_path, {".terraform.lock.hcl": lock})
        assert self.apply(tmp_path) == [".terraform.lock.hcl"]
        assert 'version = "3.2.1"' in WriterKit.get(tmp_path, ".terraform.lock.hcl")

    def test_a_file_with_an_unclosed_string_and_a_stray_brace_pins_nothing(
        self, tmp_path: Path
    ) -> None:
        WriterKit.put(tmp_path, {"main.tf": '}\nname = "never closed\n'})
        with pytest.raises(FixRefused, match=r"no Terraform file here pins"):
            self.apply(tmp_path)
