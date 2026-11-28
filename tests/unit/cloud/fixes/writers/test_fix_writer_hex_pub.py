"""Hex's and pub's fix writers: the lock entry and an exactly pinned manifest line move, a range is left alone, and a dependency
change is refused with the ecosystem's own command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

INNER_OLD, INNER_NEW, OUTER_OLD, OUTER_NEW = "a" * 64, "b" * 64, "c" * 64, "d" * 64


class Kit:
    @staticmethod
    def hex_options(**over: Any) -> dict[str, Any]:
        payload = {
            "inner_checksum": INNER_NEW,
            "outer_checksum": OUTER_NEW,
            "dependencies_from": ["decimal"],
            "dependencies_to": ["decimal"],
        }
        payload.update(over)
        return {
            "ecosystem": "hex",
            "name": "jason",
            "from_version": "1.4.0",
            "to_version": "1.4.1",
            "branch": "cordon/fix-jason-1.4.1",
            "commit_message": "Bump jason from 1.4.0 to 1.4.1",
            "payload": payload,
        }

    @staticmethod
    def pub_options(**over: Any) -> dict[str, Any]:
        payload = {"sha256": SHA_NEW, "dependencies_from": [], "dependencies_to": []}
        payload.update(over)
        return {
            "ecosystem": "pub",
            "name": "path",
            "from_version": "1.8.3",
            "to_version": "1.9.0",
            "branch": "cordon/fix-path-1.9.0",
            "commit_message": "Bump path from 1.8.3 to 1.9.0",
            "payload": payload,
        }


MIX_LOCK = (
    "%{\n"
    f'  "jason": {{:hex, :jason, "1.4.0", "{INNER_OLD}", [:mix], [{{:decimal, "~> 1.0 or ~> 2.0", [hex: :decimal, repo: "hexpm", optional: true]}}], "hexpm", "{OUTER_OLD}"}},\n'
    f'  "jason_extra": {{:hex, :jason_extra, "1.4.0", "{INNER_OLD}", [:mix], [], "hexpm", "{OUTER_OLD}"}},\n'
    "}\n"
)


class TestHex:
    def test_the_entry_at_the_old_version_gets_the_new_version_and_both_checksums(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "mix.lock").write_text(MIX_LOCK, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.hex_options())) == [
            "mix.lock"
        ]
        text = (tmp_path / "mix.lock").read_text(encoding="utf-8")
        assert (
            f'{{:hex, :jason, "1.4.1", "{INNER_NEW}", [:mix]' in text
            and f'"hexpm", "{OUTER_NEW}"}}' in text
        )
        assert 'optional: true]}], "hexpm"' in text, "the dependency list is kept as it was"
        assert f'"jason_extra": {{:hex, :jason_extra, "1.4.0", "{INNER_OLD}"' in text, (
            "another package is not touched"
        )

    def test_an_exact_requirement_in_the_manifest_moves_and_a_range_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "mix.lock").write_text(MIX_LOCK, encoding="utf-8")
        (tmp_path / "mix.exs").write_text(
            '  defp deps do\n    [{:jason, "== 1.4.0"}, {:plug, "~> 1.4.0"}, {:jason_extra, "1.4.0"}]\n  end\n',
            encoding="utf-8",
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.hex_options()))
        text = (tmp_path / "mix.exs").read_text(encoding="utf-8")
        assert (
            '{:jason, "1.4.1"}' in text
            and '{:plug, "~> 1.4.0"}' in text
            and '{:jason_extra, "1.4.0"}' in text
        )

    def test_different_dependencies_are_refused_with_mixs_command(self) -> None:
        with pytest.raises(FixRefused, match=r"mix deps\.update jason"):
            FixSpec.from_options(Kit.hex_options(dependencies_to=["decimal", "extra"]))

    def test_nothing_that_pins_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "mix.lock").write_text(MIX_LOCK.replace("1.4.0", "1.3.0"), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins jason 1\.4\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.hex_options()))

    @pytest.mark.parametrize(
        "over", [{"inner_checksum": "x"}, {"outer_checksum": "B" * 64}, {"dependencies_from": "x"}]
    )
    def test_a_payload_that_is_not_what_the_registry_gives_is_refused(self, over) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.hex_options(**over))

    def test_a_name_that_is_not_a_package_name_is_refused(self) -> None:
        bad = Kit.hex_options()
        bad["name"] = "../x"
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(bad)

    def test_the_payload_the_platform_builds_from_the_real_registry_answer_is_applied(
        self, tmp_path: Path
    ) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/hex.json").read_text(encoding="utf-8")
        )
        (tmp_path / "mix.lock").write_text(MIX_LOCK, encoding="utf-8")
        document = Kit.hex_options()
        document["payload"] = shared["payload"]
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        text = (tmp_path / "mix.lock").read_text(encoding="utf-8")
        assert (
            shared["payload"]["inner_checksum"] in text
            and shared["payload"]["outer_checksum"] in text
        )


SHA_OLD, SHA_NEW = "e" * 64, "f" * 64


PUBSPEC_LOCK = f"""# Generated by pub
packages:
  path:
    dependency: "direct main"
    description:
      name: path
      sha256: "{SHA_OLD}"
      url: "https://pub.dev"
    source: hosted
    version: "1.8.3"
  path_provider:
    dependency: transitive
    description:
      name: path_provider
      sha256: "{SHA_OLD}"
      url: "https://pub.dev"
    source: hosted
    version: "1.8.3"
sdks:
  dart: ">=3.0.0 <4.0.0"
"""


class TestPub:
    def test_the_hosted_block_moves_and_another_package_with_the_same_prefix_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pubspec.lock").write_text(PUBSPEC_LOCK, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.pub_options())) == [
            "pubspec.lock"
        ]
        text = (tmp_path / "pubspec.lock").read_text(encoding="utf-8")
        assert f'      sha256: "{SHA_NEW}"' in text and '    version: "1.9.0"' in text
        assert text.count(SHA_OLD) == 1 and text.count('version: "1.8.3"') == 1, (
            "path_provider is not touched"
        )
        assert 'sdks:\n  dart: ">=3.0.0 <4.0.0"' in text

    def test_a_package_from_anywhere_but_pub_dev_is_not_touched(self, tmp_path: Path) -> None:
        (tmp_path / "pubspec.lock").write_text(
            PUBSPEC_LOCK.replace("https://pub.dev", "https://pub.acme.example", 1), encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"pins path 1\.8\.3"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.pub_options()))

    def test_an_exact_dependency_in_the_manifest_moves_and_a_caret_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pubspec.lock").write_text(PUBSPEC_LOCK, encoding="utf-8")
        (tmp_path / "pubspec.yaml").write_text(
            "dependencies:\n  path: 1.8.3 # pinned\n  http: ^1.8.3\n  path_provider: 1.8.3\n",
            encoding="utf-8",
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.pub_options()))
        text = (tmp_path / "pubspec.yaml").read_text(encoding="utf-8")
        assert (
            "  path: 1.9.0 # pinned\n" in text
            and "http: ^1.8.3" in text
            and "path_provider: 1.8.3" in text
        )

    def test_different_dependencies_are_refused_with_both_of_pubs_commands(self) -> None:
        with pytest.raises(FixRefused, match=r"dart pub upgrade path.*flutter pub upgrade path"):
            FixSpec.from_options(Kit.pub_options(dependencies_to=["meta"]))

    @pytest.mark.parametrize(
        "over", [{"sha256": "x"}, {"sha256": "E" * 64}, {"dependencies_to": 3}]
    )
    def test_a_payload_that_is_not_what_the_registry_gives_is_refused(self, over) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.pub_options(**over))

    def test_the_payload_the_platform_builds_from_the_real_registry_answer_is_applied(
        self, tmp_path: Path
    ) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/pub.json").read_text(encoding="utf-8")
        )
        (tmp_path / "pubspec.lock").write_text(PUBSPEC_LOCK, encoding="utf-8")
        document = Kit.pub_options()
        document["payload"] = shared["payload"]
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        assert shared["payload"]["sha256"] in (tmp_path / "pubspec.lock").read_text(
            encoding="utf-8"
        )
