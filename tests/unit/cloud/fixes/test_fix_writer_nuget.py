"""NuGet's fix writer: the lock entry and the exactly referenced project lines move, nothing else; a dependency change is
refused with dotnet's own command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

OLD_HASH, NEW_HASH = "A" * 86 + "==", "B" * 86 + "=="


class Kit:
    @staticmethod
    def options(**over: Any) -> dict[str, Any]:
        payload = {
            "content_hash": NEW_HASH,
            "dependencies_from": ["net6.0|System.Memory:4.5.4"],
            "dependencies_to": ["net6.0|System.Memory:4.5.4"],
        }
        payload.update(over)
        return {
            "ecosystem": "nuget",
            "name": "Newtonsoft.Json",
            "from_version": "13.0.1",
            "to_version": "13.0.2",
            "branch": "cordon/fix-Newtonsoft.Json-13.0.2",
            "commit_message": "Bump Newtonsoft.Json from 13.0.1 to 13.0.2",
            "payload": payload,
        }

    @staticmethod
    def lock() -> str:
        framework = {
            "Newtonsoft.Json": {
                "type": "Direct",
                "requested": "[13.0.1, )",
                "resolved": "13.0.1",
                "contentHash": OLD_HASH,
            },
            "Other": {
                "type": "Transitive",
                "resolved": "13.0.1",
                "contentHash": "C" * 86 + "==",
                "dependencies": {"Newtonsoft.Json": "13.0.1"},
            },
        }
        return (
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net6.0": framework,
                        "net48": json.loads(json.dumps(framework)),
                    },
                },
                indent=2,
            )
            + "\n"
        )


PROJECT = (
    '<Project>\n  <ItemGroup>\n    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />\n'
    '    <PackageReference Version="13.0.1" Include="newtonsoft.json" />\n'
    '    <PackageReference Include="Other" Version="13.0.1" />\n'
    '    <PackageVersion Include="Newtonsoft.Json" Version="13.0.1" />\n  </ItemGroup>\n</Project>\n'
)


class TestNuget:
    def test_the_lock_entry_moves_in_every_framework_and_another_package_at_the_same_number_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "packages.lock.json").write_text(Kit.lock(), encoding="utf-8")
        (tmp_path / "App.csproj").write_text(PROJECT, encoding="utf-8")
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert changed == ["App.csproj", "packages.lock.json"]
        document = json.loads((tmp_path / "packages.lock.json").read_text(encoding="utf-8"))
        for framework in ("net6.0", "net48"):
            entry = document["dependencies"][framework]["Newtonsoft.Json"]
            assert (entry["resolved"], entry["contentHash"], entry["requested"]) == (
                "13.0.2",
                NEW_HASH,
                "[13.0.2, )",
            )
            other = document["dependencies"][framework]["Other"]
            assert other["resolved"] == "13.0.1" and other["dependencies"] == {
                "Newtonsoft.Json": "13.0.1"
            }

    def test_project_references_at_exactly_the_old_version_move_in_either_attribute_order(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "packages.lock.json").write_text(Kit.lock(), encoding="utf-8")
        (tmp_path / "App.csproj").write_text(PROJECT, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        text = (tmp_path / "App.csproj").read_text(encoding="utf-8")
        assert text.count('Version="13.0.2"') == 3 and 'Include="Other" Version="13.0.1"' in text

    def test_a_lock_that_requests_exactly_the_old_version_is_not_moved_while_the_project_still_asks_for_it(
        self, tmp_path: Path
    ) -> None:
        lock = Kit.lock()
        (tmp_path / "packages.lock.json").write_text(lock, encoding="utf-8")
        project = PROJECT.replace('Version="13.0.1"', 'Version="$(JsonVersion)"')
        (tmp_path / "App.csproj").write_text(project, encoding="utf-8")
        with pytest.raises(FixRefused, match=r"dotnet restore"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "packages.lock.json").read_text(encoding="utf-8") == lock
        assert (tmp_path / "App.csproj").read_text(encoding="utf-8") == project

    def test_a_project_alone_is_enough(self, tmp_path: Path) -> None:
        (tmp_path / "Directory.Packages.props").write_text(PROJECT, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Directory.Packages.props"
        ]

    def test_a_bounded_requested_range_is_left_as_it_was(self, tmp_path: Path) -> None:
        document = json.loads(Kit.lock())
        for framework in ("net6.0", "net48"):
            document["dependencies"][framework]["Newtonsoft.Json"]["requested"] = "[13.0.1, 14.0.0)"
        (tmp_path / "packages.lock.json").write_text(
            json.dumps(document, indent=2), encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        entry = json.loads((tmp_path / "packages.lock.json").read_text(encoding="utf-8"))[
            "dependencies"
        ]["net6.0"]["Newtonsoft.Json"]
        assert entry["requested"] == "[13.0.1, 14.0.0)" and entry["resolved"] == "13.0.2"

    def test_different_dependencies_are_refused_with_dotnets_command(self) -> None:
        with pytest.raises(
            FixRefused, match=r"dotnet add package Newtonsoft\.Json --version 13\.0\.2"
        ):
            FixSpec.from_options(Kit.options(dependencies_to=["net6.0|System.Memory:4.6.0"]))

    def test_nothing_that_references_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "App.csproj").write_text(PROJECT.replace("13.0.1", "12.0.0"), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"references Newtonsoft\.Json 13\.0\.1"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "over", [{"content_hash": "short"}, {"content_hash": "A" * 88}, {"dependencies_to": "x"}]
    )
    def test_a_payload_that_is_not_what_the_registry_gives_is_refused(self, over) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(**over))

    def test_the_payload_the_platform_builds_is_applied(self, tmp_path: Path) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/nuget.json").read_text(encoding="utf-8")
        )
        (tmp_path / "App.csproj").write_text(PROJECT, encoding="utf-8")
        (tmp_path / "packages.lock.json").write_text(Kit.lock(), encoding="utf-8")
        document = Kit.options()
        document["payload"] = shared["payload"]
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        entry = json.loads((tmp_path / "packages.lock.json").read_text(encoding="utf-8"))[
            "dependencies"
        ]["net6.0"]["Newtonsoft.Json"]
        assert entry["contentHash"] == shared["payload"]["content_hash"]
