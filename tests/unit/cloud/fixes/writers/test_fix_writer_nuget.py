"""NuGet's fix writer: the lock entry and the exactly referenced project lines move, nothing else; a dependency change is
refused with dotnet's own command."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from cordon_scanner.intel.provenance.releases.nuget_signature import ZipLayout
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


FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
REAL_LOCK = (FIXES / "packages.lock.json.servicedesklite-web").read_text(encoding="utf-8")
CATALOG_OLD = json.loads((FIXES / "nuget-catalog-markdig.1.3.2.json").read_text(encoding="utf-8"))
CATALOG_NEW = json.loads((FIXES / "nuget-catalog-markdig.1.6.0.json").read_text(encoding="utf-8"))
#: What a lock records for each version (NuGet's content hash: the archive with the signature entry cut out), taken from the archive
#: nuget.org serves with `ZipLayout.package_hash("sha512")`. The old one is the lock's own; the catalogs state the served archive's.
OLD_CONTENT_HASH = (
    "fZgOC/3CswUrndjDTac70aQpYdtxbW5+5bRumR7vzvI2HJbkmgKisB1c9oT+GA6v0jB/JDR9BLa9FiPzQmaK6A=="
)
NEW_CONTENT_HASH = (
    "rJEpDfPM8wrfXUgkNejjg2bJN9bciy44uVyRwKUI+92CnSmbaLeJTLPYcCdvgM4RFsKrhs8d2H2hO78yZpMl3g=="
)


class TestServiceDeskLitesRealLock:
    """ServiceDeskLite's own `src/ServiceDeskLite.Web/packages.lock.json` (one commit), written by `dotnet restore` with
    RestorePackagesWithLockFile. Markdig 1.3.2, requested exactly as `[1.3.2, )`, moves to 1.6.0 with the packageHash and
    dependencies nuget.org's catalog records for it (`nuget-catalog-markdig.*.json`, as served)."""

    PROJECT = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n  <ItemGroup>\n    <PackageReference Include="Markdig" Version="1.3.2" />\n'
        '    <PackageReference Include="MudBlazor" Version="8.15.0" />\n  </ItemGroup>\n</Project>\n'
    )

    @staticmethod
    def dependencies(catalog: dict[str, Any]) -> list[str]:
        return sorted(
            f"{group.get('targetFramework', '')}|{dependency['id']}:{dependency.get('range', '')}"
            for group in catalog.get("dependencyGroups") or []
            for dependency in group.get("dependencies") or []
        )

    def options(self) -> dict[str, Any]:
        options = Kit.options()
        options.update(
            {
                "name": "Markdig",
                "from_version": "1.3.2",
                "to_version": "1.6.0",
                "branch": "cordon/fix-Markdig-1.6.0",
            }
        )
        options["payload"] = {
            "content_hash": NEW_CONTENT_HASH,
            "dependencies_from": self.dependencies(CATALOG_OLD),
            "dependencies_to": self.dependencies(CATALOG_NEW),
        }
        return options

    def test_the_two_catalog_entries_name_the_same_dependencies(self) -> None:
        assert self.dependencies(CATALOG_OLD) == self.dependencies(CATALOG_NEW)

    def test_the_lock_entry_and_the_project_line_move_and_every_other_line_is_as_it_was(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "packages.lock.json").write_text(REAL_LOCK, encoding="utf-8")
        (tmp_path / "App.csproj").write_text(self.PROJECT, encoding="utf-8")
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert changed == ["App.csproj", "packages.lock.json"]
        before = REAL_LOCK.splitlines()
        after = (tmp_path / "packages.lock.json").read_text(encoding="utf-8").splitlines()
        assert len(before) == len(after)
        moved = [(b.strip(), a.strip()) for b, a in zip(before, after, strict=True) if b != a]
        assert moved == [
            ('"requested": "[1.3.2, )",', '"requested": "[1.6.0, )",'),
            ('"resolved": "1.3.2",', '"resolved": "1.6.0",'),
            (
                f'"contentHash": "{self.lock_hash("Markdig")}"',
                f'"contentHash": "{NEW_CONTENT_HASH}"',
            ),
        ]
        assert 'Version="1.6.0"' in (tmp_path / "App.csproj").read_text(encoding="utf-8")

    @staticmethod
    def lock_hash(name: str) -> str:
        document = json.loads(REAL_LOCK)
        return next(iter(document["dependencies"].values()))[name]["contentHash"]

    def test_a_lock_that_asks_for_exactly_the_old_version_is_refused_without_a_project_that_moves(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "packages.lock.json").write_text(REAL_LOCK, encoding="utf-8")
        with pytest.raises(FixRefused, match=r"dotnet restore"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert (tmp_path / "packages.lock.json").read_text(encoding="utf-8") == REAL_LOCK

    def test_the_locks_content_hash_is_the_signed_package_hash_and_not_the_catalogs_package_hash(
        self,
    ) -> None:
        """nuget.org signs every package it hosts, and the signature is an entry of the archive it serves. The catalog's
        `packageHash` is the SHA-512 of that archive; a lock's `contentHash` is the hash NuGet defines with the signature
        entry cut out. For Markdig 1.3.2 the lock holds `OLD_CONTENT_HASH`, which is `ZipLayout.package_hash("sha512")` of
        the archive nuget.org serves (checked against it when this was written), and not the catalog's."""
        assert self.lock_hash("Markdig") == OLD_CONTENT_HASH
        assert self.lock_hash("Markdig") != CATALOG_OLD["packageHash"]

    def test_a_signed_package_has_two_hashes_and_the_lock_records_the_one_without_the_signature(
        self,
    ) -> None:
        archive = (
            ROOT
            / "tests"
            / "unit"
            / "intel"
            / "provenance"
            / "nuget"
            / "isexternalinit.1.0.3.nupkg"
        ).read_bytes()
        served = base64.b64encode(hashlib.sha512(archive).digest()).decode()
        content = base64.b64encode(ZipLayout(archive).package_hash("sha512")).decode()
        assert served != content
