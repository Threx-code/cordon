"""Install and start-up hooks at their edges: editor extensions whose manifests are unreadable or name no editor, commands that name
nothing or only a path above the package, manifests that do not parse, files outside a package's own folder, and gem metadata that is
not gzip."""

from __future__ import annotations

import types
from pathlib import PurePosixPath

from cordon_scanner.engine.pipeline.hooks import Hooks


class Built:
    @staticmethod
    def unit(path: str, raw: bytes = b"") -> types.SimpleNamespace:
        return types.SimpleNamespace(
            path=path, content=types.SimpleNamespace(raw=raw, text=raw.decode("utf-8", "replace"))
        )


class TestEditorExtensions:
    def test_a_manifest_that_is_not_json_names_no_entry(self) -> None:
        unit = Built.unit("p.vsix!extension/package.json", b"{not json")
        assert Hooks.extension_entries([unit]) == set()  # type: ignore[list-item]

    def test_a_manifest_that_names_no_editor_names_no_entry(self) -> None:
        unit = Built.unit("p.vsix!extension/package.json", b'{"engines": {"node": ">=18"}}')
        assert Hooks.extension_entries([unit]) == set()  # type: ignore[list-item]


class TestCommandsThatNameNothing:
    def test_an_interpreter_handed_only_the_current_folder_names_no_file(self) -> None:
        hook = types.SimpleNamespace(command="node ./", path="package.json")
        assert Hooks.languages_of([hook]) == {}  # type: ignore[list-item]

    def test_a_script_above_the_package_is_not_the_packages_script(self) -> None:
        hook = types.SimpleNamespace(command="node ../escape")
        found: set[str] = set()
        Hooks.hook_command_scripts([hook], PurePosixPath("."), frozenset({"../escape.js"}), found)  # type: ignore[list-item]
        assert found == set()


class TestManifestsThatDoNotParse:
    def test_a_manifest_that_does_not_parse_gives_no_language(self) -> None:
        Hooks.hooked_languages([Built.unit("package.json", b"{bad")])  # type: ignore[list-item]


class TestFilesOutsideAPackagesFolder:
    def test_a_script_beside_another_package_is_not_a_tool_of_this_one(self) -> None:
        units = [Built.unit("a/x.nuspec"), Built.unit("b/tools/install.ps1")]
        assert Hooks.nuget_hooks(units) == set()  # type: ignore[arg-type]


class TestGemMetadata:
    def test_metadata_that_is_not_gzip_names_no_extension(self) -> None:
        unit = Built.unit("x.gem!metadata.gz", b"not gzip at all")
        assert Hooks.gem_extension_hooks([unit]) == set()  # type: ignore[list-item]
