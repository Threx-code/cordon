"""A dependency copied into `node_modules` is read where it runs code on install.

`node_modules` is pruned: it is where an installed package's code sits, and reading all of it is the cost of a scan of the
dependencies, not of the repository. A dependency that declares a preinstall, install or postinstall script is the part of
it that runs without anyone reading it, so the walk goes into that package for its manifest and the files the script names,
and nothing else; the rest of `node_modules` stays pruned and the scan still says so.
"""

from __future__ import annotations

import json
from pathlib import Path

from cordon_scanner.foundation.files.walk import Walker


class Tree:
    @staticmethod
    def package(root: Path, name: str, scripts: dict[str, str], files: dict[str, str]) -> None:
        folder = root / "node_modules" / name
        folder.mkdir(parents=True)
        (folder / "package.json").write_text(
            json.dumps({"name": name, "version": "1.0.0", "scripts": scripts}), encoding="utf-8"
        )
        for relative, text in files.items():
            target = folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")

    @staticmethod
    def names(walker: Walker, root: Path) -> set[str]:
        return {entry.rel_path for entry in walker.walk(root)}


class TestAnInstallScriptInADependency:
    def test_the_manifest_and_the_script_it_names_are_read(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "left-padd", {"postinstall": "node scripts/install.js"},
                     {"scripts/install.js": "run()\n", "index.js": "module.exports = 1\n", "lib/more.js": "1\n"})  # fmt: skip
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/left-padd/package.json" in found
        assert "node_modules/left-padd/scripts/install.js" in found
        assert "node_modules/left-padd/index.js" not in found
        assert "node_modules/left-padd/lib/more.js" not in found

    def test_a_scoped_package_is_read_the_same_way(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "@scope/tool", {"install": "node install.js"}, {"install.js": "1\n"})
        assert "node_modules/@scope/tool/install.js" in Tree.names(Walker(), tmp_path)

    def test_a_package_without_an_install_hook_is_not_entered(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "left-pad", {"test": "node test.js"}, {"index.js": "1\n", "test.js": "1\n"})  # fmt: skip
        found = Tree.names(Walker(), tmp_path)
        assert not any(name.startswith("node_modules/") for name in found)

    def test_a_script_that_leaves_the_package_is_not_followed(self, tmp_path: Path) -> None:
        (tmp_path / "outside.js").write_text("secret\n", encoding="utf-8")
        Tree.package(tmp_path, "evil", {"postinstall": "node ../../outside.js"}, {})
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/evil/package.json" in found
        assert not any(name.endswith("outside.js") and "node_modules" in name for name in found)

    def test_the_rest_of_node_modules_stays_pruned_and_is_said(self, tmp_path: Path) -> None:
        Tree.package(
            tmp_path, "left-padd", {"postinstall": "node install.js"}, {"install.js": "1\n"}
        )
        Tree.package(tmp_path, "other", {}, {"index.js": "1\n"})
        walker = Walker()
        Tree.names(walker, tmp_path)
        assert walker.stats.pruned_dirs.get("node_modules") == 1
        assert walker.stats.vendored_packages_read == 1

    def test_it_can_be_switched_off(self, tmp_path: Path) -> None:
        Tree.package(
            tmp_path, "left-padd", {"postinstall": "node install.js"}, {"install.js": "1\n"}
        )
        found = Tree.names(Walker(vendored_scripts=False), tmp_path)
        assert not any(name.startswith("node_modules/") for name in found)

    def test_a_manifest_that_is_not_json_is_skipped(self, tmp_path: Path) -> None:
        folder = tmp_path / "node_modules" / "broken"
        folder.mkdir(parents=True)
        (folder / "package.json").write_text("{not json", encoding="utf-8")
        assert not any(n.startswith("node_modules/") for n in Tree.names(Walker(), tmp_path))
