"""Fix writers of composer, gomod, hex, pub and hackage on real files of public projects (`fix_captures/`, with the source commit and
hash of each in its CAPTURES.md). A real dependency of each file moves to a real newer version, with the values the registry gave
for it, and the whole file is compared with the original: only that dependency's entries change; every other byte, line ending and
ordering is as it was."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cordon_scanner.cloud.fixer import DependencyFixer, FixSpec
from support import ROOT

FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
CAPTURED = FIXES / "fix_captures"


class Real:
    @staticmethod
    def text(name: str) -> str:
        return (CAPTURED / name).read_bytes().decode("utf-8")

    @staticmethod
    def payload(ecosystem: str) -> dict[str, Any]:
        return json.loads(
            (FIXES / "payloads" / f"{ecosystem}.json").read_text(encoding="utf-8")
        )

    @staticmethod
    def once(text: str, old: str, new: str) -> str:
        """`text` with `old` (which must occur exactly once) replaced by `new`."""
        assert text.count(old) == 1, f"{old!r} is not in the real file exactly once"
        return text.replace(old, new)

    @staticmethod
    def apply(
        repo: Path,
        ecosystem: str,
        name: str,
        old: str,
        new: str,
        payload: dict[str, Any],
    ) -> list[str]:
        spec = FixSpec.from_options(
            {
                "ecosystem": ecosystem,
                "name": name,
                "from_version": old,
                "to_version": new,
                "branch": f"cordon/fix-{name.rsplit('/', 1)[-1]}-{new}",
                "commit_message": f"Bump {name} from {old} to {new}",
                "payload": payload,
            }
        )
        return DependencyFixer.apply(repo, spec)

    @staticmethod
    def write(repo: Path, files: dict[str, str]) -> None:
        for name, text in files.items():
            (repo / name).write_bytes(text.encode("utf-8"))

    @staticmethod
    def read(repo: Path, name: str) -> str:
        return (repo / name).read_bytes().decode("utf-8")


class TestComposerOnSymfonyDemosLock:
    """symfony/demo's composer.lock holds monolog/monolog 3.12.1; Packagist's answer gives 3.13.0, which requires the same."""

    OLD_REF = "d7059e4c691d05ea1222b5124bed0f961be46e15"
    NEW_REF = "1f5f55bb4a9a230ff6d8a4ceccea31d10b0142ac"

    def payload(self) -> dict[str, Any]:
        packagist = json.loads(Real.text("composer-monolog-p2.json"))["packages"][
            "monolog/monolog"
        ]
        newest = packagist[0]
        assert (
            newest["version"] == "3.13.0"
            and newest["dist"]["reference"] == self.NEW_REF
        )
        return {
            "reference": newest["dist"]["reference"],
            "dist_url": newest["dist"]["url"],
            "shasum": newest["dist"]["shasum"],
            "requires_from": {"php": ">=8.1", "psr/log": "^2.0 || ^3.0"},
            "requires_to": newest["require"],
        }

    def expected(self, original: str) -> str:
        block = (
            '            "name": "monolog/monolog",\n            "version": "3.12.1",\n'
            f'            "source": {{\n                "type": "git",\n                "url": "https://github.com/Seldaek/monolog.git",\n'
            f'                "reference": "{self.OLD_REF}"\n'
        )
        assert original.count(block) == 1
        moved = original.replace(
            block, block.replace("3.12.1", "3.13.0").replace(self.OLD_REF, self.NEW_REF)
        )
        return Real.once(
            moved,
            f'"url": "https://api.github.com/repos/Seldaek/monolog/zipball/{self.OLD_REF}",\n'
            f'                "reference": "{self.OLD_REF}",',
            f'"url": "https://api.github.com/repos/Seldaek/monolog/zipball/{self.NEW_REF}",\n'
            f'                "reference": "{self.NEW_REF}",',
        )

    def test_only_the_monolog_entry_moves_and_every_other_byte_of_the_real_lock_is_kept(
        self, tmp_path: Path
    ) -> None:
        original = Real.text("composer.lock.symfony-demo")
        Real.write(tmp_path, {"composer.lock": original})
        changed = Real.apply(
            tmp_path, "composer", "monolog/monolog", "3.12.1", "3.13.0", self.payload()
        )
        assert changed == ["composer.lock"]
        assert Real.read(tmp_path, "composer.lock") == self.expected(original)


class TestGoModOnZerologsFiles:
    """rs/zerolog v1.18.0 requires github.com/pkg/errors v0.8.1 inside a require block; the checksum database's hashes for
    v0.9.1 (taken from the module's own zip) are the fix's values."""

    def expected(
        self, mod: str, total: str, payload: dict[str, Any]
    ) -> tuple[str, str]:
        new_mod = Real.once(
            mod, "\tgithub.com/pkg/errors v0.8.1\n", "\tgithub.com/pkg/errors v0.9.1\n"
        )
        old_mod_line = "github.com/pkg/errors v0.8.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n"
        new_total = Real.once(
            total,
            old_mod_line,
            old_mod_line
            + f"github.com/pkg/errors v0.9.1 {payload['h1']}\n"
            + f"github.com/pkg/errors v0.9.1/go.mod {payload['go_mod_h1']}\n",
        )
        return new_mod, new_total

    def test_the_require_moves_and_the_new_versions_two_lines_join_the_old_ones_in_the_real_go_sum(
        self, tmp_path: Path
    ) -> None:
        mod, total = Real.text("go.mod.zerolog-v1.18.0"), Real.text(
            "go.sum.zerolog-v1.18.0"
        )
        payload = Real.payload("gomod")["payload"]
        Real.write(tmp_path, {"go.mod": mod, "go.sum": total})
        changed = Real.apply(
            tmp_path, "gomod", "github.com/pkg/errors", "v0.8.1", "v0.9.1", payload
        )
        assert changed == ["go.mod", "go.sum"]
        want_mod, want_sum = self.expected(mod, total, payload)
        assert Real.read(tmp_path, "go.mod") == want_mod
        assert Real.read(tmp_path, "go.sum") == want_sum


class TestHexOnPhoenixsMixLock:
    """phoenixframework/phoenix v1.7.7's mix.lock holds jason 1.4.0; the registry's checksums for 1.4.1 are the fix's."""

    def test_only_the_jason_line_moves_in_the_real_lock(self, tmp_path: Path) -> None:
        original = Real.text("mix.lock.phoenix-v1.7.7")
        payload = Real.payload("hex")["payload"]
        old_line = (
            '  "jason": {:hex, :jason, "1.4.0", '
            '"e855647bc964a44e2f67df589ccf49105ae039d4179db7f6271dfd3843dc27e6", [:mix], '
            '[{:decimal, "~> 1.0 or ~> 2.0", [hex: :decimal, repo: "hexpm", optional: true]}], "hexpm", '
            '"79a3791085b2a0f743ca04cec0f7be26443738779d09302e01318f97bdb82121"},\n'
        )
        new_line = (
            f'  "jason": {{:hex, :jason, "1.4.1", "{payload["inner_checksum"]}", [:mix], '
            '[{:decimal, "~> 1.0 or ~> 2.0", [hex: :decimal, repo: "hexpm", optional: true]}], "hexpm", '
            f'"{payload["outer_checksum"]}"}},\n'
        )
        Real.write(tmp_path, {"mix.lock": original})
        changed = Real.apply(tmp_path, "hex", "jason", "1.4.0", "1.4.1", payload)
        assert changed == ["mix.lock"]
        assert Real.read(tmp_path, "mix.lock") == Real.once(
            original, old_line, new_line
        )


class TestPubOnFlutterGallerysLock:
    """flutter/gallery's pubspec.lock holds path 1.8.3 from pub.dev; pub.dev's archive hash for 1.9.0 is the fix's."""

    def test_only_the_path_blocks_version_and_hash_move_in_the_real_lock(
        self, tmp_path: Path
    ) -> None:
        original = Real.text("pubspec.lock.flutter-gallery")
        payload = Real.payload("pub")["payload"]
        old = (
            '      name: path\n      sha256: "8829d8a55c13fc0e37127c29fedf290c102f4e40ae94ada574091fe0ff96c917"\n'
            '      url: "https://pub.dev"\n    source: hosted\n    version: "1.8.3"\n'
        )
        new = (
            f'      name: path\n      sha256: "{payload["sha256"]}"\n'
            '      url: "https://pub.dev"\n    source: hosted\n    version: "1.9.0"\n'
        )
        Real.write(tmp_path, {"pubspec.lock": original})
        changed = Real.apply(tmp_path, "pub", "path", "1.8.3", "1.9.0", payload)
        assert changed == ["pubspec.lock"]
        assert Real.read(tmp_path, "pubspec.lock") == Real.once(original, old, new)


class TestHackageOnStackagesCabalConfig:
    """Stackage's lts-18.28 cabal.config pins random ==1.2.0 among packages whose names end in `-random`; Hackage lists 1.2.1."""

    def test_only_the_randoms_constraint_moves_and_the_packages_named_with_random_do_not(
        self, tmp_path: Path
    ) -> None:
        original = Real.text("cabal.config.stackage-lts-18.28")
        assert "1.2.1" in json.loads(Real.text("hackage-random-versions.json"))
        Real.write(tmp_path, {"cabal.config": original})
        changed = Real.apply(tmp_path, "hackage", "random", "1.2.0", "1.2.1", {})
        assert changed == ["cabal.config"]
        assert Real.read(tmp_path, "cabal.config") == Real.once(
            original, "             random ==1.2.0,\n", "             random ==1.2.1,\n"
        )
