"""The fix writers of the ecosystems beyond npm and PyPI: each moves one dependency from its old version to the new one in the
files that pin it, and nothing else. A writer is built from the registry's own values the fix carries, which are checked
before anything is touched, and refuses (with what to do instead) when nothing pins the old version.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CHECKSUM_OLD = "a" * 64
CHECKSUM_NEW = "b" * 64
H1 = "h1:" + "A" * 43 + "="
H1_MOD = "h1:" + "B" * 43 + "="


class Kit:
    @staticmethod
    def options(
        ecosystem: str, name: str, old: str, new: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return {
            "ecosystem": ecosystem,
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name.replace('/', '-')}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": payload,
        }

    @staticmethod
    def put(root: Path, files: dict[str, str]) -> None:
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode("utf-8"))

    @staticmethod
    def get(root: Path, name: str) -> str:
        return (root / name).read_bytes().decode("utf-8")


class TestCargo:
    LOCK = (
        'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "serde 1.0.200",\n]\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.200"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        f'checksum = "{CHECKSUM_OLD}"\n\n'
        '[[package]]\nname = "serde"\nversion = "0.9.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "'
        + "c"
        * 64
        + '"\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "git+https://example.test/serde"\n'
    )
    TOML = (
        '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1.0.200"\n'
        'tokio = "1.0.200"\nserde_json = { version = "=1.0.200", features = ["x"] }\n'
        'other = { package = "serde", version = "1.0.200" }\n\n[dev-dependencies]\nserde = { version = "~1.0.200" }\n\n'
        '[dependencies.serde]\nversion = "^1.0.200"\nfeatures = ["derive"]\n'
    )

    def options(self, **over: Any) -> dict[str, Any]:
        payload = {
            "checksum": CHECKSUM_NEW,
            "dependencies_from": ["a"],
            "dependencies_to": ["a"],
        }
        return Kit.options("cargo", "serde", "1.0.200", "1.0.201", {**payload, **over})

    def test_the_lock_block_at_the_old_version_gets_the_new_version_and_checksum(
        self, tmp_path: Path
    ) -> None:
        Kit.put(tmp_path, {"Cargo.lock": self.LOCK, "Cargo.toml": self.TOML})
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        lock = Kit.get(tmp_path, "Cargo.lock")
        assert changed == ["Cargo.lock", "Cargo.toml"]
        assert (
            f'version = "1.0.201"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{CHECKSUM_NEW}"'
            in lock
        )
        assert "1.0.200" in lock, (
            "a git source at the same version is not the registry's crate and is left alone"
        )
        assert lock.count(CHECKSUM_OLD) == 0 and '"0.9.0"' in lock and "c" * 64 in lock

    def test_only_requirements_naming_the_crate_at_the_old_version_move(
        self, tmp_path: Path
    ) -> None:
        Kit.put(tmp_path, {"Cargo.lock": self.LOCK, "Cargo.toml": self.TOML})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        toml = Kit.get(tmp_path, "Cargo.toml")
        assert 'serde = "1.0.201"' in toml
        assert 'serde = { version = "~1.0.201" }' in toml
        assert 'version = "^1.0.201"' in toml and 'features = ["derive"]' in toml
        assert 'tokio = "1.0.200"' in toml, "another crate at the same number is not touched"
        assert 'serde_json = { version = "=1.0.200"' in toml, (
            "another crate's requirement is not touched"
        )

    def test_crlf_endings_stay_crlf(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"Cargo.lock": self.LOCK.replace("\n", "\r\n")})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        text = Kit.get(tmp_path, "Cargo.lock")
        assert "\r\n" in text and text.count("\n") == text.count("\r\n")

    def test_nothing_that_pins_the_old_version_is_refused(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"Cargo.toml": '[dependencies]\nserde = "0.9.0"\n'})
        with pytest.raises(FixRefused, match=r"pins serde 1\.0\.200"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))

    @pytest.mark.parametrize(
        "over",
        [
            {"checksum": "short"},
            {"checksum": "B" * 64},
            {"checksum": None},
            {"dependencies_to": ["a", "b"]},
            {"dependencies_to": "a"},
        ],
    )
    def test_a_payload_that_is_not_what_the_registry_gives_is_refused_before_anything_is_read(
        self, over
    ) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(self.options(**over))

    def test_a_name_that_is_not_a_crate_is_refused(self) -> None:
        options = Kit.options("cargo", "../x", "1.0.0", "1.0.1", {"checksum": CHECKSUM_NEW})
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(options)

    def test_a_link_out_of_the_clone_is_not_followed(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        Kit.put(outside, {"Cargo.lock": self.LOCK})
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "Cargo.lock").symlink_to(outside / "Cargo.lock")
        with pytest.raises(FixRefused):
            DependencyFixer.apply(repo, FixSpec.from_options(self.options()))
        assert CHECKSUM_OLD in Kit.get(outside, "Cargo.lock")


class TestGo:
    MOD = (
        "module example.test/app\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.0\n\nrequire (\n"
        "\tgithub.com/pkg/errors/v2 v0.9.0 // indirect\n\tgithub.com/x/y v1.2.3\n)\n\nreplace github.com/x/y => ./y\n"
    )
    SUM = (
        "github.com/pkg/errors v0.8.1 h1:old81=\ngithub.com/pkg/errors v0.9.0 h1:oldmod=\n"
        "github.com/pkg/errors v0.9.0/go.mod h1:oldgomod=\ngithub.com/x/y v1.2.3 h1:y=\n"
    )

    def options(self, **over: Any) -> dict[str, Any]:
        payload = {"h1": H1, "go_mod_h1": H1_MOD}
        return Kit.options(
            "gomod", "github.com/pkg/errors", "v0.9.0", "v0.9.1", {**payload, **over}
        )

    def test_the_require_and_the_two_sum_lines_move(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"go.mod": self.MOD, "go.sum": self.SUM})
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert changed == ["go.mod", "go.sum"]
        mod, total = Kit.get(tmp_path, "go.mod"), Kit.get(tmp_path, "go.sum")
        assert "require github.com/pkg/errors v0.9.1\n" in mod
        assert "github.com/pkg/errors/v2 v0.9.0 // indirect" in mod, (
            "another module with the same prefix is not touched"
        )
        assert "replace github.com/x/y => ./y" in mod
        assert f"github.com/pkg/errors v0.9.1 {H1}\n" in total
        assert f"github.com/pkg/errors v0.9.1/go.mod {H1_MOD}\n" in total
        assert "v0.9.0 h1:oldmod=" in total and "v0.9.0/go.mod h1:oldgomod=" in total, (
            "the old version's lines stay: another module in the graph may still need them, and `go mod tidy` removes them"
        )
        assert "v0.8.1 h1:old81=" in total and "x/y v1.2.3" in total
        lines = total.splitlines()
        assert (
            lines.index(f"github.com/pkg/errors v0.9.1 {H1}")
            == lines.index("github.com/pkg/errors v0.9.0/go.mod h1:oldgomod=") + 1
        )

    def test_a_sum_that_already_holds_the_new_lines_is_not_given_them_twice(
        self, tmp_path: Path
    ) -> None:
        both = f"github.com/pkg/errors v0.9.1 {H1}\ngithub.com/pkg/errors v0.9.1/go.mod {H1_MOD}\n"
        Kit.put(tmp_path, {"go.mod": self.MOD, "go.sum": self.SUM + both})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert Kit.get(tmp_path, "go.sum").count(f"v0.9.1 {H1}") == 1

    def test_a_require_inside_a_block_moves_too(self, tmp_path: Path) -> None:
        Kit.put(
            tmp_path,
            {"go.mod": "module m\n\nrequire (\n\tgithub.com/pkg/errors v0.9.0 // indirect\n)\n"},
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert "\tgithub.com/pkg/errors v0.9.1 // indirect" in Kit.get(tmp_path, "go.mod")

    def test_a_missing_go_sum_is_not_made_up(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"go.mod": self.MOD})
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options())) == ["go.mod"]
        assert not (tmp_path / "go.sum").exists()

    def test_nothing_that_requires_the_old_version_is_refused(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"go.mod": "module m\n\nrequire github.com/pkg/errors v0.8.1\n"})
        with pytest.raises(FixRefused, match=r"requires github\.com/pkg/errors v0\.9\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))

    @pytest.mark.parametrize(
        "over", [{"h1": "h1:short"}, {"go_mod_h1": "sha256:" + "a" * 64}, {"h1": None}]
    )
    def test_hashes_that_are_not_the_checksum_databases_are_refused(self, over) -> None:
        with pytest.raises(FixRefused, match=r"h1 digests"):
            FixSpec.from_options(self.options(**over))

    def test_a_module_path_that_climbs_is_refused(self) -> None:
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(
                Kit.options(
                    "gomod",
                    "../../x",
                    "v1.0.0",
                    "v1.0.1",
                    {"h1": H1, "go_mod_h1": H1_MOD},
                )
            )


class TestCargoBlockEdgesAndWhatIsReported:
    SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
    CRATE = f'[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "{SOURCE}"\nchecksum = "{CHECKSUM_OLD}"\n'

    @staticmethod
    def options() -> dict[str, Any]:
        payload = {
            "checksum": CHECKSUM_NEW,
            "dependencies_from": ["a"],
            "dependencies_to": ["a"],
        }
        return Kit.options("cargo", "serde", "1.0.200", "1.0.201", payload)

    def test_a_table_after_the_last_package_is_not_part_of_its_block(self, tmp_path: Path) -> None:
        lock = f'version = 3\n\n{self.CRATE}\n[[patch.unused]]\nname = "serde"\nversion = "1.0.200"\nchecksum = "{CHECKSUM_OLD}"\n'
        Kit.put(tmp_path, {"Cargo.lock": lock})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        text = Kit.get(tmp_path, "Cargo.lock")
        assert text.count(f'checksum = "{CHECKSUM_OLD}"') == 1, (
            "the patch table's own checksum stays"
        )
        assert text.index('version = "1.0.201"') < text.index("[[patch.unused]]")
        assert text.endswith(f'version = "1.0.200"\nchecksum = "{CHECKSUM_OLD}"\n')

    def test_a_metadata_table_after_a_package_is_not_part_of_its_block(
        self, tmp_path: Path
    ) -> None:
        lock = f'{self.CRATE}\n[metadata]\nchecksum = "{CHECKSUM_OLD}"\nversion = "1.0.200"\n'
        Kit.put(tmp_path, {"Cargo.lock": lock})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert Kit.get(tmp_path, "Cargo.lock").endswith(
            f'[metadata]\nchecksum = "{CHECKSUM_OLD}"\nversion = "1.0.200"\n'
        )

    def test_a_second_table_after_the_first_one_is_not_part_of_the_block_either(
        self, tmp_path: Path
    ) -> None:
        tail = (
            f'[metadata]\nname = "m"\n\n[extra]\nchecksum = "{CHECKSUM_OLD}"\nversion = "1.0.200"\n'
        )
        Kit.put(tmp_path, {"Cargo.lock": f"{self.CRATE}\n{tail}"})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert Kit.get(tmp_path, "Cargo.lock").endswith(tail)

    def test_the_package_after_the_target_keeps_its_own_checksum_and_version(
        self, tmp_path: Path
    ) -> None:
        other = f'[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "{self.SOURCE}"\nchecksum = "{"c" * 64}"\n'
        other = other.replace('name = "serde"', 'name = "serde_json"')
        Kit.put(tmp_path, {"Cargo.lock": f"{self.CRATE}\n{other}"})
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        text = Kit.get(tmp_path, "Cargo.lock")
        assert text.endswith(
            f'name = "serde_json"\nversion = "1.0.200"\nsource = "{self.SOURCE}"\nchecksum = "{"c" * 64}"\n'
        )

    def test_a_lock_that_pins_nothing_at_the_old_version_is_not_reported_or_rewritten(
        self, tmp_path: Path
    ) -> None:
        lock = self.CRATE.replace("1.0.200", "0.9.0")
        Kit.put(
            tmp_path,
            {"Cargo.lock": lock, "Cargo.toml": '[dependencies]\nserde = "1.0.200"\n'},
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options())) == [
            "Cargo.toml"
        ]
        assert Kit.get(tmp_path, "Cargo.lock") == lock

    @pytest.mark.parametrize(
        ("toml", "moved"),
        [
            ('[dependencies]\nserde = "1.0.200"\n', 'serde = "1.0.201"'),
            (
                '[dependencies]\nserde = { version = "=1.0.200" }\n',
                'version = "=1.0.201"',
            ),
            ('[dependencies.serde]\nversion = "~1.0.200"\n', 'version = "~1.0.201"'),
            ('[workspace.dependencies]\nserde = "^1.0.200"\n', 'serde = "^1.0.201"'),
        ],
    )
    def test_each_way_a_manifest_names_the_crate_is_moved_and_reported(
        self, tmp_path: Path, toml: str, moved: str
    ) -> None:
        Kit.put(tmp_path, {"Cargo.toml": toml})
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options())) == [
            "Cargo.toml"
        ]
        assert moved in Kit.get(tmp_path, "Cargo.toml")

    @pytest.mark.parametrize("value", ["a", ["a", 1], {"a": 1}])
    def test_dependency_lists_that_are_not_lists_of_names_are_refused_as_malformed(
        self, value: Any
    ) -> None:
        payload = {
            "checksum": CHECKSUM_NEW,
            "dependencies_from": ["a"],
            "dependencies_to": value,
        }
        with pytest.raises(FixRefused, match="dependency lists are malformed"):
            FixSpec.from_options(Kit.options("cargo", "serde", "1.0.200", "1.0.201", payload))


class TestRipgrepsRealLock:
    """ripgrep's own Cargo.lock (one commit). anyhow 1.0.104 moves to 1.0.105 with the checksum and dependencies the
    crates.io index records for it (`crates-index-anyhow.jsonl`, the index file as served).
    """

    FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
    LOCK = (FIXES / "fix_captures" / "Cargo.lock.ripgrep").read_text(encoding="utf-8")
    INDEX: ClassVar[list[dict[str, Any]]] = [
        json.loads(line)
        for line in (FIXES / "fix_captures" / "crates-index-anyhow.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]

    def options(self) -> dict[str, Any]:
        new = next(row for row in self.INDEX if row["vers"] == "1.0.105")
        old = next(row for row in self.INDEX if row["vers"] == "1.0.104")
        names = lambda row: sorted({d["name"] for d in row["deps"] if d["kind"] == "normal"})  # noqa: E731
        payload = {
            "checksum": new["cksum"],
            "dependencies_from": names(old),
            "dependencies_to": names(new),
        }
        return Kit.options("cargo", "anyhow", "1.0.104", "1.0.105", payload)

    def test_the_package_block_takes_the_new_version_and_checksum_and_nothing_else_changes(
        self, tmp_path: Path
    ) -> None:
        Kit.put(tmp_path, {"Cargo.lock": self.LOCK})
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options())) == [
            "Cargo.lock"
        ]
        before, after = (
            self.LOCK.splitlines(),
            Kit.get(tmp_path, "Cargo.lock").splitlines(),
        )
        assert len(before) == len(after)
        moved = [(b, a) for b, a in zip(before, after, strict=True) if b != a]
        new = next(row for row in self.INDEX if row["vers"] == "1.0.105")
        assert moved == [
            ('version = "1.0.104"', 'version = "1.0.105"'),
            (
                'checksum = "330a5ed07fa54e4702c9d6c4174f74427fc0ef6e214bbd677ae50a5099946470"',
                f'checksum = "{new["cksum"]}"',
            ),
        ]

    def test_a_real_lock_kept_in_crlf_stays_in_crlf(self, tmp_path: Path) -> None:
        (tmp_path / "Cargo.lock").write_bytes(self.LOCK.replace("\n", "\r\n").encode("utf-8"))
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        raw = (tmp_path / "Cargo.lock").read_bytes()
        assert raw.count(b"\n") == raw.count(b"\r\n") and b'version = "1.0.105"' in raw
