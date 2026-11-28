"""The Maven and Cargo fix writers on whole files built here: what is left byte for byte as it was, and what a single
replacement touches and what it leaves."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec

OLD = "a" * 64
NEW = "b" * 64


class Spec:
    @staticmethod
    def maven() -> FixSpec:
        return FixSpec.from_options(
            {
                "ecosystem": "maven",
                "name": "org.acme:lib",
                "from_version": "1.0",
                "to_version": "2.0",
                "branch": "cordon/fix-lib",
                "commit_message": "Bump org.acme:lib",
                "payload": {},
            }
        )

    @staticmethod
    def cargo(**payload: Any) -> FixSpec:
        return FixSpec.from_options(
            {
                "ecosystem": "cargo",
                "name": "serde",
                "from_version": "1.0.0",
                "to_version": "1.0.1",
                "branch": "cordon/fix-serde",
                "commit_message": "Bump serde",
                "payload": {
                    "checksum": NEW,
                    "dependencies_from": [],
                    "dependencies_to": [],
                    **payload,
                },
            }
        )


class TestMavenReplacesOnlyWhatItMust:
    def dependency(
        self, group: str, artifact: str, version: str | None, extra: str = ""
    ) -> str:
        tag = f"<version>{version}</version>" if version else ""
        return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{tag}{extra}</dependency>"

    def apply(self, tmp_path: Path, pom: str) -> str:
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        DependencyFixer.apply(tmp_path, Spec.maven())
        return (tmp_path / "pom.xml").read_text(encoding="utf-8")

    def test_every_other_dependency_is_left_exactly_as_written(
        self, tmp_path: Path
    ) -> None:
        mine = self.dependency("org.acme", "lib", "1.0")
        others = [
            self.dependency("org.acme", "other", "1.0"),
            self.dependency("org.other", "lib", "1.0"),
            self.dependency("org.acme", "lib", None),
            self.dependency("org.acme", "lib", "${held}"),
            self.dependency("org.acme", "lib", "3.0"),
        ]
        pom = (
            "<project><properties><held>9.9</held></properties><dependencies>"
            + "".join([mine, *others])
            + "</dependencies></project>"
        )
        assert self.apply(tmp_path, pom) == pom.replace(
            mine, mine.replace("1.0", "2.0")
        )

    def test_only_the_first_version_tag_of_the_dependency_is_changed(
        self, tmp_path: Path
    ) -> None:
        pom = (
            "<project>"
            + self.dependency(
                "org.acme", "lib", "1.0", "<!-- <version>1.0</version> -->"
            )
            + "</project>"
        )
        assert self.apply(tmp_path, pom) == pom.replace(
            "<version>1.0</version>", "<version>2.0</version>", 1
        )

    def test_only_the_first_place_that_holds_a_property_is_changed(
        self, tmp_path: Path
    ) -> None:
        pom = (
            "<project><properties><held>1.0</held></properties>"
            "<profiles><profile><properties><held>1.0</held></properties></profile></profiles>"
            "<dependencies>"
            + self.dependency("org.acme", "lib", "${held}")
            + "</dependencies></project>"
        )
        assert self.apply(tmp_path, pom) == pom.replace(
            "<held>1.0</held>", "<held>2.0</held>", 1
        )

    def test_a_property_that_holds_another_version_is_no_reason_to_refuse_a_literal_move_elsewhere(
        self, tmp_path: Path
    ) -> None:
        pom = (
            "<project><properties><held>9.9</held></properties><dependencies>"
            + self.dependency("org.acme", "lib", "1.0")
            + self.dependency("org.acme", "lib", "${held}")
            + self.dependency("org.acme", "lib", "${held}")
            + "</dependencies></project>"
        )
        moved = self.apply(tmp_path, pom)
        assert (
            moved.count("<version>2.0</version>") == 1 and moved.count("${held}") == 2
        )

    def test_a_shared_property_that_holds_the_old_version_is_still_refused(
        self, tmp_path: Path
    ) -> None:
        pom = (
            "<project><properties><held>1.0</held></properties><dependencies>"
            + self.dependency("org.acme", "lib", "${held}")
            + self.dependency("org.acme", "other", "${held}")
            + "</dependencies></project>"
        )
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        with pytest.raises(FixRefused, match="other places use too"):
            DependencyFixer.apply(tmp_path, Spec.maven())


class TestCargoLocksAndManifests:
    def lock(self, extra_before: str = "", tail: str = "", newline: str = "\n") -> str:
        text = (
            f'{extra_before}[[package]]\nname = "serde"\nversion = "1.0.0"\n'
            f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{OLD}"\n{tail}'
        )
        return text.replace("\n", newline)

    def apply(self, tmp_path: Path, lock: str, manifest: str | None = None) -> None:
        (tmp_path / "Cargo.lock").write_bytes(lock.encode())
        if manifest is not None:
            (tmp_path / "Cargo.toml").write_bytes(manifest.encode())
        DependencyFixer.apply(tmp_path, Spec.cargo())

    def test_a_table_after_the_last_package_ends_its_block_and_is_not_edited(
        self, tmp_path: Path
    ) -> None:
        tail = f'\n[metadata]\nchecksum = "{OLD}"\nversion = "1.0.0"\n\n[patch]\n'
        self.apply(tmp_path, self.lock(tail=tail))
        assert (tmp_path / "Cargo.lock").read_text(encoding="utf-8") == self.lock(
            tail=tail
        ).replace(OLD, NEW, 1).replace('version = "1.0.0"', 'version = "1.0.1"', 1)

    def test_a_table_line_just_before_a_package_is_not_part_of_its_block(
        self, tmp_path: Path
    ) -> None:
        before = f'[metadata]\nchecksum = "{OLD}"\n'
        self.apply(tmp_path, self.lock(extra_before=before))
        assert (tmp_path / "Cargo.lock").read_text(encoding="utf-8").startswith(before)

    def test_a_table_right_after_the_package_header_ends_the_block_at_once(
        self, tmp_path: Path
    ) -> None:
        lock = (
            f'[[package]]\n[odd]\nname = "serde"\nversion = "1.0.0"\nsource = "sparse+https://index.crates.io/"\nchecksum = "{OLD}"\n'
            + self.lock()
        )
        self.apply(tmp_path, lock)
        text = (tmp_path / "Cargo.lock").read_text(encoding="utf-8")
        assert (
            text.startswith("[[package]]\n[odd]\n")
            and text.count(OLD) == 1
            and text.count(NEW) == 1
        )

    def test_a_lock_and_a_manifest_in_crlf_stay_in_crlf_and_gain_no_stray_carriage_return(
        self, tmp_path: Path
    ) -> None:
        manifest = '[package]\nname = "app"\n\n[dependencies]\nserde = "1.0.0" # pinned\nother = "1.0.0"\n'
        self.apply(tmp_path, self.lock(newline="\r\n"), manifest.replace("\n", "\r\n"))
        lock = (tmp_path / "Cargo.lock").read_bytes()
        toml = (tmp_path / "Cargo.toml").read_bytes()
        assert (
            lock
            == self.lock(newline="\r\n")
            .replace(OLD, NEW)
            .replace("1.0.0", "1.0.1")
            .encode()
        )
        assert (
            toml
            == manifest.replace('serde = "1.0.0"', 'serde = "1.0.1"')
            .replace("\n", "\r\n")
            .encode()
        )
