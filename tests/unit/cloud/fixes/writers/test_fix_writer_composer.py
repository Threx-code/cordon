"""Composer's fix writer: the lock entry moves (version, reference, dist), the manifest is never edited, and an exact pin in the
manifest is refused because its content hash is recorded in the lock."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec

OLD_REF, NEW_REF = "a" * 40, "b" * 40
DIST = "https://api.github.com/repos/monolog/monolog/zipball/" + NEW_REF


class Kit:
    @staticmethod
    def options(**over: Any) -> dict[str, Any]:
        payload = {
            "reference": NEW_REF,
            "dist_url": DIST,
            "shasum": "",
            "requires_from": {"php": ">=7"},
            "requires_to": {"php": ">=7"},
        }
        payload.update(over)
        return {
            "ecosystem": "composer",
            "name": "monolog/monolog",
            "from_version": "2.8.0",
            "to_version": "2.9.1",
            "branch": "cordon/fix-monolog-2.9.1",
            "commit_message": "Bump monolog/monolog from 2.8.0 to 2.9.1",
            "payload": payload,
        }

    @staticmethod
    def lock() -> str:
        document = {
            "content-hash": "abc",
            "packages": [
                {
                    "name": "monolog/monolog",
                    "version": "2.8.0",
                    "source": {
                        "type": "git",
                        "url": "https://github.com/Seldaek/monolog.git",
                        "reference": OLD_REF,
                    },
                    "dist": {
                        "type": "zip",
                        "url": "https://api.github.com/repos/Seldaek/monolog/zipball/" + OLD_REF,
                        "reference": OLD_REF,
                        "shasum": "",
                    },
                },
                {"name": "psr/log", "version": "2.8.0", "source": {"reference": "c" * 40}},
            ],
            "packages-dev": [{"name": "monolog/monolog", "version": "1.0.0"}],
        }
        return json.dumps(document, indent=4) + "\n"


class TestComposer:
    def test_the_entry_at_the_old_version_moves_and_nothing_else(self, tmp_path: Path) -> None:
        (tmp_path / "composer.lock").write_text(Kit.lock(), encoding="utf-8")
        (tmp_path / "composer.json").write_text(
            json.dumps({"require": {"monolog/monolog": "^2.8"}}), encoding="utf-8"
        )
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert changed == ["composer.lock"]
        text = (tmp_path / "composer.lock").read_text(encoding="utf-8")
        document = json.loads(text)
        entry = document["packages"][0]
        assert entry["version"] == "2.9.1" and entry["source"]["reference"] == NEW_REF
        assert entry["dist"] == {"type": "zip", "url": DIST, "reference": NEW_REF, "shasum": ""}
        assert document["packages"][1]["version"] == "2.8.0", (
            "another package at the same number is not touched"
        )
        assert (
            document["packages-dev"][0]["version"] == "1.0.0" and document["content-hash"] == "abc"
        )
        assert text.endswith("\n") and '\n    "packages"' in text, (
            "the file's own indentation and newline are kept"
        )

    def test_the_manifest_is_never_edited(self, tmp_path: Path) -> None:
        (tmp_path / "composer.lock").write_text(Kit.lock(), encoding="utf-8")
        manifest = json.dumps({"require": {"monolog/monolog": "~2.8.0"}})
        (tmp_path / "composer.json").write_text(manifest, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "composer.json").read_text(encoding="utf-8") == manifest

    @pytest.mark.parametrize("pin", ["2.8.0", "=2.8.0", "v2.8.0"])
    def test_an_exact_pin_in_the_manifest_is_refused_with_the_command_to_run(
        self, tmp_path: Path, pin: str
    ) -> None:
        (tmp_path / "composer.lock").write_text(Kit.lock(), encoding="utf-8")
        (tmp_path / "composer.json").write_text(
            json.dumps({"require": {"monolog/monolog": pin}}), encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"composer require monolog/monolog:2\.9\.1"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (
            json.loads((tmp_path / "composer.lock").read_text(encoding="utf-8"))["packages"][0][
                "version"
            ]
            == "2.8.0"
        )

    def test_a_lock_without_the_package_at_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "composer.lock").write_text(json.dumps({"packages": []}), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"holds monolog/monolog 2\.8\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "over",
        [
            {"reference": "short"},
            {"reference": "B" * 40},
            {"shasum": "zz"},
            {"dist_url": "http://api.github.com/x"},
            {"dist_url": "https://evil.example/x"},
            {"dist_url": DIST + "?x=1"},
            {"dist_url": "https://u:p@api.github.com/x"},
            {"requires_to": {"php": ">=8"}},
            {"requires_from": "x"},
        ],
    )
    def test_a_payload_that_is_not_what_the_registry_gives_is_refused(self, over) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(**over))

    def test_a_name_that_is_not_vendor_slash_package_is_refused(self) -> None:
        bad = Kit.options()
        bad["name"] = "../x"
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(bad)
