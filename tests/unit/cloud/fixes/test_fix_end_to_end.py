"""A fix end to end: the payload the platform builds from the registry's own answer (the shared files under `payloads/`, byte for
byte the ones the platform's tests hold) is applied by the runner's writer to a real lockfile, and the pin moves with the
registry's values. The two halves cannot drift: change a value on one side and the other side's test fails."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixSpec
from support import ROOT

SHARED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "payloads"


class Kit:
    @staticmethod
    def shared(ecosystem: str) -> dict:
        return json.loads((SHARED / f"{ecosystem}.json").read_text(encoding="utf-8"))

    @staticmethod
    def options(ecosystem: str) -> dict:
        document = Kit.shared(ecosystem)
        return {
            "ecosystem": ecosystem,
            "name": document["name"],
            "from_version": document["from_version"],
            "to_version": document["to_version"],
            "branch": f"cordon/fix-{document['name'].replace('/', '-')}-{document['to_version']}",
            "commit_message": f"Bump {document['name']} from {document['from_version']} to {document['to_version']}",
            "payload": document["payload"],
        }


class TestEndToEnd:
    def test_cargo(self, tmp_path: Path) -> None:
        document = Kit.shared("cargo")
        (tmp_path / "Cargo.lock").write_text(
            'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.199"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "'
            + "0"
            * 64
            + '"\n'
            'dependencies = [\n "serde_derive",\n]\n',
            encoding="utf-8",
        )
        (tmp_path / "Cargo.toml").write_text(
            '[dependencies]\nserde = "1.0.199"\n', encoding="utf-8"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("cargo"))) == [
            "Cargo.lock",
            "Cargo.toml",
        ]
        lock = (tmp_path / "Cargo.lock").read_text(encoding="utf-8")
        assert f'version = "{document["to_version"]}"' in lock
        assert f'checksum = "{document["payload"]["checksum"]}"' in lock
        assert 'serde = "1.0.200"' in (tmp_path / "Cargo.toml").read_text(encoding="utf-8")

    def test_go(self, tmp_path: Path) -> None:
        document = Kit.shared("gomod")
        name, old, new = document["name"], document["from_version"], document["to_version"]
        (tmp_path / "go.mod").write_text(
            f"module example.test/app\n\nrequire {name} {old}\n", encoding="utf-8"
        )
        (tmp_path / "go.sum").write_text(
            f"{name} {old} h1:old=\n{name} {old}/go.mod h1:oldmod=\n", encoding="utf-8"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gomod"))) == [
            "go.mod",
            "go.sum",
        ]
        total = (tmp_path / "go.sum").read_text(encoding="utf-8")
        assert f"{name} {new} {document['payload']['h1']}\n" in total
        assert f"{name} {new}/go.mod {document['payload']['go_mod_h1']}\n" in total

    def test_composer(self, tmp_path: Path) -> None:
        document = Kit.shared("composer")
        payload = document["payload"]
        lock = {
            "packages": [
                {
                    "name": document["name"],
                    "version": document["from_version"],
                    "source": {
                        "type": "git",
                        "url": "https://github.com/Seldaek/monolog.git",
                        "reference": "0" * 40,
                    },
                    "dist": {
                        "type": "zip",
                        "url": "https://api.github.com/x",
                        "reference": "0" * 40,
                        "shasum": "",
                    },
                }
            ]
        }
        (tmp_path / "composer.lock").write_text(json.dumps(lock, indent=4) + "\n", encoding="utf-8")
        (tmp_path / "composer.json").write_text(
            json.dumps({"require": {document["name"]: "^2.8"}}), encoding="utf-8"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("composer"))) == [
            "composer.lock"
        ]
        entry = json.loads((tmp_path / "composer.lock").read_text(encoding="utf-8"))["packages"][0]
        assert entry["version"] == document["to_version"]
        assert entry["dist"]["reference"] == payload["reference"] == entry["source"]["reference"]
        assert entry["dist"]["url"] == payload["dist_url"]

    @pytest.mark.parametrize("ecosystem", ["cargo", "gomod", "composer"])
    def test_the_shared_payload_passes_the_writers_own_checks(self, ecosystem: str) -> None:
        assert (
            FixSpec.from_options(Kit.options(ecosystem)).payload == Kit.shared(ecosystem)["payload"]
        )
