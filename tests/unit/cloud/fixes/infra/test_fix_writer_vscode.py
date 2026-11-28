"""The editor-extension fix writer: an exact `publisher.name@version` pin in a dev container moves, in the case it was written;
a pin at another version, an id with no version and another extension do not. The dev container files are written to the
format's documentation (a real one is requested): the version list the fix is built from is a real Open VSX answer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

SHARED = json.loads(
    (ROOT / "tests/unit/cloud/fixes/payloads/vscode.json").read_text(encoding="utf-8")
)

DEVCONTAINER = """// A dev container (comments are allowed in this file)
{
  "name": "app",
  "customizations": {
    "vscode": {
      "extensions": [
        "dracula-theme.theme-dracula@2.24.2", // the theme
        "Dracula-Theme.Theme-Dracula-Extra@2.24.2",
        "dracula-theme.theme-dracula",
        'ms-python.python@2.24.2',
        "dracula-theme.theme-dracula@2.24.20"
      ]
    }
  }
}
"""


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ecosystem": "vscode",
            "name": SHARED["name"],
            "from_version": SHARED["from_version"],
            "to_version": SHARED["to_version"],
            "branch": "cordon/fix-theme-dracula-2.25.1",
            "commit_message": "Bump theme-dracula from 2.24.2 to 2.25.1",
            "payload": SHARED["payload"] if payload is None else payload,
        }


class TestVscode:
    def test_the_exact_pin_moves_and_every_other_line_stays_as_written(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".devcontainer").mkdir()
        path = tmp_path / ".devcontainer" / "devcontainer.json"
        path.write_text(DEVCONTAINER, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            ".devcontainer/devcontainer.json"
        ]
        text = path.read_text(encoding="utf-8")
        assert '"dracula-theme.theme-dracula@2.25.1", // the theme' in text
        assert (
            '"Dracula-Theme.Theme-Dracula-Extra@2.24.2"' in text
            and "'ms-python.python@2.24.2'" in text
        )
        assert '"dracula-theme.theme-dracula",' in text and "theme-dracula@2.24.20" in text
        assert text.replace("2.25.1", "2.24.2", 1) == DEVCONTAINER

    def test_the_id_is_matched_without_case_and_written_as_it_was(self, tmp_path: Path) -> None:
        (tmp_path / ".devcontainer.json").write_text(
            '{"extensions": ["Dracula-Theme.THEME-dracula@2.24.2"]}\n', encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / ".devcontainer.json").read_text(
            encoding="utf-8"
        ) == '{"extensions": ["Dracula-Theme.THEME-dracula@2.25.1"]}\n'

    def test_nothing_that_pins_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "devcontainer.json").write_text(
            '{"extensions": ["dracula-theme.theme-dracula"]}\n', encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"pins dracula-theme\.theme-dracula@2\.24\.2"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize("name", ["../x.y", "nopublisher", "a.b c"])
    def test_a_name_that_is_not_an_extension_id_is_refused(self, name: str) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options({**Kit.options(), "name": name})

    def test_a_payload_with_values_is_refused(self) -> None:
        with pytest.raises(FixRefused, match="no values"):
            FixSpec.from_options(Kit.options({"sha256": "x"}))


class TestWhichFilesAreDevContainers:
    PIN = '{"extensions": ["dracula-theme.theme-dracula@2.24.2"]}\n'

    @pytest.mark.parametrize("name", ["devcontainer.json", ".devcontainer.json"])
    def test_the_two_names_dev_containers_are_known_by_are_read(
        self, tmp_path: Path, name: str
    ) -> None:
        (tmp_path / name).write_text(self.PIN, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [name]

    @pytest.mark.parametrize(
        "name",
        [
            "xdevcontainer.json",
            "devcontainer.jsonc.bak",
            "my.devcontainer.json",
            "devcontainerxjson",
        ],
    )
    def test_a_file_that_only_looks_like_one_is_not_read(self, tmp_path: Path, name: str) -> None:
        (tmp_path / name).write_text(self.PIN, encoding="utf-8")
        with pytest.raises(FixRefused, match="no dev container"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / name).read_text(encoding="utf-8") == self.PIN
