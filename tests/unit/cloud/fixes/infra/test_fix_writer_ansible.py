"""Ansible Galaxy's fix writer: an exact `version:` of the named collection or role in requirements files and an exact
dependency in galaxy.yml move; a range, another collection and an item with no version do not.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT


class Kit:
    @staticmethod
    def options(
        payload: dict[str, Any] | None = None, name: str = "community.general"
    ) -> dict[str, Any]:
        return {
            "ecosystem": "ansible",
            "name": name,
            "from_version": "14.0.0",
            "to_version": "14.0.1",
            "branch": "cordon/fix-community.general-14.0.1",
            "commit_message": "Bump community.general from 14.0.0 to 14.0.1",
            "payload": payload or {},
        }


REQUIREMENTS = """---
collections:
  - name: community.general
    version: "14.0.0"
  - name: community.general_extra
    version: 14.0.0
  - name: ansible.posix
    version: 14.0.0
  - community.general
roles:
  - src: community.general
    version: '14.0.0'  # pinned
  - name: other.role
    version: 14.0.0
"""


class TestAnsible:
    def test_the_named_items_version_moves_in_either_quote_style_and_a_neighbour_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "requirements.yml").write_text(REQUIREMENTS, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "requirements.yml"
        ]
        text = (tmp_path / "requirements.yml").read_text(encoding="utf-8")
        assert (
            text.count("14.0.1") == 2
            and 'version: "14.0.1"' in text
            and "version: '14.0.1'  # pinned" in text
        )
        assert (
            "community.general_extra\n    version: 14.0.0" in text
            and "ansible.posix\n    version: 14.0.0" in text
        )
        assert "other.role\n    version: 14.0.0" in text

    def test_a_range_is_left_as_it_is(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.yml").write_text(
            'collections:\n  - name: community.general\n    version: ">=14.0.0"\n',
            encoding="utf-8",
        )
        with pytest.raises(FixRefused, match=r"pins community\.general 14\.0\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    def test_a_dependency_in_galaxy_yml_moves_and_a_url_source_is_matched_by_its_name(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "galaxy.yml").write_text(
            "namespace: acme\nname: stack\ndependencies:\n  community.general: '14.0.0'\n  ansible.posix: 14.0.0\n",
            encoding="utf-8",
        )
        (tmp_path / "roles").mkdir()
        (tmp_path / "roles" / "requirements.yaml").write_text(
            "- src: https://github.com/community/community.general\n  version: 14.0.0\n",
            encoding="utf-8",
        )
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert changed == ["galaxy.yml", "roles/requirements.yaml"]
        text = (tmp_path / "galaxy.yml").read_text(encoding="utf-8")
        assert "community.general: '14.0.1'" in text and "ansible.posix: 14.0.0" in text

    def test_an_item_with_no_version_is_left_alone_and_the_next_items_version_is_not_taken(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "requirements.yml").write_text(
            "collections:\n  - name: community.general\n  - name: ansible.posix\n    version: 14.0.0\n",
            encoding="utf-8",
        )
        with pytest.raises(FixRefused):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert "ansible.posix\n    version: 14.0.0" in (
            tmp_path / "requirements.yml"
        ).read_text(encoding="utf-8")

    def test_a_payload_with_values_and_a_name_that_is_not_namespace_dot_name_are_refused(
        self,
    ) -> None:
        with pytest.raises(FixRefused, match=r"no place"):
            FixSpec.from_options(Kit.options({"sha256": "x"}))
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(Kit.options(name="../x"))

    def test_the_platforms_empty_payload_is_applied(self, tmp_path: Path) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/ansible.json").read_text(
                encoding="utf-8"
            )
        )
        (tmp_path / "requirements.yml").write_text(REQUIREMENTS, encoding="utf-8")
        DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options(shared["payload"]))
        )
        assert 'version: "14.0.1"' in (tmp_path / "requirements.yml").read_text(
            encoding="utf-8"
        )


class TestRealFile:
    """trailofbits/algo's requirements.yml (`fix_captures/`), whose collections are pinned with `==`."""

    ORIGINAL = (
        ROOT / "tests/unit/cloud/fixes/fix_captures/trailofbits-algo-requirements.yml"
    ).read_bytes()

    def test_an_exactly_pinned_collection_moves_and_every_other_byte_stays(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "requirements.yml").write_bytes(self.ORIGINAL)
        applied = DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert applied == ["requirements.yml"]
        assert self.ORIGINAL.count(b'"==14.0.0"') == 1
        assert (tmp_path / "requirements.yml").read_bytes() == self.ORIGINAL.replace(
            b'"==14.0.0"', b'"==14.0.1"'
        )
