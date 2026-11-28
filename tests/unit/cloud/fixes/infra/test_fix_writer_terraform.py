"""Terraform's fix writer: a provider's lock entry takes the new version and the hashes the fix carries (when its constraints
admit the version), an exact pin in a `.tf` file moves, a range and another provider or module do not. The repository files
are written to Terraform's documented format (a real `.terraform.lock.hcl` is requested); the hashes are the platform's own
fixture, derived from the captured provider zip."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fix_writers.infra.terraform import Constraints
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

SHARED = json.loads(
    (ROOT / "tests/unit/cloud/fixes/payloads/terraform.json").read_text(encoding="utf-8")
)
HASHES = SHARED["payload"]["hashes"]


class Kit:
    @staticmethod
    def options(
        name: str = "hashicorp/null", payload: dict[str, Any] | None = None, **over: Any
    ) -> dict[str, Any]:
        return {
            "ecosystem": "terraform",
            "name": name,
            "from_version": "3.2.0",
            "to_version": "3.2.1",
            "branch": "cordon/fix-null-3.2.1",
            "commit_message": "Bump null from 3.2.0 to 3.2.1",
            "payload": SHARED["payload"] if payload is None else payload,
            **over,
        }


LOCK = """# This file is maintained automatically by "terraform init".
provider "registry.terraform.io/hashicorp/null" {
  version     = "3.2.0"
  constraints = "~> 3.2"
  hashes = [
    "h1:%s",
    "zh:%s",
  ]
}

provider "registry.terraform.io/hashicorp/random" {
  version     = "3.2.0"
  constraints = "3.2.0"
  hashes = [
    "h1:%s",
  ]
}
"""
LOCK = (
    LOCK.replace("h1:%s", "h1:" + "A" * 43 + "=", 1)
    .replace("zh:%s", "zh:" + "0" * 64, 1)
    .replace("h1:%s", "h1:" + "B" * 43 + "=", 1)
)

TF = """terraform {
  required_providers {
    null = {
      source  = "hashicorp/null"
      version = "3.2.0"
    }
    random = { source = "registry.terraform.io/hashicorp/random", version = "3.2.0" }
    other = {
      source  = "hashicorp/other"
      version = "3.2.0"
    }
  }
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "= 3.2.0"
  providers = {
    aws = aws.east
  }
}

module "range" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 3.2"
}
"""


class TestProviders:
    def test_the_lock_entry_takes_the_version_and_the_new_hashes_and_the_other_provider_is_left(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".terraform.lock.hcl").write_text(LOCK, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            ".terraform.lock.hcl"
        ]
        text = (tmp_path / ".terraform.lock.hcl").read_text(encoding="utf-8")
        assert (
            '  version     = "3.2.1"\n  constraints = "~> 3.2"\n  hashes = [\n'
            + "".join(f'    "{h}",\n' for h in HASHES)
            + "  ]\n}"
            in text
        )
        assert (
            'version     = "3.2.0"\n  constraints = "3.2.0"' in text
            and "B" * 43 in text
            and "A" * 43 not in text
        )

    def test_constraints_that_do_not_admit_the_version_refuse_the_entry_and_write_nothing(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".terraform.lock.hcl").write_text(
            LOCK.replace("~> 3.2", "= 3.2.0"), encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"constraints \(= 3\.2\.0\) do not admit 3\.2\.1"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert "~>" not in (tmp_path / ".terraform.lock.hcl").read_text(encoding="utf-8")

    @pytest.mark.parametrize("spelling", ["3.2.0", "= 3.2.0", "=3.2.0"])
    def test_an_exact_pin_with_a_lock_moves_the_locks_constraint_with_it(
        self, tmp_path: Path, spelling: str
    ) -> None:
        (tmp_path / ".terraform.lock.hcl").write_text(
            LOCK.replace("~> 3.2", spelling), encoding="utf-8"
        )
        (tmp_path / "versions.tf").write_text(TF, encoding="utf-8")
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert sorted(changed) == [".terraform.lock.hcl", "versions.tf"]
        lock = (tmp_path / ".terraform.lock.hcl").read_text(encoding="utf-8")
        assert (
            f'constraints = "{spelling.replace("3.2.0", "3.2.1")}"' in lock
            and 'version     = "3.2.1"' in lock
        )
        assert 'version = "3.2.1"' in (tmp_path / "versions.tf").read_text(encoding="utf-8")

    def test_an_exact_lock_constraint_with_no_pin_to_move_with_it_is_still_refused_and_nothing_is_written(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".terraform.lock.hcl").write_text(
            LOCK.replace("~> 3.2", "3.2.0"), encoding="utf-8"
        )
        (tmp_path / "versions.tf").write_text(
            TF.replace("hashicorp/null", "hashicorp/other"), encoding="utf-8"
        )
        before = (tmp_path / "versions.tf").read_text(encoding="utf-8")
        with pytest.raises(FixRefused, match=r"do not admit 3\.2\.1"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "versions.tf").read_text(encoding="utf-8") == before

    def test_an_exact_pin_in_required_providers_moves_in_both_spellings_and_another_source_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "versions.tf").write_text(TF, encoding="utf-8")
        (tmp_path / "other").mkdir()
        (tmp_path / "other" / "main.tf").write_text(
            TF.replace("hashicorp/null", "hashicorp/nope"), encoding="utf-8"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "versions.tf"
        ]
        text = (tmp_path / "versions.tf").read_text(encoding="utf-8")
        assert 'source  = "hashicorp/null"\n      version = "3.2.1"' in text
        assert (
            'source  = "hashicorp/other"\n      version = "3.2.0"' in text and '"= 3.2.0"' in text
        )

    def test_a_one_line_provider_block_moves(self, tmp_path: Path) -> None:
        (tmp_path / "versions.tf").write_text(TF, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("hashicorp/random")))
        assert (
            'random = { source = "registry.terraform.io/hashicorp/random", version = "3.2.1" }'
            in (tmp_path / "versions.tf").read_text(encoding="utf-8")
        )

    @pytest.mark.parametrize(
        "payload",
        [
            {},
            {"hashes": []},
            {"hashes": ["sha1:abc"]},
            {"hashes": ["h1:short"]},
            {"hashes": [HASHES[0]], "extra": 1},
        ],
    )
    def test_hashes_that_are_not_a_providers_are_refused(self, payload: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(payload=payload))

    def test_a_directory_in_the_way_of_the_lock_file_or_nothing_that_pins_it_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "main.tf").write_text('provider "null" {}\n', encoding="utf-8")
        with pytest.raises(FixRefused, match=r"no Terraform file here pins hashicorp/null 3\.2\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))


class TestModules:
    def test_a_registry_modules_exact_pin_moves_with_or_without_the_equals_sign_and_a_range_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "main.tf").write_text(TF, encoding="utf-8")
        DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options("terraform-aws-modules/vpc/aws", payload={}))
        )
        text = (tmp_path / "main.tf").read_text(encoding="utf-8")
        assert 'version = "3.2.1"\n  providers = {' in text and 'version = "~> 3.2"' in text

    def test_a_module_fix_with_values_is_refused(self) -> None:
        with pytest.raises(FixRefused, match="no values"):
            FixSpec.from_options(
                Kit.options("terraform-aws-modules/vpc/aws", payload={"hashes": [HASHES[0]]})
            )


class TestConstraints:
    @pytest.mark.parametrize(
        ("constraints", "version", "admitted"),
        [
            ("~> 3.2", "3.2.1", True),
            ("~> 3.2", "3.9.0", True),
            ("~> 3.2", "4.0.0", False),
            ("~> 3.2.0", "3.2.5", True),
            ("~> 3.2.0", "3.3.0", False),
            (">= 1.0, < 2.0", "1.5.0", True),
            (">= 1.0, < 2.0", "2.0.0", False),
            ("3.2.1", "3.2.1", True),
            ("= 3.2.0", "3.2.1", False),
            ("!= 3.2.1", "3.2.1", False),
            ("garbage", "3.2.1", False),
            ("~> 3.2", "3.2.1-beta", False),
        ],
    )
    def test_each_operator_reads_as_terraform_reads_it(
        self, constraints: str, version: str, admitted: bool
    ) -> None:
        assert Constraints.admits(constraints, version) is admitted
