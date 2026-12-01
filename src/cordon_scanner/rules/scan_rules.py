"""The rules a scan runs: the built-in packs and the operator's own (`--rules`, `rules.extra`), each operator pack's
samples run first.

Every engine a scan builds takes its rules from here: the parent's and each worker's. A worker that built its engine
from the configuration alone had the built-in packs only, so an operator's pack matched nothing in a spawned or
fork-server worker (every scan on Windows) and nothing said so.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cordon_scanner.foundation.config.settings import Config
    from cordon_scanner.rules.loader import RuleSet


class ScanRules:
    """The rule set for one configuration."""

    @staticmethod
    def of(config: Config) -> RuleSet:
        from cordon_scanner.rules.loader import RuleLoader, RuleSet

        packs = list(RuleLoader.load_builtin())
        for path in config.extra_rule_paths:
            packs.append(ScanRules._operator_pack(RuleLoader(), path))
        return RuleSet(packs)

    @staticmethod
    def _operator_pack(loader, path: str):  # type: ignore[no-untyped-def]
        """One operator pack, refused when its own samples fail: a pack that fails them would load and report
        nothing while the scan looks healthy."""
        from cordon_scanner.foundation.errors import RulePackError
        from cordon_scanner.rules.tester import RuleTester

        pack = loader.load_file(path)
        failures = RuleTester.run(pack)
        if failures:
            first = failures[0]
            raise RulePackError(
                f"{path}: {first.rule_id} fails its own {first.kind} sample: {first.detail}",
                hint="Run `cordon-scanner rules test` on the pack to see every failing sample.",
            )
        return pack


__all__ = ["ScanRules"]
