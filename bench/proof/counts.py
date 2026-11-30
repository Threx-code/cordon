"""The detector and rule counts a snapshot loads (the registration check): the engine's detectors by class and id, and the
built-in rule packs' rule ids, each as a count and the first sixteen hex characters of the sha256 of the sorted names.

    python -I bench/proof/counts.py [--old-paths]

Run it on a snapshot (the source tree on the path, or an installed wheel) and again on another, and compare the two lines: a
detector or a rule that failed to register is a different count and a different hash. For a snapshot from before the 0.7.0
restructure, `--old-paths` installs `bench/proof/oldpaths.py` first so its old module names resolve."""

from __future__ import annotations

import hashlib
import sys


class Counts:
    @staticmethod
    def digest(names: list[str]) -> str:
        return hashlib.sha256("\n".join(names).encode()).hexdigest()[:16]

    @staticmethod
    def detector_ids() -> list[str]:
        """`Class:id` of every detector the default scanner runs, sorted."""
        from cordon_scanner import Scanner
        from cordon_scanner.foundation.config.settings import Config

        scanner = Scanner(Config.default().with_overrides(use_cache=False))
        return sorted(
            f"{type(item).__name__}:{getattr(item, 'id', '')}" for item in scanner._engine.detectors
        )

    @staticmethod
    def rule_ids() -> list[str]:
        """The id of every rule of the built-in packs, sorted."""
        from cordon_scanner.rules.loader import RuleLoader

        return sorted(rule.id for pack in RuleLoader.load_builtin() for rule in pack.rules)

    @classmethod
    def lines(cls) -> list[str]:
        detectors, rules = cls.detector_ids(), cls.rule_ids()
        return [
            f"detectors {len(detectors)} sha {cls.digest(detectors)}",
            f"rules {len(rules)} sha {cls.digest(rules)}",
        ]

    @classmethod
    def main(cls, argv: list[str]) -> int:
        if "--old-paths" in argv:
            from bench.proof.oldpaths import Moved

            Moved.install()
        print("\n".join(cls.lines()))
        return 0


if __name__ == "__main__":
    sys.exit(Counts.main(sys.argv[1:]))
