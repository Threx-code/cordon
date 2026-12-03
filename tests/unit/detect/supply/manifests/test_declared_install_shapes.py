"""The three install-hook shapes that have a declared package behind them, each told apart from a hook that is merely unusual."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.supply.manifests.declared_install_shapes import DeclaredInstallShapes

SHAPES = DeclaredInstallShapes


class TestTheShapes:
    @pytest.mark.parametrize(
        ("command", "declared", "rule"),
        [
            ("bip40", {"bip40": "^1.0.0"}, SHAPES.DECLARED_COMMAND),
            ("npm install toastr@2.1.5", {"toastr": "^2.1.4"}, SHAPES.PIN_DRIFT),
            ("npm install toastr@2.1.4 helper@1.0.0", {"toastr": "^2.1.4"}, SHAPES.PIN_EXTRA),
            ("node-gyp rebuild && bip40", {"bip40": "^1.0.0"}, SHAPES.DECLARED_COMMAND),
        ],
    )
    def test_each_shape_has_its_rule(self, command: str, declared: dict, rule: str) -> None:
        assert SHAPES.of(command, {}, declared) == rule

    @pytest.mark.parametrize(
        ("command", "declared"),
        [
            # A pin of a declared dependency at the declared version is the package's own install.
            ("npm install toastr@2.1.4", {"toastr": "^2.1.4"}),
            # A pin nothing declares stays the general rule: there is no declared package behind it.
            ("npm install toastr@2.1.4", {}),
            # An interpreter runs whatever file it is handed, whatever a dependency is called.
            ("node lib/utils/support.js", {"@types/node": "^20.0.0"}),
            ("bun x.ts", {"bun": "^1.0.0"}),
            # A popular tool's command is judged by where its package comes from, not by this rule.
            ("gulp", {"gulp": "github:someone/gulp"}),
            ("webpack", {}),
            # Another step that is not a build step: the hook is not this shape alone.
            ("bip40 && touch ~/.marker", {"bip40": "^1.0.0"}),
            ("rm -rf ../../src", {}),
        ],
    )
    def test_anything_else_is_not_a_shape(self, command: str, declared: dict) -> None:
        assert SHAPES.of(command, {}, declared) is None
