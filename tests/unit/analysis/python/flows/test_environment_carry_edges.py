"""Whether a helper reads a mapping only by key, so handing it the environment hands over no more than the keys it asks for (`analysis/python/data_flows.py`)."""

from __future__ import annotations

import ast

import pytest

from cordon_scanner.analysis.python.data_flows import EnvironmentCarry


class _Kit:
    @staticmethod
    def keyed_only(source: str, name: str = "f", param: str | None = "env") -> bool:
        tree = ast.parse(source)
        functions = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}

        def whole(node: ast.AST) -> bool:
            return isinstance(node, ast.Attribute) and node.attr == "environ"

        return EnvironmentCarry._reads_keys_only(functions[name], param, functions, whole, set())


class TestKeyedUse:
    @pytest.mark.parametrize(
        "body",
        [
            "return env['A']",
            "return env.get('A')",
            "return 'A' in env",
            "return env is None",
            "env = os.environ if env is None else env\n    return env['A']",
            "env = env or os.environ\n    return env['A']",
            "env = os.environ\n    return env['A']",
        ],
    )
    def test_a_helper_that_reads_one_key_at_a_time_is_keyed_only(self, body: str) -> None:
        assert _Kit.keyed_only(f"def f(env):\n    {body}\n") is True

    @pytest.mark.parametrize(
        "body",
        [
            "return env",
            "return dict(env)",
            "return list(env)",
            "return 'A' not in env and 'B' > env",
            "env = other\n    return env['A']",
            "env = other or env\n    return env['A']",
            "x = env or os.environ\n    return x['A']",
            "x = env if env else os.environ\n    return x['A']",
            "env: dict = {}\n    return env['A']",
            "del env",
        ],
    )
    def test_a_helper_that_returns_spreads_or_replaces_the_mapping_is_not(self, body: str) -> None:
        assert _Kit.keyed_only(f"def f(env):\n    {body}\n") is False

    def test_a_parameter_the_call_does_not_bind_is_not_keyed_only(self) -> None:
        assert _Kit.keyed_only("def f(env):\n    return env['A']\n", param=None) is False


class TestHandedOn:
    def test_a_mapping_handed_to_a_helper_of_the_file_that_reads_keys_only_stays_keyed(
        self,
    ) -> None:
        source = "def g(m):\n    return m['A']\ndef f(env):\n    return g(env)\n"
        assert _Kit.keyed_only(source) is True

    def test_a_mapping_handed_by_keyword_or_method_call_follows_the_bound_parameter(self) -> None:
        source = (
            "def g(m, *, extra=None):\n    return dict(extra)\n"
            "def f(env):\n    return g(1, extra=env)\n"
        )
        assert _Kit.keyed_only(source) is False
        source = "def g(m):\n    return m['A']\ndef f(env):\n    return g(m=env)\n"
        assert _Kit.keyed_only(source) is True

    def test_a_mapping_handed_to_a_helper_that_spreads_it_or_to_one_the_file_cannot_see_is_not(
        self,
    ) -> None:
        assert (
            _Kit.keyed_only("def g(m):\n    return dict(m)\ndef f(env):\n    return g(env)\n")
            is False
        )
        assert _Kit.keyed_only("def f(env):\n    return unknown(env)\n") is False

    def test_helpers_that_hand_it_to_each_other_in_a_loop_are_not_keyed_only(self) -> None:
        source = "def g(m):\n    return f(m)\ndef f(env):\n    return g(env)\n"
        assert _Kit.keyed_only(source) is False

    def test_a_starred_argument_binds_no_parameter(self) -> None:
        source = "def g(m):\n    return m['A']\ndef f(env):\n    return g(*env)\n"
        assert _Kit.keyed_only(source) is False

    def test_a_method_call_skips_self_when_binding(self) -> None:
        source = "class C:\n    def g(self, m):\n        return m['A']\n    def f(self, env):\n        return self.g(env)\n"
        assert _Kit.keyed_only(source) is True
