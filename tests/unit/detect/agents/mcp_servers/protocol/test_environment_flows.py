"""Where a subset of the environment goes, followed from the comprehension that makes it: awaited, carried in a
container, named with `:=`, given to a launch outside `env=`, passed through a copy, set on an attribute, sent or
logged, read later in its function, or left at module level where every importer can read it."""

from __future__ import annotations

import ast

import pytest

from cordon_scanner.detect.agents.mcp_servers.environment_subsets import EnvironmentSubsets

SUBSET = "{k: v for k, v in os.environ.items() if 'TOKEN' in k}"


class Flows:
    """Helpers for test_environment_flows.py: the flows of the one comprehension in a snippet."""

    @staticmethod
    def of(code: str) -> frozenset[str]:
        tree = ast.parse(code.replace("SUBSET", SUBSET))
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.DictComp))
        return EnvironmentSubsets.flows(tree, node)


class TestWhereTheSubsetGoes:
    @pytest.mark.parametrize(
        ("code", "flows"),
        [
            ("async def f():\n    await send(SUBSET)\n", {"OTHER_CALL"}),
            ("def f():\n    return [SUBSET]\n", {"RETURNED"}),
            ("def f():\n    if (env := SUBSET):\n        requests.post(u, json=env)\n", {"SENT"}),
            ("def f():\n    subprocess.run(cmd, SUBSET)\n", {"UNFOLLOWED"}),
            ("def f():\n    env = dict(SUBSET)\n    logging.info(env)\n", {"LOGGED"}),
            ("def f():\n    self.env = SUBSET\n", {"STORED_ATTRIBUTE"}),
            ("def f():\n    a, b = SUBSET, 1\n", {"UNFOLLOWED"}),
            (
                "def f():\n    out = {}\n    out.update(SUBSET)\n    print(out)\n",
                {"PRINTED", "UNUSED"},
            ),
            ("def f():\n    send(key=SUBSET)\n", {"OTHER_CALL"}),
            ("def f():\n    env = SUBSET\n    env.copy().items()\n", {"UNFOLLOWED"}),
            ("def f():\n    env = SUBSET\n    env.keys\n", {"UNFOLLOWED"}),
            ("def f():\n    env = SUBSET\n    open(p).write(json.dumps(env))\n", {"SERIALISED"}),
            ("def f():\n    env = SUBSET\n    out.write(env)\n", {"WRITTEN"}),
            ("ENV = SUBSET\n", {"UNUSED", "UNFOLLOWED"}),
            ("def f():\n    send(*[SUBSET])\n", {"OTHER_CALL"}),
            ("async def f():\n    return await (SUBSET)\n", {"RETURNED"}),
            ("def f():\n    SUBSET\n", {"UNUSED"}),
            ("class A(metaclass=SUBSET):\n    pass\n", {"UNFOLLOWED"}),
            ("def f():\n    out = {}\n    out['e'] = SUBSET\n", {"UNFOLLOWED"}),
            ("def f():\n    (SUBSET)()\n", {"UNFOLLOWED"}),
            ("def f():\n    (lambda: send)()(SUBSET)\n", {"OTHER_CALL"}),
            (
                "def f():\n    a = SUBSET\n    b = a\n    c = b\n    d = c\n    e = d\n    send(e)\n",
                {"UNFOLLOWED"},
            ),
        ],
    )
    def test_each_flow_is_named(self, code: str, flows: set[str]) -> None:
        assert Flows.of(code) == flows
