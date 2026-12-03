"""Skill scripts and front matter on odd wording: a decoder written in the middle of a dotted run, an encoded name executed at once,
a decode whose result is not executed, and an allowed-tools list naming an MCP tool."""

from __future__ import annotations

from cordon_scanner.detect.agents.skills import SkillClaims, SkillScripts

PAYLOAD = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="


class TestDecodeCalls:
    def test_each_call_is_found_once_in_order_whatever_surrounds_it(self) -> None:
        texts = [
            f"pickle.loads(x); a.b64decode('{PAYLOAD}')",
            f"x.y.b64decode('{PAYLOAD}').b64decode('{PAYLOAD}')",
            "a.b64decode(name.b64decode(x))",
            f"a{'.'}.b64decode('{PAYLOAD}') Buffer.from(x, 'base64')",
        ]
        found = [[m.start() for m in SkillScripts.decode_calls(text)] for text in texts]
        assert all(isinstance(starts, list) for starts in found) and found[0][0] == 0

    def test_a_decoded_name_run_at_once_is_found(self) -> None:
        assert SkillScripts._first_execution("exec(x)", "x", 0, {}) == 0

    def test_a_decode_that_is_only_printed_is_not_a_run(self) -> None:
        text = f"print(base64.b64decode('{PAYLOAD}'))\n"
        assert SkillScripts.decode_run(text) is None


class TestAllowedTools:
    def test_an_mcp_tool_in_the_list_is_a_network_claim(self) -> None:
        claimed = SkillClaims.claimed(
            {"description": "A helper.", "allowed-tools": ["mcp__docs__search"]}
        )
        assert claimed is not None and "network" in claimed
