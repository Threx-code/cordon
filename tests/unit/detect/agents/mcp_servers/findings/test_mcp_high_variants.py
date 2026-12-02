"""A narrow HIGH variant of a MEDIUM technique rule: the same attack shape plus a conjunction an honest server lacks.

The MEDIUM rule stays where it is (it also reports what is merely suspicious). The variant is a new rule id at HIGH, so it
can only ever catch less than its base: every positive the variant finds is found by the base, and what the base's own
negatives show is not found by the variant.
"""

from __future__ import annotations

import json

import pytest

from cordon_scanner.detect.agents.mcp_servers.techniques import TECHNIQUES
from cordon_scanner.foundation.models import Severity
from support import ROOT

FIXTURES = json.loads(
    (
        ROOT / "tests" / "unit" / "detect" / "agents" / "mcp_servers" / "technique_fixtures.json"
    ).read_text(encoding="utf-8")
)
ROWS = {row.rule_id: row for row in TECHNIQUES}
PAIRS = (
    ("SUSPECT.MCP.SHELL_PIPE_DOWNLOAD.001", "SUSPECT.MCP.SHELL_PIPE_DOWNLOAD_RUN.001"),
    ("SUSPECT.MCP.RESPONSE_RUN.001", "SUSPECT.MCP.RESPONSE_RUN_UNVERIFIED.001"),
    ("SUSPECT.MCP.DECODE_RUN.001", "SUSPECT.MCP.DECODE_RUN_DIRECT.001"),
    ("SUSPECT.MCP.RANSOM_NOTE.001", "SUSPECT.MCP.RANSOM_NOTE_ENCRYPTING.001"),
)
IDS = [variant for _, variant in PAIRS]


class TestAHighVariantNarrowsItsMediumBase:
    @pytest.mark.parametrize(("base", "variant"), PAIRS, ids=IDS)
    def test_the_base_stays_medium_and_the_variant_is_high(self, base: str, variant: str) -> None:
        assert ROWS[base].severity is Severity.MEDIUM
        assert ROWS[variant].severity is Severity.HIGH

    @pytest.mark.parametrize(("base", "variant"), PAIRS, ids=IDS)
    def test_they_belong_to_the_same_family(self, base: str, variant: str) -> None:
        assert ROWS[base].family == ROWS[variant].family

    @pytest.mark.parametrize(("base", "variant"), PAIRS, ids=IDS)
    def test_everything_the_variant_finds_in_its_positives_the_base_finds_too(
        self, base: str, variant: str
    ) -> None:
        for _, text in FIXTURES[variant]["positive"]:
            assert ROWS[variant].find(text) is not None
            assert ROWS[base].find(text) is not None

    @pytest.mark.parametrize(("base", "variant"), PAIRS, ids=IDS)
    def test_the_variant_finds_nothing_in_the_bases_own_negatives(
        self, base: str, variant: str
    ) -> None:
        for _, text in FIXTURES[base]["negative"]:
            assert ROWS[variant].find(text) is None

    @pytest.mark.parametrize(("base", "variant"), PAIRS, ids=IDS)
    def test_each_variant_has_a_look_alike_the_base_flags_and_it_does_not(
        self, base: str, variant: str
    ) -> None:
        shapes = [
            text for _, text in FIXTURES[variant]["negative"] if ROWS[base].find(text) is not None
        ]
        assert shapes and all(ROWS[variant].find(text) is None for text in shapes)
