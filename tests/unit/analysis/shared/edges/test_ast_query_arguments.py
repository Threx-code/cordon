"""Which resolved calls an `ast` query keeps: by built arguments, an excluded argument, arity and the call bound."""

from __future__ import annotations

import re

import pytest

from cordon_scanner.analysis.shared import ast_providers, astquery
from cordon_scanner.analysis.shared.astquery import AstQuery


class Calls:
    @staticmethod
    def of(source: str) -> list:
        provider = ast_providers.AstProviders.ast_provider_for("javascript")
        assert provider is not None
        return list(provider.resolve_calls(source))

    @staticmethod
    def kept(query: AstQuery, source: str) -> int:
        return len(query.matching(Calls.of(source)))


class TestBuiltArguments:
    QUERY = AstQuery(calls=frozenset({"eval"}), argument_constructed=True)

    def test_a_built_argument_matches(self) -> None:
        assert Calls.kept(self.QUERY, "eval('a' + name);") == 1

    def test_a_plain_literal_or_name_does_not(self) -> None:
        assert Calls.kept(self.QUERY, "eval('a'); eval(name);") == 0


class TestExcludedArgument:
    def test_an_exclusion_with_no_index_looks_at_every_argument(self) -> None:
        query = AstQuery(
            calls=frozenset({"eval"}),
            argument_excludes=re.compile("safe"),
            argument_index=None,
        )
        assert Calls.kept(query, "eval('safe text');") == 0
        assert Calls.kept(query, "eval('other text');") == 1

    def test_an_exclusion_on_an_argument_not_passed_leaves_the_call_matching(
        self,
    ) -> None:
        query = AstQuery(
            calls=frozenset({"eval"}),
            argument_excludes=re.compile("safe"),
            argument_index=3,
        )
        assert Calls.kept(query, "eval('safe text');") == 1

    def test_an_exclusion_names_the_one_argument_it_checks(self) -> None:
        query = AstQuery(
            calls=frozenset({"setTimeout"}),
            argument_excludes=re.compile("safe"),
            argument_index=1,
        )
        assert Calls.kept(query, "setTimeout('safe', 10);") == 1
        assert Calls.kept(query, "setTimeout(f, 'safe');") == 0


class TestMatchedArgument:
    def test_a_query_with_no_pattern_keeps_every_named_call(self) -> None:
        assert (
            Calls.kept(
                AstQuery(calls=frozenset({"eval"})), "eval(a); eval(b); other(c);"
            )
            == 2
        )

    def test_a_pattern_over_all_arguments_matches_the_folded_text(self) -> None:
        query = AstQuery(
            calls=frozenset({"eval"}), argument_matches=re.compile("needle")
        )
        assert Calls.kept(query, "eval('a needle b'); eval('hay');") == 1

    def test_a_pattern_on_an_argument_the_call_did_not_pass_is_not_a_match(
        self,
    ) -> None:
        query = AstQuery(
            calls=frozenset({"setTimeout"}),
            argument_matches=re.compile("."),
            argument_index=1,
        )
        assert Calls.kept(query, "setTimeout(f);") == 0
        assert Calls.kept(query, "setTimeout(f, 'x');") == 1


class TestCallBound:
    def test_calls_past_the_bound_are_not_considered(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(astquery, "MAX_CALLS", 2)
        query = AstQuery(calls=frozenset({"eval"}))
        assert Calls.kept(query, "eval(a); eval(b); eval(c); eval(d);") == 2
