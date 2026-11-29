"""The policy section of a configuration (`foundation/config/parser.py`): the keys that are read as given and the refusals that keep a
configuration from saying something it does not mean."""

from __future__ import annotations

import pytest

from cordon_scanner.foundation.config.parser import ConfigParser
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.taxonomy import ThreatDomain


class TestWhatAPolicyMaySay:
    def test_the_advisory_domains_named_are_the_ones_kept(self) -> None:
        names = sorted(d.value for d in ThreatDomain)[:2]
        policy = ConfigParser._parse_policy({"advisory_domains": names}, source="cfg")
        assert policy.advisory_domains == frozenset(ThreatDomain(n) for n in names)

    def test_a_domain_that_does_not_exist_is_refused_with_the_valid_ones(self) -> None:
        with pytest.raises(ConfigError, match=r"unknown domain 'nope'; expected one of: "):
            ConfigParser._parse_policy({"advisory_domains": ["nope"]}, source="cfg")

    def test_advisory_domains_must_be_a_list(self) -> None:
        with pytest.raises(ConfigError, match="advisory_domains must be a list"):
            ConfigParser._parse_policy({"advisory_domains": "supply"}, source="cfg")

    def test_the_major_version_drift_allowed_is_read_when_it_is_a_whole_number_of_one_or_more(
        self,
    ) -> None:
        assert ConfigParser._parse_policy({"max_major_drift": 3}, source="cfg").max_major_drift == 3

    @pytest.mark.parametrize("value", [0, -1, True, 1.5, "2", None])
    def test_anything_else_is_refused(self, value: object) -> None:
        with pytest.raises(ConfigError, match="max_major_drift must be an integer of 1 or more"):
            ConfigParser._parse_policy({"max_major_drift": value}, source="cfg")

    def test_an_empty_list_of_what_to_fail_on_is_refused_because_it_would_fail_on_nothing(
        self,
    ) -> None:
        with pytest.raises(
            ConfigError, match=r"policy\.fail_on is empty, which would fail on nothing"
        ):
            ConfigParser._parse_policy({"fail_on": []}, source="cfg")

    def test_what_to_fail_on_must_be_a_list(self) -> None:
        with pytest.raises(ConfigError, match=r"policy\.fail_on must be a list"):
            ConfigParser._parse_policy({"fail_on": "high"}, source="cfg")
