"""The organisation's policy bundle on `scan --org-policy`: with --verbose the bundle's version,
source, key and approved suppressions are said on stderr before the scan uses it."""

from __future__ import annotations

import argparse
from types import SimpleNamespace

from cordon_scanner.cli.commands.scan.organisation_policy import OrganisationPolicy


class TestTheBundle:
    def test_verbose_names_the_bundle_it_applies(self, monkeypatch, capsys) -> None:
        from cordon_scanner.cloud import auth, policy

        bundle = SimpleNamespace(version=4, source="cache", key_id="k1", suppressions=("a", "b"))
        monkeypatch.setattr(auth.CloudAuth, "current", staticmethod(lambda url: object()))
        monkeypatch.setattr(
            policy.CloudPolicy, "fetch", staticmethod(lambda creds, offline: bundle)
        )
        monkeypatch.setattr(policy.CloudPolicy, "materialise", staticmethod(lambda b: None))
        args = argparse.Namespace(cloud_url=None, offline=False, verbose=True)
        assert OrganisationPolicy.fetch(args) == (bundle, None)
        assert (
            "organisation policy v4 (cache, key k1, 2 approved suppression(s))"
            in capsys.readouterr().err
        )
