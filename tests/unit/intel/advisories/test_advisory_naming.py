"""A malicious-package record matches what it names, as it names it.

```
  record ── case-sensitive registry? ── exact spelling only      (`Orchestrator` != `orchestrator`)
         ── lists exact versions?    ── those versions only      (`roboter` 2.0.2, not 12.7.0)
         ── reviewed as not malware? ── dropped; its vulnerability record still reports
```
"""

from __future__ import annotations

from cordon_scanner.intel.advisories.advisories import Advisory, AdvisoryDatabase


class Records:
    @staticmethod
    def malicious(name: str, identifier: str, **kwargs: object) -> Advisory:
        return Advisory(
            ecosystem="npm", name=name, malicious=True, summary="s", identifier=identifier, **kwargs
        )  # type: ignore[arg-type]


class TestAdvisoryNaming:
    def test_an_npm_name_matches_only_its_own_case(self) -> None:
        database = AdvisoryDatabase((Records.malicious("Orchestrator", "MAL-X", introduced="0"),))
        assert database.matching("npm", "orchestrator", "0.3.8") == ()
        assert len(database.matching("npm", "Orchestrator", "0.3.8")) == 1

    def test_a_record_listing_its_versions_claims_only_those(self) -> None:
        database = AdvisoryDatabase(
            (
                Records.malicious("roboter", "MAL-Y", versions=("2.0.2",)),
                Records.malicious("roboter", "MAL-Y", introduced="0"),
            )
        )
        assert database.matching("npm", "roboter", "12.7.0") == ()
        assert len(database.matching("npm", "roboter", "2.0.2")) >= 1

    def test_an_open_range_with_no_list_still_covers_every_version(self) -> None:
        database = AdvisoryDatabase((Records.malicious("evil-squat", "MAL-Z", introduced="0"),))
        assert len(database.matching("npm", "evil-squat", "9.9.9")) == 1

    def test_a_reviewed_record_is_not_malware_but_its_vulnerability_stays(self) -> None:
        database = AdvisoryDatabase(
            (
                Records.malicious("fsevents", "MAL-2023-462", introduced="1.0.0", fixed="1.2.11"),
                Advisory(
                    ecosystem="npm",
                    name="fsevents",
                    summary="Code injection in fsevents",
                    identifier="GHSA-8r6j-v8pm-fqw3",
                    introduced="0",
                    fixed="1.2.11",
                ),
            )
        )
        found = database.matching("npm", "fsevents", "1.1.3")
        assert [a.identifier for a in found] == ["GHSA-8r6j-v8pm-fqw3"]
        assert not any(a.malicious for a in found)


class TestEveryEcosystemFoldsAsItsAdapterDeclares:
    """The advisory lookup reads a name the way the ecosystem's own adapter folds it, for all of them:
    a registry that treats two spellings as one name is matched under both, with no second table."""

    def test_each_ecosystem_looks_up_its_declared_fold(self) -> None:
        from cordon_scanner.ecosystems.registry import EcosystemRegistry

        name = "Some_Package.Name-X"
        for ecosystem, adapter in EcosystemRegistry.BY_ID.items():
            forms = AdvisoryDatabase.spellings(ecosystem, name)
            assert forms[0] == name.lower(), ecosystem
            assert adapter.normalize_name(name.lower()) in forms, ecosystem

    def test_pep_503_and_crates_folds_hold(self) -> None:
        assert "amino-fix" in AdvisoryDatabase.spellings("pypi", "amino.fix")
        assert "whatsfly-labfox" in AdvisoryDatabase.spellings("pypi", "whatsfly_labfox")
        assert "serde-json" in AdvisoryDatabase.spellings("cargo", "serde_json")


class TestARecordTheSourceCannotBuild:
    def test_it_is_skipped_and_the_others_of_the_name_are_kept(self) -> None:
        good = Records.malicious("evil-squat", "MAL-Z", introduced="0")

        class Source:
            def records(self, ecosystem: str) -> dict[str, tuple[dict[str, object], ...]]:
                return {"evil-squat": ({"broken": True}, {"fine": True})}

            def advisory(self, ecosystem: str, raw: dict[str, object]) -> Advisory:
                if raw.get("broken"):
                    raise ValueError("a record this source cannot read")
                return good

        database = AdvisoryDatabase(deferred=("npm",), source=Source())
        assert database.for_package("npm", "evil-squat") == (good,)
