"""SBOM reading at its edges: package URLs with nothing in them, documents that are no SBOM of a known kind, vulnerabilities with no
id, SPDX packages that share an identifier, and relationships that name an element the document does not hold."""

from __future__ import annotations

from typing import Any

import pytest

from cordon_scanner.engine.sbom_ingest import PackageUrl, SbomDocument


class TestPackageUrls:
    @pytest.mark.parametrize("text", ["pkg:npm/", "pkg:npm//"])
    def test_a_url_with_no_name_names_no_package(self, text: str) -> None:
        assert PackageUrl.parse(text) is None


class TestWhichDocumentsAreSboms:
    def test_a_value_that_is_not_a_table_is_no_sbom(self) -> None:
        assert SbomDocument.kind(["x"]) is None

    def test_a_table_of_neither_kind_is_no_sbom(self) -> None:
        assert SbomDocument.kind({"spdxVersion": "SPDX-2.3"}) is None

    def test_a_json_document_of_neither_kind_is_refused_in_words(self) -> None:
        data, why = SbomDocument.recognise('{"unrelated": 1}', "bom.json")
        assert data is None and why


class TestWhatAnSbomSaysAboutItself:
    def test_a_vulnerability_with_no_id_is_a_problem_and_is_not_listed(self) -> None:
        document: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [],
            "vulnerabilities": [{"description": "no id"}],
        }
        reading = SbomDocument.read(document)
        assert "a listed vulnerability has no id" in reading.problems

    def test_two_packages_with_one_identifier_are_a_problem(self) -> None:
        document = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [
                {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1"},
                {"SPDXID": "SPDXRef-a", "name": "b", "versionInfo": "2"},
            ],
        }
        reading = SbomDocument.read(document)
        assert any("names two packages" in problem for problem in reading.problems)

    def test_a_relationship_naming_an_element_the_document_does_not_hold_is_a_problem(self) -> None:
        document = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1"}],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-a",
                    "relatedSpdxElement": "SPDXRef-ghost",
                    "relationshipType": "DEPENDS_ON",
                }
            ],
        }
        reading = SbomDocument.read(document)
        assert any("which the document does not hold" in problem for problem in reading.problems)
