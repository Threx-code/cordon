"""The transports an MCP server subject can have are every way a server is launched, and every old transport still means what it did (`contracts/subjects.py`)."""

from __future__ import annotations

import json

import pytest

from cordon_scanner.contracts.manifest import CONTRACTS_VERSION, ContractData
from cordon_scanner.contracts.subjects import (
    CanonicalIds,
    InvalidSubject,
    SubjectKind,
    SubjectParts,
)
from cordon_scanner.detect.agents.mcp_servers.declarations import McpConfigs

#: The transports contract 1.6.0 accepted, in its order: a reader of 1.6.0 must still read every one of them as before.
VERSION_1_6_0 = ("npm", "pypi", "oci", "remote", "local")
NOT_A_PACKAGE = ("oci", "remote", "local")


class TestTheTransportsAreTheLaunchers:
    def test_every_ecosystem_a_server_is_launched_from_is_a_transport_and_nothing_else_is(
        self,
    ) -> None:
        # A container image's package-URL type, `oci`, is its transport; every other launcher ecosystem is its own id.
        launched = {
            ("oci" if ecosystem == "image" else ecosystem)
            for ecosystem in McpConfigs.launcher_ecosystems()
        }
        packages = set(SubjectParts.MCP_TRANSPORTS) - {"remote", "local"}
        assert packages == launched

    def test_the_old_transports_keep_their_place_so_nothing_a_1_6_0_reader_knows_changes(
        self,
    ) -> None:
        assert SubjectParts.MCP_TRANSPORTS[: len(VERSION_1_6_0)] == VERSION_1_6_0

    def test_the_contract_says_so_in_a_new_minor_version(self) -> None:
        # the transports arrived in 1.7.0; a later version keeps them
        assert tuple(int(part) for part in CONTRACTS_VERSION.split(".")) >= (1, 7, 0)
        listed = json.loads(ContractData.generated()["data/subject-kinds.json"])
        choices = {row["kind"]: row["choices"] for row in listed["kinds"]}
        assert choices["mcp_server"]["transport"] == list(SubjectParts.MCP_TRANSPORTS)

    def test_the_shipped_files_are_what_the_registries_generate(self) -> None:
        assert ContractData.problems() == []


class TestEachTransportHasOneName:
    @pytest.mark.parametrize(
        ("transport", "locator", "expected"),
        [
            (
                "npm",
                "@Modelcontextprotocol/Server-Filesystem",
                "mcp:npm/%40modelcontextprotocol/server-filesystem",
            ),
            ("gomod", "Example.com/Owner/Tool", "mcp:gomod/example.com/owner/tool"),
            ("nuget", "Acme.Notes", "mcp:nuget/acme.notes"),
            ("maven", "org.Acme:notes-server", "mcp:maven/org.Acme/notes-server"),
            ("rubygems", "notes-server", "mcp:rubygems/notes-server"),
            ("nix", "owner/repo", "mcp:nix/owner/repo"),
            ("conda", "notes-server", "mcp:conda/notes-server"),
            ("swift", "Owner/Repo", "mcp:swift/owner/repo"),
        ],
    )
    def test_a_package_transport_names_the_package_as_its_registry_folds_it(
        self, transport: str, locator: str, expected: str
    ) -> None:
        parts = {"transport": transport, "locator": locator}
        assert CanonicalIds.canonical_id(SubjectKind.MCP_SERVER, parts) == expected

    def test_two_spellings_of_one_server_get_one_id_in_each_new_transport(self) -> None:
        for transport in set(SubjectParts.MCP_TRANSPORTS) - set(NOT_A_PACKAGE):
            a = CanonicalIds.canonical_id(
                SubjectKind.MCP_SERVER, {"transport": transport.upper(), "locator": "notes-server"}
            )
            b = CanonicalIds.canonical_id(
                SubjectKind.MCP_SERVER, {"transport": transport, "locator": "notes-server"}
            )
            assert a == b

    def test_a_transport_that_is_not_one_is_refused(self) -> None:
        with pytest.raises(InvalidSubject, match="not one of"):
            CanonicalIds.canonical_id(
                SubjectKind.MCP_SERVER, {"transport": "carrier-pigeon", "locator": "x"}
            )
