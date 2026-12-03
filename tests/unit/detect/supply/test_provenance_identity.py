"""The source repository a provenance check compares a signing certificate with: GitHub's owner and name kept in
their stored case, read past `git+`, `:` and repeated slashes, `.git` dropped; another forge, or text with no
repository, names none; and a renamed repository is followed only when a bundle was refused for that reason alone."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.supply.provenance import ProvenanceDetector
from cordon_scanner.intel import registry
from cordon_scanner.intel.base import AttestationOutcome, AttestationResult


class TestTheDeclaredRepository:
    @pytest.mark.parametrize(
        ("url", "identity"),
        [
            (
                "https://github.com/Tox-Dev/Py-FileLock.git",
                ("github.com", "Tox-Dev", "Py-FileLock"),
            ),
            ("git+ssh://git@github.com/Acme/Tool", ("github.com", "Acme", "Tool")),
            ("git@github.com:Acme/Tool.git", ("github.com", "Acme", "Tool")),
            ("https://github.com//Acme/Tool#readme", ("github.com", "Acme", "Tool")),
            ("https://gitlab.com/acme/tool", None),
            (None, None),
        ],
    )
    def test_each_form_names_its_repository(self, url: str | None, identity: object) -> None:
        assert ProvenanceDetector._source_identity(url) == identity

    def test_text_with_no_owner_and_name_names_none(self) -> None:
        assert ProvenanceDetector._github_owner_repo("github.com/acme") is None
        assert ProvenanceDetector._github_owner_repo("github.com///") is None


class TestARenamedRepository:
    SOURCE = ("github.com", "tox-dev", "py-filelock")
    MISMATCH = AttestationResult(
        AttestationOutcome.INVALID, "GitHubWorkflowRepository does not match"
    )

    def test_a_rename_is_followed_only_after_that_refusal(self, monkeypatch) -> None:
        monkeypatch.setattr(
            registry.GitHubRepository, "current", staticmethod(lambda o, n: ("tox-dev", "filelock"))
        )
        assert ProvenanceDetector._renamed(self.SOURCE, [self.MISMATCH]) == (
            "github.com",
            "tox-dev",
            "filelock",
        )
        assert ProvenanceDetector._renamed(("gitlab.com", "a", "b"), [self.MISMATCH]) is None
        verified = AttestationResult(AttestationOutcome.VERIFIED, "")
        assert ProvenanceDetector._renamed(self.SOURCE, [self.MISMATCH, verified]) is None

    def test_a_repository_github_does_not_move_is_not_renamed(self, monkeypatch) -> None:
        monkeypatch.setattr(
            registry.GitHubRepository,
            "current",
            staticmethod(lambda o, n: ("Tox-Dev", "Py-FileLock")),
        )
        assert ProvenanceDetector._renamed(self.SOURCE, [self.MISMATCH]) is None
