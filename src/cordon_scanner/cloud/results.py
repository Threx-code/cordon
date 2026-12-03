"""K2: scan results, bound to what was scanned and who scanned it, uploaded to the cloud.

The results are the JSON report's own bytes (`--format json`, canonical and timestamp-free). An
in-toto Statement v1 names their SHA-256 as its subject and carries a predicate of what the cloud
needs without parsing the results: the target, the verdict, the counts and every finding's
fingerprint (K1). The statement travels in a DSSE envelope.

In CI, the envelope is signed keylessly by the project's own code (`keyless`): Fulcio certifies the
job's OIDC identity -- repository, workflow, commit -- and Rekor logs the signature, so the cloud
can check that the results came from the run they claim. Elsewhere the envelope is unsigned and
the upload is vouched for by the sign-in token alone; `signing` in the upload says which, and the
cloud records the difference rather than treating the two as equal.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud.transport import CloudTransport, Transport
from cordon_scanner.version import __version__

if TYPE_CHECKING:
    from cordon_scanner.cloud.auth import Credentials
    from cordon_scanner.foundation.results import ScanResult

STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE: Final = "https://cordonscan.com/attestations/scan-results/v1"
PAYLOAD_TYPE: Final = "application/vnd.in-toto+json"
UPLOAD_SCHEMA: Final = "cordon.upload/v1"
SUBJECT_NAME: Final = "cordon-results.json"


class CiSigningIdentity:
    """Whether an OIDC token is a CI pipeline's own identity, the only kind uploads are signed with.

    A keyless signature records the token's identity in Sigstore's public, append-only log. For a
    pipeline that is `github.com/acme/app` at a ref; for a person it is their email address, which
    would then be public and permanent. So a token is accepted only when it carries the claims its
    CI issuer puts on job tokens, and never when it names an email. The claims are read without
    verification: Fulcio verifies the token, and this only decides whether to ask it.
    """

    @staticmethod
    def claims(raw: str) -> dict[str, Any]:
        parts = raw.split(".")
        if len(parts) != 3:
            return {}
        try:
            body = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
            document = json.loads(body)
        except (ValueError, TypeError):
            return {}
        return document if isinstance(document, dict) else {}

    @classmethod
    def is_pipeline(cls, raw: str) -> bool:
        claims = cls.claims(raw)
        if not claims or claims.get("email") or claims.get("email_verified") is not None:
            return False
        issuer = str(claims.get("iss", ""))
        if issuer == "https://token.actions.githubusercontent.com":
            return bool(claims.get("workflow_ref") and claims.get("repository"))
        if issuer.startswith("https://oidc.circleci.com/org/"):
            return bool(claims.get("oidc.circleci.com/project-id"))
        if issuer == "https://agent.buildkite.com":
            return bool(claims.get("pipeline_slug") and claims.get("organization_slug"))
        # GitLab, gitlab.com or self-managed: its job tokens name the project and the pipeline.
        return bool(
            claims.get("project_path") and claims.get("pipeline_source") and claims.get("job_id")
        )


class SignedResults:
    """Scan results as a signed statement, and their upload."""

    @staticmethod
    def results_bytes(result: ScanResult, vendored: list[dict[str, str]] | None = None) -> bytes:
        """The results as `--format json` writes them, suppressed findings included -- with every
        code excerpt removed, and the vendored copies of packages found in the tree when there are any.

        Cordon does not receive customer code, and a masked snippet is still a line of it: the
        default evidence mode kept up to two hundred characters of the matched source line, and
        every runner job and `--upload` sent it. What leaves the machine is the finding, its
        location and its hash; the excerpt stays in the local report.
        """
        document = result.to_dict()
        if vendored:
            document["vendored"] = vendored
        for finding in document.get("findings", []):
            evidence = finding.get("evidence") if isinstance(finding, dict) else None
            if isinstance(evidence, dict) and evidence.get("snippet") is not None:
                evidence["snippet"] = None
                evidence["redaction"] = "hash_only"
                evidence["kind"] = "hash"
        return (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()

    @staticmethod
    def ai_inventory(root: Path, result: ScanResult) -> dict[str, Any] | None:
        """The scanned tree's AI-BOM, to travel with its results: agents, MCP servers, skills, prompts
        and models as names, paths, hashes and package ids. No file contents. None when the target is
        not a directory or the inventory cannot be built; an upload never fails for want of one."""
        if not root.is_dir():
            return None
        try:
            from cordon_scanner.foundation.targets import TargetName
            from cordon_scanner.report import aibom

            repository = result.repository
            return aibom.AiBom.cyclonedx_document(
                root,
                result.dependencies,
                root_name=TargetName.of(result),
                root_version=(repository.revision if repository else None) or "unversioned",
                tool_version=__version__,
            )
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def vendored(root: Path, known: dict[str, str] | None = None) -> list[dict[str, str]]:
        """The vendored copies of packages in the scanned directory, as the upload carries them; none for a target that is not a directory."""
        from cordon_scanner.ecosystems.vendored.vendored_copies import VendoredCopies

        if not root.is_dir():
            return []
        # Windows keeps no execute bit, so there the modes are git's record of the checkout.
        recorded = None
        if VendoredCopies.NO_EXEC_BIT:
            from cordon_scanner.sources.git import GitRepository

            recorded = GitRepository.recorded_modes(root)
        return [copy.to_dict() for copy in VendoredCopies.of_directory(root, known, recorded)]

    @staticmethod
    def ai_inventory_bytes(document: dict[str, Any]) -> bytes:
        return json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()

    @staticmethod
    def statement(
        result: ScanResult,
        results: bytes,
        *,
        exit_code: int,
        reason: str,
        ai_inventory: bytes | None = None,
    ) -> dict[str, Any]:
        from cordon_scanner.foundation.targets import TargetName

        repository = result.repository
        severities = Counter(
            f.severity.name.lower() for f in result.findings if not f.is_suppressed
        )
        return {
            "_type": STATEMENT_TYPE,
            "subject": [
                {"name": SUBJECT_NAME, "digest": {"sha256": hashlib.sha256(results).hexdigest()}}
            ],
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "scanner": {
                    "name": "cordon-scanner",
                    "version": __version__,
                    "rulepack_hash": result.rulepack_hash,
                },
                "target": {
                    "name": TargetName.of(result),
                    "revision": (repository.revision if repository else None) or "",
                    "branch": (repository.branch if repository else None) or "",
                    # source, image, package or archive: lets the console list images apart.
                    "kind": result.target_kind,
                },
                "verdict": {"exit_code": exit_code, "reason": reason, "complete": result.complete},
                "summary": {
                    "findings": sum(severities.values()),
                    "suppressed": sum(1 for f in result.findings if f.is_suppressed),
                    "by_severity": dict(sorted(severities.items())),
                },
                "fingerprints": sorted({f.fingerprint for f in result.findings}),
                # The AI-BOM sent beside the results, bound by digest so the signature covers it too.
                **(
                    {"ai_inventory": {"sha256": hashlib.sha256(ai_inventory).hexdigest()}}
                    if ai_inventory is not None
                    else {}
                ),
            },
        }

    @staticmethod
    def pae(payload_type: str, payload: bytes) -> bytes:
        """DSSE's pre-authentication encoding: what a signature over an envelope actually covers."""
        kind = payload_type.encode()
        return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)

    @staticmethod
    def sigstore_signer(identity_token: str | None) -> Signer:
        """A keyless signer (`keyless`, the project's own code). With no token given, the CI is
        asked for one with the audience `sigstore` -- a token minted for Cordon is not one Fulcio
        accepts."""

        def sign(payload: bytes) -> dict[str, Any] | None:
            from cordon_scanner.cloud.keyless import Keyless, KeylessError, OidcToken

            raw = identity_token or OidcToken.detect()
            if not raw or not CiSigningIdentity.is_pipeline(raw):
                # Never a person: a keyless certificate puts the identity in Sigstore's public log
                # for good, and a person's identity is their email address.
                return None
            try:
                return Keyless().sign_dsse(PAYLOAD_TYPE, payload, raw)
            except KeylessError:
                return None  # unsigned, and the upload says so (`signing: none`)

        return sign

    @staticmethod
    def sign(statement_document: dict[str, Any], signer: Signer | None) -> Signed:
        payload = json.dumps(statement_document, sort_keys=True, separators=(",", ":")).encode()
        envelope = {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode(),
            "signatures": [],
        }
        bundle = signer(payload) if signer is not None else None
        if bundle is None:
            return Signed(envelope, "none")
        return Signed(envelope, "sigstore", bundle)

    @staticmethod
    def upload(
        result: ScanResult,
        credentials: Credentials,
        *,
        exit_code: int,
        reason: str,
        signer: Signer | None = None,
        transport: Transport | None = None,
        ai_document: dict[str, Any] | None = None,
        vendored: list[dict[str, str]] | None = None,
    ) -> Receipt:
        results = SignedResults.results_bytes(result, vendored)
        inventory = (
            SignedResults.ai_inventory_bytes(ai_document) if ai_document is not None else None
        )
        signed = SignedResults.sign(
            SignedResults.statement(
                result, results, exit_code=exit_code, reason=reason, ai_inventory=inventory
            ),
            signer,
        )
        body: dict[str, Any] = {
            "schema": UPLOAD_SCHEMA,
            "org": credentials.org,
            "results": base64.b64encode(results).decode(),
            "envelope": signed.envelope,
            "signing": signed.signing,
        }
        if signed.bundle is not None:
            body["sigstore_bundle"] = signed.bundle
        if inventory is not None:
            body["ai_inventory"] = base64.b64encode(inventory).decode()
        response = CloudTransport.request(
            "POST",
            f"{credentials.url}/v1/scans",
            json_body=body,
            token=credentials.access_token,
            transport=transport,
        )
        if response.status not in (200, 201, 202):
            raise CloudError(f"the upload was refused: {CloudTransport.error_text(response)}")
        return Receipt(
            str(response.body.get("scan_id", "")), str(response.body.get("url", "")), signed.signing
        )


@dataclass(frozen=True)
class Signed:
    envelope: dict[str, Any]
    signing: str
    """`sigstore` (keyless, CI identity) or `none` (vouched for by the sign-in token only)."""
    bundle: dict[str, Any] | None = None


Signer = Callable[[bytes], dict[str, Any] | None]
"""Takes the statement bytes; returns a Sigstore bundle as JSON, or None when it cannot sign."""


@dataclass(frozen=True)
class Receipt:
    scan_id: str
    url: str
    signing: str


__all__ = ["PAYLOAD_TYPE", "PREDICATE_TYPE", "Receipt", "Signed", "SignedResults"]
