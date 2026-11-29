"""The cloud modules on the answers they rarely get: documents that are not objects, specs with no version, a store that cannot be read, an upload the server refuses (`cloud`)."""

from __future__ import annotations

import types
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import auth as auth_module
from cordon_scanner.cloud.auth import CloudAuth
from cordon_scanner.cloud.bundle_chain import BundleError
from cordon_scanner.cloud.bundle_loosening import Loosening
from cordon_scanner.cloud.bundle_puller import BundlePuller
from cordon_scanner.cloud.declared_packages import DeclaredPackages
from cordon_scanner.cloud.device_attestation import DeviceAttestation
from cordon_scanner.cloud.fix_writers.base import FixRefused
from cordon_scanner.cloud.fixer import DependencyFixer
from cordon_scanner.cloud.local_store import LocalStore, StoreFiles
from cordon_scanner.cloud.minimal_record import MinimalRecord
from cordon_scanner.cloud.policy import CloudPolicy, PolicyRejected
from cordon_scanner.cloud.results import SignedResults
from cordon_scanner.cloud.runtime import CordonRuntime
from cordon_scanner.cloud.transport import CloudError, CloudTransport


class TestBundleLoosening:
    def test_a_policy_that_cannot_be_compiled_is_none(self) -> None:
        assert Loosening._policy({"compiled_table": {}}) is None

    def test_a_scalar_is_one_item(self) -> None:
        assert Loosening._items("x") == {'"x"'}
        assert Loosening._items(None) == set()

    def test_a_grant_that_is_not_an_object_is_none(self) -> None:
        assert Loosening._granted("x", {}, "tenant", 1, datetime.now(UTC)) is None

    def test_a_lock_that_is_dropped_is_a_loosening(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def policy(locked_by: tuple[str, ...]) -> Any:
            return types.SimpleNamespace(
                lists=None, mandatory=False, locked_by=locked_by, scope="s"
            )

        monkeypatch.setattr(Loosening, "_lists", classmethod(lambda cls, *a: set()))
        monkeypatch.setattr(Loosening, "_defaults", classmethod(lambda cls, *a: set()))
        monkeypatch.setattr(Loosening, "_rules", classmethod(lambda cls, *a: set()))
        held, offered = policy(("a",)), policy(())
        monkeypatch.setattr(
            Loosening,
            "_policy",
            staticmethod(lambda bundle: held if bundle == {"h": 1} else offered),
        )
        assert Loosening.differences({"h": 1}, {"o": 1}) == {"locked_by"}


class TestResults:
    def test_a_target_that_is_not_a_directory_has_no_vendored_copies(self, tmp_path: Path) -> None:
        assert SignedResults.vendored(tmp_path / "not-a-folder") == []

    def test_an_inventory_that_cannot_be_built_is_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.report import aibom

        def refuse(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("no")

        monkeypatch.setattr(aibom.AiBom, "cyclonedx_document", staticmethod(refuse))
        result = types.SimpleNamespace(repository=None, dependencies=())
        assert SignedResults.ai_inventory(tmp_path, result) is None  # type: ignore[arg-type]

    def test_an_upload_the_server_refuses_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(SignedResults, "results_bytes", staticmethod(lambda r, v: b"{}"))
        monkeypatch.setattr(SignedResults, "statement", staticmethod(lambda *a, **k: {}))
        signed = types.SimpleNamespace(envelope={}, signing="none", bundle=None)
        monkeypatch.setattr(SignedResults, "sign", staticmethod(lambda statement, signer: signed))
        refused = types.SimpleNamespace(status=500, body={})
        monkeypatch.setattr(CloudTransport, "request", staticmethod(lambda *a, **k: refused))
        monkeypatch.setattr(CloudTransport, "error_text", staticmethod(lambda response: "busy"))
        credentials = types.SimpleNamespace(org="o", url="https://x.invalid", access_token="t")
        with pytest.raises(CloudError, match="refused: busy"):
            SignedResults.upload(
                types.SimpleNamespace(),  # type: ignore[arg-type]
                credentials,  # type: ignore[arg-type]
                exit_code=0,
                reason="r",
            )


class TestDeviceAttestation:
    def test_a_pypi_spec_that_is_not_pinned_has_no_split(self) -> None:
        assert DeviceAttestation._split_pypi("!!") is None

    def test_a_pinned_package_of_a_bad_spec_has_no_purl(self) -> None:
        kinds = DeviceAttestation.splitters()
        ecosystem = next(e for e, kind in kinds.items() if kind == "pypi")
        server = {"ecosystem": ecosystem, "package": "!!", "pinned": True}
        assert DeviceAttestation._purl(server) is None

    def test_a_spec_with_no_version_has_no_split(self) -> None:
        kinds = [
            k
            for k in set(DeviceAttestation.splitters().values())
            if not hasattr(DeviceAttestation, f"_split_{k}")
        ]
        assert kinds
        for kind in kinds:
            assert DeviceAttestation._split(kind, "name-only") is None


class TestSmallCloudModules:
    def test_the_system_keychain_is_used_unless_the_file_is_asked_for(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CORDON_CREDENTIAL_STORE", raising=False)
        monkeypatch.setattr(auth_module.SystemKeychain, "found", staticmethod(lambda: "KEYCHAIN"))
        assert CloudAuth.keychain() == "KEYCHAIN"

    def test_credentials_that_are_not_json_are_none(self) -> None:
        assert CloudAuth._parsed("{not json") is None

    def test_the_runtime_policy_is_the_local_one(self) -> None:
        runtime = CordonRuntime.__new__(CordonRuntime)
        runtime._local = types.SimpleNamespace(policy="POLICY")  # type: ignore[assignment]
        assert runtime.policy == "POLICY"  # type: ignore[comparison-overlap]

    @pytest.mark.parametrize("value", [5, "not a package", "pkg:npm/leftpad@1.0.0%"])
    def test_a_value_that_is_not_a_declarable_package_is_none(self, value: object) -> None:
        assert DeclaredPackages.read(value) is None

    def test_a_suppressed_finding_is_not_in_the_record(self) -> None:
        result = types.SimpleNamespace(
            findings=[types.SimpleNamespace(is_suppressed=True)],
            complete=True,
            content_gaps=(),
            rulepack_hash="h",
            rulepack_version="v",
        )
        record = MinimalRecord.of(result)  # type: ignore[arg-type]
        assert record["findings"] == []


class TestFixerOnFilesItCannotRead:
    SPEC = types.SimpleNamespace(name="x", from_version="1.0.0", to_version="1.0.1", payload={})

    def test_an_entry_that_is_not_an_object_is_not_changed(self) -> None:
        assert DependencyFixer._npm_entry("x", self.SPEC) is False  # type: ignore[arg-type]

    def test_a_legacy_tree_entry_that_is_not_an_object_is_skipped(self) -> None:
        tree = {"dependencies": {"y": "not an object"}}
        assert DependencyFixer._npm_legacy(tree, self.SPEC) == 0  # type: ignore[arg-type]

    @pytest.mark.parametrize("text", ["{not json", "[]"])
    def test_a_manifest_that_is_not_an_object_is_not_changed(
        self, tmp_path: Path, text: str
    ) -> None:
        manifest = tmp_path / "package.json"
        manifest.write_text(text, encoding="utf-8")
        assert DependencyFixer._npm_manifest(manifest, self.SPEC) is False  # type: ignore[arg-type]

    @pytest.mark.parametrize("text", ["{not json", "[]"])
    def test_a_lockfile_that_is_not_an_object_is_left_alone(
        self, tmp_path: Path, text: str
    ) -> None:
        (tmp_path / "package-lock.json").write_text(text, encoding="utf-8")
        with pytest.raises(FixRefused, match="no npm lockfile"):
            DependencyFixer.npm(tmp_path, self.SPEC)  # type: ignore[arg-type]


class TestPolicyBundles:
    def test_a_bundle_without_a_payload_is_malformed(self) -> None:
        credentials = types.SimpleNamespace(keys_from_customer=True, org="o")
        with pytest.raises(CloudError, match="malformed"):
            CloudPolicy._verify({}, credentials)  # type: ignore[arg-type]

    def test_a_suppression_missing_a_field_is_refused(self) -> None:
        with pytest.raises(CloudError, match="missing"):
            CloudPolicy._parse({"suppressions": [5, {}]}, "source")

    def test_a_bundle_with_no_policy_text_writes_no_file(self) -> None:
        assert CloudPolicy.materialise(types.SimpleNamespace(policy_yaml="  ")) is None  # type: ignore[arg-type]

    def test_a_rejection_is_a_cloud_error(self) -> None:
        assert issubclass(PolicyRejected, CloudError)


class TestLocalStoreNames:
    @pytest.mark.parametrize("name", ["short.upload", "x" * 90 + ".upload", "no-suffix"])
    def test_a_name_that_is_not_an_upload_is_none(self, name: str) -> None:
        assert StoreFiles.parse(name) is None

    def test_a_store_holds_at_least_one_decision(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="at least one"):
            LocalStore(tmp_path, max_cache=0)

    def test_a_key_that_is_not_a_digest_has_no_path(self, tmp_path: Path) -> None:
        store = LocalStore(tmp_path)
        with pytest.raises(ValueError, match="scan key"):
            store._scan_path("nope")
        with pytest.raises(ValueError, match="allow key"):
            store._allow_path("nope")


class TestTheBundleStoresAnswer:
    def test_an_answer_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(BundleError, match="not JSON"):
            BundlePuller._whole(b"{")

    def test_an_answer_that_is_not_a_bundle_answer_is_refused(self) -> None:
        with pytest.raises(BundleError, match="not a bundle answer"):
            BundlePuller._whole(b"[]")
