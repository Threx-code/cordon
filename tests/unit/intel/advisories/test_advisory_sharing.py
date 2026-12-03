"""One bundled advisory database per process, safe to share between threads (PERF-1).

```
  bundled() ──► the same instance every time ──► reset_caches() ──► a fresh one
  threads asking at once ──► one merge, every thread sees all of it
```
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from cordon_scanner.intel.advisories.shipped import ShippedAdvisories


class TestAdvisorySharing:
    def test_bundled_is_one_instance_until_a_feed_update(self) -> None:
        first = ShippedAdvisories.database()
        assert ShippedAdvisories.database() is first
        ShippedAdvisories.reset_caches()
        assert ShippedAdvisories.database() is not first

    def test_threads_asking_at_once_all_see_the_whole_answer(self) -> None:
        ShippedAdvisories.reset_caches()
        expected = len(ShippedAdvisories.database().matching("npm", "event-stream", "3.3.6"))
        ShippedAdvisories.reset_caches()
        database = ShippedAdvisories.database()
        with ThreadPoolExecutor(8) as pool:
            counts = list(
                pool.map(
                    lambda _: len(database.matching("npm", "event-stream", "3.3.6")), range(32)
                )
            )
        assert expected >= 1
        assert counts == [expected] * 32


class TestSyncedFilesThisInstallDidNotWrite:
    def test_a_manifest_that_is_not_a_mapping_records_no_digest(self, tmp_path) -> None:
        from cordon_scanner.intel.advisories import advisories

        (tmp_path / advisories.DIGESTS_NAME).write_text("[]", encoding="utf-8")
        assert advisories.AdvisoryFiles._digest_manifest(tmp_path) == {}

    def test_a_synced_file_without_a_manifest_is_refused(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.intel.advisories import advisories

        (tmp_path / "npm.json").write_text("{}", encoding="utf-8")
        # A fresh refusal record, so the refusal never reaches a later scan in this process.
        monkeypatch.setattr(advisories, "_REFUSED_SYNCED", set())
        monkeypatch.setattr(
            advisories.AdvisoryFiles, "user_sync_dir", staticmethod(lambda: tmp_path)
        )
        assert advisories.AdvisoryFiles.trusted_user_file("npm.json") is None

    def test_a_synced_file_that_cannot_be_hashed_is_refused(self, tmp_path, monkeypatch) -> None:
        import json

        from cordon_scanner.intel.advisories import advisories

        (tmp_path / "npm.json").write_text("{}", encoding="utf-8")
        (tmp_path / advisories.DIGESTS_NAME).write_text(
            json.dumps({"npm.json": "x"}), encoding="utf-8"
        )
        # A fresh refusal record, so the refusal never reaches a later scan in this process.
        monkeypatch.setattr(advisories, "_REFUSED_SYNCED", set())
        monkeypatch.setattr(
            advisories.AdvisoryFiles, "user_sync_dir", staticmethod(lambda: tmp_path)
        )
        monkeypatch.setattr(
            advisories.LocalSeal, "valid", staticmethod(lambda kind, manifest: True)
        )

        def unreadable(path):
            raise OSError("unreadable")

        monkeypatch.setattr(advisories.AdvisoryFiles, "digest_of", staticmethod(unreadable))
        assert advisories.AdvisoryFiles.trusted_user_file("npm.json") is None
