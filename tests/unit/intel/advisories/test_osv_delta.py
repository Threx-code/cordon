"""The refresh from OSV of advisories changed since the database was built, against a fake OSV."""

from __future__ import annotations

import json

import pytest

from cordon_scanner.intel.advisories import osv_delta, shipped
from cordon_scanner.intel.advisories.osv_delta import OsvDelta, OsvDeltaError

NOW = 1_800_000_000.0
BUILT = NOW - 30 * 3600


class FakeOsv:
    """OSV's bucket: a change list per ecosystem and one record per id."""

    def __init__(self) -> None:
        self.lists: dict[str, list[tuple[float, str]]] = {}
        self.records: dict[str, dict] = {}
        self.requests: list[str] = []
        self.down: set[str] = set()

    @staticmethod
    def _stamp(when: float) -> str:
        from datetime import UTC, datetime

        return datetime.fromtimestamp(when, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def get(self, path: str, *, byte_range=None, limit: int) -> bytes:
        self.requests.append(path)
        ecosystem, _, name = path.partition("/")
        if ecosystem in self.down:
            raise OsvDeltaError("OSV could not be reached (URLError)")
        if name == "modified_id.csv":
            rows = sorted(self.lists.get(ecosystem, []), reverse=True)
            body = "".join(f"{self._stamp(t)},{i}\n" for t, i in rows).encode()
            start, end = byte_range
            return body[start : end + 1]
        return json.dumps(self.records[name.removesuffix(".json")]).encode()

    @staticmethod
    def record(identifier: str, name: str, fixed: str, *, withdrawn: bool = False) -> dict:
        value = {
            "id": identifier,
            "summary": f"{name} is vulnerable",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": name},
                    "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                    ],
                }
            ],
        }
        if withdrawn:
            value["withdrawn"] = "2026-10-08T00:00:00Z"
        return value


class TestRefresh:
    @pytest.fixture
    def osv(self, monkeypatch, tmp_path) -> FakeOsv:
        fake = FakeOsv()
        monkeypatch.setattr(osv_delta, "ENABLED", True)
        monkeypatch.setattr(OsvDelta, "_get", staticmethod(fake.get))
        monkeypatch.setattr(OsvDelta, "state_dir", staticmethod(lambda: tmp_path / "delta"))
        shipped.ShippedAdvisories.reset_caches()
        yield fake
        shipped.ShippedAdvisories.reset_caches()

    def test_an_advisory_published_after_the_build_is_matched(self, osv: FakeOsv) -> None:
        osv.lists["npm"] = [
            (NOW - 3600, "GHSA-new1-0000-0001"),
            (BUILT - 60, "GHSA-old0-0000-0001"),
        ]
        osv.records["GHSA-new1-0000-0001"] = FakeOsv.record(
            "GHSA-new1-0000-0001", "made-up-pkg", "2.0.0"
        )
        result = OsvDelta.refresh(since=BUILT, now=NOW)
        assert result.error == ""
        assert result.records == 1
        assert result.through == NOW
        shipped.ShippedAdvisories.reset_caches()
        found = shipped.ShippedAdvisories._shipped_raw("npm")["made-up-pkg"]
        assert [r["id"] for r in found] == ["GHSA-new1-0000-0001"]

    def test_only_changes_after_the_build_are_fetched(self, osv: FakeOsv) -> None:
        osv.lists["npm"] = [(BUILT - 60, "GHSA-old0-0000-0001")]
        OsvDelta.refresh(since=BUILT, now=NOW)
        assert not [r for r in osv.requests if not r.endswith("modified_id.csv")]

    def test_the_next_refresh_starts_where_the_last_ended(self, osv: FakeOsv) -> None:
        OsvDelta.refresh(since=BUILT, now=NOW)
        osv.lists["npm"] = [(NOW - 60, "GHSA-new1-0000-0001")]
        osv.records["GHSA-new1-0000-0001"] = FakeOsv.record(
            "GHSA-new1-0000-0001", "made-up-pkg", "2.0.0"
        )
        assert OsvDelta.refresh(since=BUILT, now=NOW + 600).records == 0

    def test_a_withdrawn_record_removes_the_advisory(self, osv: FakeOsv) -> None:
        osv.lists["npm"] = [(NOW - 3600, "GHSA-new1-0000-0001")]
        osv.records["GHSA-new1-0000-0001"] = FakeOsv.record(
            "GHSA-new1-0000-0001", "made-up-pkg", "2.0.0"
        )
        OsvDelta.refresh(since=BUILT, now=NOW)
        osv.lists["npm"].append((NOW + 60, "GHSA-new1-0000-0001"))
        osv.records["GHSA-new1-0000-0001"] = FakeOsv.record(
            "GHSA-new1-0000-0001", "made-up-pkg", "2.0.0", withdrawn=True
        )
        OsvDelta.refresh(since=BUILT, now=NOW + 120)
        upserts, withdrawn = OsvDelta.read_overlay("npm")
        assert upserts == []
        assert "GHSA-new1-0000-0001" in withdrawn

    def test_git_churn_other_than_malicious_repositories_is_skipped(self, osv: FakeOsv) -> None:
        osv.lists["GIT"] = [(NOW - i, f"CVE-2026-{i:05d}") for i in range(1, 5000)]
        result = OsvDelta.refresh(since=BUILT, now=NOW)
        assert result.error == ""
        assert not [r for r in osv.requests if r.startswith("GIT/CVE")]

    def test_an_unreachable_ecosystem_is_named_and_the_others_apply(self, osv: FakeOsv) -> None:
        osv.down.add("PyPI")
        osv.lists["npm"] = [(NOW - 3600, "GHSA-new1-0000-0001")]
        osv.records["GHSA-new1-0000-0001"] = FakeOsv.record(
            "GHSA-new1-0000-0001", "made-up-pkg", "2.0.0"
        )
        result = OsvDelta.refresh(since=BUILT, now=NOW)
        assert "pypi" in result.error
        assert result.through == 0.0
        assert OsvDelta.read_overlay("npm")[0]

    def test_the_last_checks_error_is_reported_by_every_scan_until_the_next(
        self, osv: FakeOsv
    ) -> None:
        """The source is checked every RECHECK_SECONDS; reported only by the scan that checked,
        the next scan a minute later described the same intel without the unreachable source."""
        from cordon_scanner.intel.malware.feed import Feed, FeedClient

        osv.down.add("PyPI")
        first = FeedClient.status(use_feed=True, max_age=None, feed=Feed(root=None), now=NOW)
        later = FeedClient.status(use_feed=True, max_age=None, feed=Feed(root=None), now=NOW + 60)
        assert "pypi" in first.error.lower()
        assert later.error == first.error
        assert osv.requests.count("PyPI/modified_id.csv") >= 1
        osv.down.clear()
        recovered = FeedClient.status(
            use_feed=True,
            max_age=None,
            feed=Feed(root=None),
            now=NOW + osv_delta.RECHECK_SECONDS + 1,
        )
        assert "pypi" not in recovered.error.lower()

    def test_a_tampered_overlay_is_ignored(self, osv: FakeOsv) -> None:
        osv.lists["npm"] = [(NOW - 3600, "GHSA-new1-0000-0001")]
        osv.records["GHSA-new1-0000-0001"] = FakeOsv.record(
            "GHSA-new1-0000-0001", "made-up-pkg", "2.0.0"
        )
        OsvDelta.refresh(since=BUILT, now=NOW)
        path = OsvDelta.overlay_path("npm")
        document = json.loads(path.read_text(encoding="utf-8"))
        document["withdraw"] = ["GHSA-anything"]
        path.write_text(json.dumps(document), encoding="utf-8")
        assert OsvDelta.read_overlay("npm") == ([], frozenset())

    def test_disabled_makes_no_request(self, osv: FakeOsv, monkeypatch) -> None:
        monkeypatch.setattr(osv_delta, "ENABLED", False)
        OsvDelta.refresh(since=BUILT, now=NOW)
        assert osv.requests == []


class TestIntelUpdate:
    """`intel update` in a build without the feed's root -- every build until its key ceremony --
    refreshes from OSV's changes, and says whether that worked. It used to exit 2 ("Cordon itself
    failed") after a refresh that had worked, because only the feed counted as a refresh."""

    @pytest.fixture
    def osv(self, monkeypatch, tmp_path) -> FakeOsv:
        fake = FakeOsv()
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path / "cache"))
        monkeypatch.delenv("CORDON_OFFLINE", raising=False)
        monkeypatch.setattr(osv_delta, "ENABLED", True)
        monkeypatch.setattr(OsvDelta, "_get", staticmethod(fake.get))
        monkeypatch.setattr(OsvDelta, "state_dir", staticmethod(lambda: tmp_path / "delta"))
        shipped.ShippedAdvisories.reset_caches()
        yield fake
        shipped.ShippedAdvisories.reset_caches()

    @staticmethod
    def update(capsys) -> tuple[int, dict]:
        from cordon_scanner.cli.main import CommandLine

        code = CommandLine.run(["intel", "update", "--json"])
        return code, json.loads(capsys.readouterr().out)

    def test_a_complete_refresh_from_osv_is_an_update(self, osv: FakeOsv, capsys) -> None:
        code, status = self.update(capsys)
        assert status["feed_enabled"] is False and status["osv_current"] is True
        assert code == 0

    def test_an_unreachable_ecosystem_is_a_failed_update_and_says_why(
        self, osv: FakeOsv, capsys
    ) -> None:
        osv.down.add("PyPI")
        code, status = self.update(capsys)
        assert status["osv_current"] is False
        assert "pypi" in status["error"].lower()
        assert code == 2


class TestTheFetchItself:
    @staticmethod
    def answering(monkeypatch, answer: object) -> None:
        import io

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        class Opener:
            def open(self, request, timeout: float = 0):
                if isinstance(answer, BaseException):
                    raise answer
                return Response(answer)  # type: ignore[arg-type]

        monkeypatch.setattr(osv_delta.urllib.request, "build_opener", lambda *handlers: Opener())

    def test_a_body_is_read_and_a_range_past_the_end_is_empty(self, monkeypatch) -> None:
        import urllib.error

        self.answering(monkeypatch, b"2026-01-01T00:00:00Z,A-1\n")
        assert OsvDelta._get("npm/modified_id.csv", limit=100).startswith(b"2026")
        self.answering(monkeypatch, urllib.error.HTTPError("u", 416, "range", {}, None))  # type: ignore[arg-type]
        assert OsvDelta._get("npm/modified_id.csv", byte_range=(10, 20), limit=100) == b""

    @pytest.mark.parametrize(
        ("answer", "reason"),
        [
            ("http", "HTTP 503 from OSV"),
            ("down", "could not be reached"),
            ("large", "larger than expected"),
        ],
    )
    def test_anything_else_is_an_error(self, monkeypatch, answer: str, reason: str) -> None:
        import urllib.error

        # built only for the case that needs it: an HTTPError is an open response, and one made and never raised leaks
        given = {
            "http": lambda: urllib.error.HTTPError("u", 503, "busy", {}, None),  # type: ignore[arg-type]
            "down": lambda: urllib.error.URLError("refused"),
            "large": lambda: b"x" * 20,
        }[answer]()
        self.answering(monkeypatch, given)
        with pytest.raises(osv_delta.OsvDeltaError, match=reason):
            OsvDelta._get("npm/x.json", limit=10)

    def test_a_record_that_is_not_json_is_no_record(self, monkeypatch) -> None:
        monkeypatch.setattr(
            OsvDelta, "_get", staticmethod(lambda path, byte_range=None, limit=0: b"not json")
        )
        assert OsvDelta._record("npm", "A-1") is None

    def test_a_list_past_its_byte_limit_is_not_complete(self, monkeypatch) -> None:
        line = b"2099-01-01T00:00:00Z,GHSA-x\n"
        monkeypatch.setattr(osv_delta, "CHUNK", len(line))
        monkeypatch.setattr(osv_delta, "MAX_LIST_BYTES", len(line) * 2)
        monkeypatch.setattr(
            OsvDelta, "_get", staticmethod(lambda path, byte_range=None, limit=0: line)
        )
        changes, complete = OsvDelta.changed_since("npm", 0.0)
        assert complete is False and changes


class TestARefreshThatDidNotReachTheStart:
    def test_an_ecosystem_with_too_many_changes_says_to_sync(self, monkeypatch, tmp_path) -> None:
        monkeypatch.setattr(osv_delta, "ENABLED", True)
        monkeypatch.setattr(OsvDelta, "state_dir", staticmethod(lambda: tmp_path / "delta"))
        monkeypatch.setattr(
            OsvDelta, "refresh_ecosystem", staticmethod(lambda ecosystem, start: (0, False))
        )
        result = OsvDelta.refresh(0.0, now=1_000.0)
        assert result.through == 0.0
        assert "advisories sync" in result.error
