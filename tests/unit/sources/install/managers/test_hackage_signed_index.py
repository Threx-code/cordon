"""Haskell's signed metadata, index range fetch and private repository at their edges: a chain signed by keys made here (their
ids pinned in place of cabal's six), the index served by a stand-in server, and the refusals each part makes."""

from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import re
import tarfile
import urllib.error
import urllib.request
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from cordon_scanner.sources.install.managers.hackage.index import HackageIndex
from cordon_scanner.sources.install.managers.hackage.planner import HackagePlanner
from cordon_scanner.sources.install.managers.hackage.repository import HackageRepository
from cordon_scanner.sources.install.managers.hackage.trust import HackageTrust, IndexFacts
from cordon_scanner.sources.install.plan import InstallPlan, InstallRefused, PackageFile
from support import requires_posix_modes

NOW = datetime(2026, 11, 27, tzinfo=UTC)
LATER = "2030-01-01T00:00:00Z"
INDEX_SHA = "ab" * 32


class Keys:
    """One Ed25519 key and the root.json entry that names it."""

    def __init__(self) -> None:
        self.signer = Ed25519Signer.generate()
        self.entry: dict[str, Any] = {
            "keytype": "ed25519",
            "scheme": "ed25519",
            "keyval": {"public": base64.b64encode(self.signer.public).decode()},
        }
        self.id = hashlib.sha256(HackageTrust.canonical(self.entry)).hexdigest()

    def signature(self, signed: dict[str, Any]) -> dict[str, str]:
        sig = self.signer.sign(HackageTrust.canonical(signed))
        return {"keyid": self.id, "sig": base64.b64encode(sig).decode()}


class Chain:
    """root.json, timestamp.json and snapshot.json of a repository whose keys were made for the test."""

    def __init__(self) -> None:
        self.root, self.stamp, self.shot = Keys(), Keys(), Keys()

    @staticmethod
    def meta(data: bytes) -> dict[str, Any]:
        return {"length": len(data), "hashes": {"sha256": hashlib.sha256(data).hexdigest()}}

    @staticmethod
    def document(signed: dict[str, Any], *signers: Keys) -> bytes:
        signatures = [key.signature(signed) for key in signers]
        return json.dumps({"signed": signed, "signatures": signatures}).encode()

    def build(
        self,
        *,
        root_expires: str = LATER,
        stamp_expires: str = LATER,
        shot_expires: str = LATER,
        index: dict[str, Any] | None = None,
        shot_signer: Keys | None = None,
        stamp_keys: tuple[Keys, ...] = (),
        stamp_signers: tuple[Keys, ...] = (),
        stamp_threshold: int | None = 1,
    ) -> tuple[bytes, bytes, bytes]:
        holders = stamp_keys or (self.stamp,)
        stamp_role: dict[str, Any] = {"keyids": [k.id for k in holders]}
        if stamp_threshold is not None:
            stamp_role["threshold"] = stamp_threshold
        roles = {
            "timestamp": stamp_role,
            "snapshot": {"keyids": [self.shot.id], "threshold": 1},
        }
        keys = {k.id: k.entry for k in (self.root, self.shot, *holders)}
        root = self.document(
            {"_type": "Root", "expires": root_expires, "keys": keys, "roles": roles}, self.root
        )
        listed = index if index is not None else {"length": 4096, "hashes": {"sha256": INDEX_SHA}}
        snapshot_meta = {"<repo>/root.json": self.meta(root), "<repo>/01-index.tar": listed}
        shot = self.document(
            {"expires": shot_expires, "meta": snapshot_meta}, shot_signer or self.shot
        )
        stamp = self.document(
            {"expires": stamp_expires, "meta": {"<repo>/snapshot.json": self.meta(shot)}},
            *(stamp_signers or (self.stamp,)),
        )
        return root, stamp, shot

    def pinned(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(HackageTrust, "ROOT_KEYS", frozenset({self.root.id}))
        monkeypatch.setattr(HackageTrust, "THRESHOLD", 1)


class TestAChainSignedByThePinnedRoot:
    def test_it_states_the_length_and_hash_of_the_index(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        assert HackageTrust.index(*chain.build(), now=NOW) == IndexFacts(4096, INDEX_SHA)

    def test_a_snapshot_signed_by_another_roles_key_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        built = chain.build(shot_signer=chain.stamp)
        with pytest.raises(
            InstallRefused, match=r"snapshot\.json is not signed by the snapshot key"
        ):
            HackageTrust.index(*built, now=NOW)

    @pytest.mark.parametrize(
        ("field", "name"),
        [
            ("root_expires", "root.json"),
            ("stamp_expires", "timestamp.json"),
            ("shot_expires", "snapshot.json"),
        ],
    )
    def test_a_document_past_its_expiry_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, field: str, name: str
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        built = chain.build(**{field: "2026-01-01T00:00:00Z"})
        with pytest.raises(InstallRefused, match=f"{re.escape(name)} expired on 2026-01-01"):
            HackageTrust.index(*built, now=NOW)

    def test_a_snapshot_that_does_not_list_the_index_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        root, stamp, shot = chain.build()
        signed = json.loads(shot)["signed"]
        del signed["meta"]["<repo>/01-index.tar"]
        shot = chain.document(signed, chain.shot)
        stamp = chain.document(
            {"expires": LATER, "meta": {"<repo>/snapshot.json": chain.meta(shot)}}, chain.stamp
        )
        with pytest.raises(
            InstallRefused, match=r"snapshot\.json does not describe <repo>/01-index\.tar"
        ):
            HackageTrust.index(root, stamp, shot, now=NOW)

    def test_a_snapshot_that_names_another_root_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        root, stamp, shot = chain.build()
        with pytest.raises(
            InstallRefused, match=r"root\.json is not the file Hackage's snapshot\.json describes"
        ):
            HackageTrust.index(root + b" ", stamp, shot, now=NOW)

    @pytest.mark.parametrize(
        "index",
        [
            {"length": 0, "hashes": {"sha256": INDEX_SHA}},
            {"length": "4096", "hashes": {"sha256": INDEX_SHA}},
            {"length": 4096, "hashes": {"sha256": "ab"}},
            {"length": 4096, "hashes": {}},
        ],
    )
    def test_an_index_with_no_usable_length_and_hash_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, index: dict[str, Any]
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        with pytest.raises(InstallRefused, match="states no usable length and SHA-256"):
            HackageTrust.index(*chain.build(index=index), now=NOW)

    def test_a_key_whose_id_is_not_the_hash_of_its_entry_signs_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        root, stamp, shot = chain.build()
        document = json.loads(root)
        document["signed"]["keys"][chain.stamp.id]["scheme"] = "other"
        document["signatures"] = [chain.root.signature(document["signed"])]
        with pytest.raises(InstallRefused, match="not signed by the timestamp key"):
            HackageTrust.index(json.dumps(document).encode(), stamp, shot, now=NOW)

    def test_a_timestamp_signed_by_another_roles_key_is_refused_by_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        built = chain.build(stamp_signers=(chain.shot,))
        with pytest.raises(
            InstallRefused,
            match=r"Hackage's timestamp\.json is not signed by the timestamp key of root\.json",
        ):
            HackageTrust.index(*built, now=NOW)

    def test_a_document_expiring_this_instant_is_expired_and_one_a_moment_later_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        with pytest.raises(InstallRefused, match=r"snapshot\.json expired on 2026-11-27T00:00:00Z"):
            HackageTrust.index(*chain.build(shot_expires="2026-11-27T00:00:00Z"), now=NOW)
        built = chain.build(shot_expires="2026-11-27T00:00:30Z")
        assert HackageTrust.index(*built, now=NOW) == IndexFacts(4096, INDEX_SHA)

    @pytest.mark.parametrize("length", [1, 4096])
    def test_any_positive_length_is_taken(
        self, monkeypatch: pytest.MonkeyPatch, length: int
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        built = chain.build(index={"length": length, "hashes": {"sha256": INDEX_SHA}})
        assert HackageTrust.index(*built, now=NOW) == IndexFacts(length, INDEX_SHA)

    def test_a_role_that_asks_two_signatures_is_not_satisfied_by_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        other = Keys()
        holders = (chain.stamp, other)
        refused = chain.build(stamp_keys=holders, stamp_threshold=2, stamp_signers=(chain.stamp,))
        with pytest.raises(InstallRefused, match="not signed by the timestamp key"):
            HackageTrust.index(*refused, now=NOW)
        met = chain.build(stamp_keys=holders, stamp_threshold=2, stamp_signers=holders)
        assert HackageTrust.index(*met, now=NOW) == IndexFacts(4096, INDEX_SHA)

    def test_a_role_that_states_no_threshold_needs_one_signature(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        built = chain.build(stamp_keys=(chain.stamp, Keys()), stamp_threshold=None)
        assert HackageTrust.index(*built, now=NOW) == IndexFacts(4096, INDEX_SHA)

    def test_a_threshold_of_zero_still_needs_one_signature(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        built = chain.build(stamp_threshold=0, stamp_signers=(chain.shot,))
        with pytest.raises(InstallRefused, match="not signed by the timestamp key"):
            HackageTrust.index(*built, now=NOW)

    def test_each_document_is_named_when_it_is_not_json(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chain = Chain()
        chain.pinned(monkeypatch)
        root, stamp, shot = chain.build()
        with pytest.raises(InstallRefused, match=r"Hackage's root\.json is not JSON"):
            HackageTrust.index(b"x", stamp, shot, now=NOW)
        with pytest.raises(InstallRefused, match=r"Hackage's timestamp\.json is not JSON"):
            HackageTrust.index(root, b"x", shot, now=NOW)
        described = {"expires": LATER, "meta": {"<repo>/snapshot.json": chain.meta(b"x")}}
        with pytest.raises(InstallRefused, match=r"Hackage's snapshot\.json is not JSON"):
            HackageTrust.index(root, chain.document(described, chain.stamp), b"x", now=NOW)

    def test_a_file_is_held_to_both_the_length_and_the_hash_its_document_states(self) -> None:
        digest = hashlib.sha256(b"abc").hexdigest()
        signed = {"meta": {"f": {"length": 3, "hashes": {"sha256": digest}}}}
        assert HackageTrust.meta(signed, "f", b"abc", "timestamp.json")["length"] == 3
        for data in (b"abd", b"abcd"):
            with pytest.raises(InstallRefused, match="f is not the file Hackage's timestamp"):
                HackageTrust.meta(signed, "f", data, "timestamp.json")
        wrong_length = {"meta": {"f": {"length": 4, "hashes": {"sha256": digest}}}}
        with pytest.raises(InstallRefused, match="f is not the file"):
            HackageTrust.meta(wrong_length, "f", b"abc", "timestamp.json")

    def test_what_it_states_is_frozen_and_holds_nothing_else(self) -> None:
        facts = IndexFacts(1, "a" * 64)
        with pytest.raises(FrozenInstanceError):
            facts.length = 2  # type: ignore[misc]
        assert not hasattr(facts, "__dict__")


class TestTheCanonicalForm:
    def test_it_sorts_keys_and_leaves_no_spaces(self) -> None:
        assert (
            HackageTrust.canonical({"b": [1, "x"], "a": {"z": None}})
            == b'{"a":{"z":null},"b":[1,"x"]}'
        )

    def test_it_escapes_only_the_quote_and_the_backslash(self) -> None:
        assert HackageTrust.canonical('a"b\\c\n') == b'"a\\"b\\\\c\n"'

    def test_it_writes_the_booleans(self) -> None:
        assert HackageTrust.canonical([True, False]) == b"[true,false]"

    def test_a_number_that_is_not_an_integer_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="a number TUF does not allow"):
            HackageTrust.canonical({"expires": 1.5})


class TestTheDocumentsAndTheirKeys:
    def test_a_body_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"Hackage's timestamp\.json is not JSON"):
            HackageTrust.document(b"<html>", "timestamp.json")

    @pytest.mark.parametrize("body", [b"[]", b'{"signed": 3}', b"{}"])
    def test_a_body_that_is_not_a_signed_file_is_refused(self, body: bytes) -> None:
        with pytest.raises(InstallRefused, match="is not a signed TUF file"):
            HackageTrust.document(body, "root.json")

    def test_an_ed25519_key_is_read_from_its_entry(self) -> None:
        keys = Keys()
        assert HackageTrust.key(keys.entry) == keys.signer.public

    @pytest.mark.parametrize(
        "entry",
        [
            None,
            {"keytype": "rsa", "keyval": {"public": "AAAA"}},
            {"keytype": "ed25519", "keyval": {"public": "not base64!"}},
            {"keytype": "ed25519", "keyval": {"public": base64.b64encode(b"short").decode()}},
            {"keytype": "ed25519"},
        ],
    )
    def test_anything_else_is_no_key(self, entry: Any) -> None:
        assert HackageTrust.key(entry) is None

    def test_a_signature_counts_once_and_a_malformed_one_not_at_all(self) -> None:
        keys = Keys()
        signed = {"a": 1}
        good = keys.signature(signed)
        document = {
            "signed": signed,
            "signatures": [
                "not an entry",
                {"keyid": keys.id, "sig": "!!! not base64"},
                {"keyid": "unknown", "sig": good["sig"]},
                good,
                good,
            ],
        }
        public = {keys.id: keys.signer.public}
        assert HackageTrust.valid(document, public, {keys.id, "unknown"}) == 1
        assert HackageTrust.valid(document, public, set()) == 0

    @pytest.mark.parametrize("stated", [{}, {"expires": "soon"}])
    def test_an_expiry_that_is_not_a_date_is_refused(self, stated: dict[str, Any]) -> None:
        with pytest.raises(InstallRefused, match="states no expiry"):
            HackageTrust.expired(stated, NOW, "snapshot.json")

    def test_a_date_with_no_zone_is_read_as_utc(self) -> None:
        HackageTrust.expired({"expires": "2030-01-01T00:00:00"}, NOW, "snapshot.json")
        with pytest.raises(InstallRefused, match="expired on 2020-01-01T00:00:00"):
            HackageTrust.expired({"expires": "2020-01-01T00:00:00"}, NOW, "snapshot.json")

    def test_a_zulu_date_is_read_to_the_second(self) -> None:
        HackageTrust.expired({"expires": "2026-11-27T00:00:30Z"}, NOW, "snapshot.json")
        with pytest.raises(InstallRefused, match="expired on 2026-11-26T23:59:59Z"):
            HackageTrust.expired({"expires": "2026-11-26T23:59:59Z"}, NOW, "snapshot.json")

    def test_only_the_start_of_a_very_long_date_is_quoted(self) -> None:
        stated = "2026-01-01T00:00:00." + "0" * 40 + "Z"
        with pytest.raises(InstallRefused, match=r"expired on 2026-01-01T00:00:00\.0000000000$"):
            HackageTrust.expired({"expires": stated}, NOW, "snapshot.json")

    def test_a_key_with_stray_characters_in_its_encoding_is_no_key(self) -> None:
        keys = Keys()
        padded = {**keys.entry, "keyval": {"public": keys.entry["keyval"]["public"] + "!"}}
        assert HackageTrust.key(padded) is None

    def test_a_signature_with_stray_characters_in_its_encoding_counts_for_nothing(self) -> None:
        keys = Keys()
        signed = {"a": 1}
        sig = keys.signature(signed)["sig"] + "!"
        document = {"signed": signed, "signatures": [{"keyid": keys.id, "sig": sig}]}
        assert HackageTrust.valid(document, {keys.id: keys.signer.public}, {keys.id}) == 0


class Served:
    """What a server sent back for a range request."""

    def __init__(self, status: int, content_range: str, body: bytes) -> None:
        self.status = status
        self.headers = {"Content-Range": content_range}
        self.body = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self.body.read(size)

    def __enter__(self) -> Served:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Opener:
    """Stands in for the opener `urllib.request.build_opener` makes: answers with `outcome` or raises it."""

    def __init__(self, outcome: Served | BaseException) -> None:
        self.outcome = outcome
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float | None] = []

    def open(self, request: urllib.request.Request, timeout: float | None = None) -> Served:
        self.requests.append(request)
        self.timeouts.append(timeout)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome

    def installed(self, monkeypatch: pytest.MonkeyPatch) -> Opener:
        monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: self)
        return self


class TestTheRangeFetch:
    def test_it_asks_for_exactly_the_bytes_it_needs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        opener = Opener(Served(206, "bytes 10-13/100", b"abcd")).installed(monkeypatch)
        assert b"".join(HackageIndex.ranged(10, 14)) == b"abcd"
        assert opener.requests[0].get_header("Range") == "bytes=10-13"
        assert opener.requests[0].full_url == HackageIndex.URL
        assert opener.timeouts == [60]

    def test_only_the_start_of_what_the_server_stated_is_quoted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Opener(Served(200, "x" * 100, b"abcd")).installed(monkeypatch)
        with pytest.raises(InstallRefused) as refused:
            list(HackageIndex.ranged(10, 14))
        assert f"(200, '{'x' * 60}')" in str(refused.value)

    def test_the_error_response_is_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        body = io.BytesIO(b"busy")
        error = urllib.error.HTTPError(HackageIndex.URL, 503, "busy", {}, body)  # type: ignore[arg-type]
        Opener(error).installed(monkeypatch)
        with pytest.raises(InstallRefused):
            list(HackageIndex.ranged(0, 10))
        assert body.closed

    @pytest.mark.parametrize(("status", "stated"), [(200, ""), (206, "bytes 0-3/100"), (206, "")])
    def test_an_answer_that_is_not_that_range_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, status: int, stated: str
    ) -> None:
        Opener(Served(status, stated, b"abcd")).installed(monkeypatch)
        with pytest.raises(InstallRefused, match="did not serve the byte range of the index"):
            list(HackageIndex.ranged(10, 14))

    def test_a_body_longer_than_the_range_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Opener(Served(206, "bytes 10-13/100", b"abcdef")).installed(monkeypatch)
        with pytest.raises(InstallRefused, match="longer than the one asked for"):
            list(HackageIndex.ranged(10, 14))

    def test_an_http_error_is_named_with_its_code(self, monkeypatch: pytest.MonkeyPatch) -> None:
        error = urllib.error.HTTPError(HackageIndex.URL, 503, "busy", {}, io.BytesIO(b""))  # type: ignore[arg-type]
        Opener(error).installed(monkeypatch)
        with pytest.raises(InstallRefused, match=r"HTTP 503 from hackage\.haskell\.org fetching"):
            list(HackageIndex.ranged(0, 10))

    @pytest.mark.parametrize(
        ("failure", "named"),
        [
            (urllib.error.URLError("no route"), "URLError"),
            (http.client.RemoteDisconnected("closed"), "RemoteDisconnected"),
            (ConnectionResetError("reset"), "ConnectionResetError"),
        ],
    )
    def test_a_connection_failure_is_named(
        self, monkeypatch: pytest.MonkeyPatch, failure: BaseException, named: str
    ) -> None:
        Opener(failure).installed(monkeypatch)
        with pytest.raises(InstallRefused, match=rf"{named}.* fetching the index"):
            list(HackageIndex.ranged(0, 10))


class TestTheCachedIndex:
    DATA = bytes(range(256)) * 16

    def facts(self) -> IndexFacts:
        return IndexFacts(len(self.DATA), hashlib.sha256(self.DATA).hexdigest())

    @requires_posix_modes
    def test_the_whole_index_is_fetched_from_the_server_when_none_is_cached(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        n = len(self.DATA)
        opener = Opener(Served(206, f"bytes 0-{n - 1}/{n}", self.DATA)).installed(monkeypatch)
        path = HackageIndex.current(tmp_path / "cache", self.facts())
        assert path.read_bytes() == self.DATA
        assert opener.requests[0].get_header("Range") == f"bytes=0-{n - 1}"
        assert path.stat().st_mode & 0o777 == 0o600

    def test_a_complete_cache_is_asked_only_for_the_closing_blocks(self, tmp_path: Path) -> None:
        (tmp_path / HackageIndex.FILE).write_bytes(self.DATA)
        starts: list[int] = []

        def fetch(start: int) -> list[bytes]:
            starts.append(start)
            return [self.DATA[start:]]

        path = HackageIndex.current(tmp_path, self.facts(), fetch)
        assert path.read_bytes() == self.DATA
        assert starts == [len(self.DATA) - HackageIndex.CLOSING]

    def test_a_cache_longer_than_the_signed_index_is_fetched_again_whole(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / HackageIndex.FILE).write_bytes(self.DATA + b"x" * 10)
        starts: list[int] = []

        def fetch(start: int) -> list[bytes]:
            starts.append(start)
            return [self.DATA[start:]]

        assert HackageIndex.current(tmp_path, self.facts(), fetch).read_bytes() == self.DATA
        assert starts == [0]

    def test_a_cache_whose_tail_is_wrong_is_fetched_again_from_the_start(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / HackageIndex.FILE).write_bytes(b"\xff" * 3000)
        starts: list[int] = []

        def fetch(start: int) -> list[bytes]:
            starts.append(start)
            return [self.DATA[start:]]

        assert HackageIndex.current(tmp_path, self.facts(), fetch).read_bytes() == self.DATA
        assert starts == [3000 - HackageIndex.CLOSING, 0]

    def test_a_link_in_place_of_the_cache_file_is_replaced_and_its_target_left_alone(
        self, tmp_path: Path
    ) -> None:
        victim = tmp_path / "victim"
        victim.write_bytes(b"precious")
        (tmp_path / HackageIndex.FILE).symlink_to(victim)
        path = HackageIndex.current(tmp_path, self.facts(), lambda start: [self.DATA[start:]])
        assert path.read_bytes() == self.DATA
        assert not path.is_symlink()
        assert victim.read_bytes() == b"precious"

    def test_what_a_tar_ends_in_is_the_two_zero_blocks_hackage_appends_over(self) -> None:
        assert (HackageIndex.BLOCK, HackageIndex.CLOSING) == (512, 1024)

    @requires_posix_modes
    def test_the_cache_folder_is_made_private_with_its_parents(self, tmp_path: Path) -> None:
        folder = tmp_path / "one" / "two"
        HackageIndex.current(folder, self.facts(), lambda start: [self.DATA[start:]])
        assert folder.stat().st_mode & 0o777 == 0o700

    def test_a_cache_shorter_than_the_closing_blocks_is_fetched_from_the_start(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / HackageIndex.FILE).write_bytes(self.DATA[:500])
        starts: list[int] = []

        def fetch(start: int) -> list[bytes]:
            starts.append(start)
            return [self.DATA[start:]]

        assert HackageIndex.current(tmp_path, self.facts(), fetch).read_bytes() == self.DATA
        assert starts == [0]

    def test_bytes_that_do_not_match_are_fetched_once_when_nothing_was_cached(
        self, tmp_path: Path
    ) -> None:
        starts: list[int] = []

        def fetch(start: int) -> list[bytes]:
            starts.append(start)
            return [b"\xff" * (len(self.DATA) - start)]

        with pytest.raises(InstallRefused, match="not the file the signed snapshot describes"):
            HackageIndex.current(tmp_path, self.facts(), fetch)
        assert starts == [0]

    def test_bytes_past_the_signed_length_are_cut_off_before_the_hash_is_taken(
        self, tmp_path: Path
    ) -> None:
        path = HackageIndex.current(
            tmp_path, self.facts(), lambda start: [self.DATA[start:] + b"extra"]
        )
        assert path.read_bytes() == self.DATA


class Tarball:
    """A tar of the entries a Hackage index holds, written to a file."""

    @staticmethod
    def write(path: Path, entries: list[tuple[str, bytes]]) -> Path:
        with tarfile.open(path, "w") as tar:
            for name, data in entries:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return path

    @staticmethod
    def raw(entries: list[tuple[str, bytes]], *, closing: bool = True) -> bytes:
        """The same entries as bytes in the plain tar format, names kept as bytes, with the closing zero blocks unless left off."""
        out = b""
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            header = info.tobuf(tarfile.USTAR_FORMAT, "utf-8", "surrogateescape")
            out += header + data + b"\0" * (-len(data) % 512)
        return out + (b"\0" * 1024 if closing else b"")


class TestTheIndexEntries:
    WANTED: ClassVar[set[tuple[str, str]]] = {("aeson", "2.3.0.0"), ("aeson", "9.9")}

    def test_an_entry_of_the_wrong_shape_size_or_name_is_left_out(self, tmp_path: Path) -> None:
        path = Tarball.write(
            tmp_path / "index.tar",
            [
                ("aeson/2.3.0.0/package.json", b"kept"),
                ("aeson/2.3.0.0", b"two parts"),
                ("other/1.0/package.json", b"not wanted"),
                ("aeson/9.9/package.json", b"x" * (HackageIndex.MAX_ENTRY + 1)),
                ("aeson/2.3.0.0/aeson.cabal", b"another file"),
            ],
        )
        assert HackageIndex.entries(path, self.WANTED, "package.json") == {
            ("aeson", "2.3.0.0"): b"kept"
        }

    def test_the_last_revision_of_a_cabal_file_wins(self, tmp_path: Path) -> None:
        path = Tarball.write(
            tmp_path / "index.tar",
            [("aeson/9.9/aeson.cabal", b"first"), ("aeson/9.9/aeson.cabal", b"second")],
        )
        assert HackageIndex.entries(path, self.WANTED, "<name>.cabal") == {
            ("aeson", "9.9"): b"second"
        }

    def test_a_header_with_no_body_at_the_very_end_of_the_file_is_read(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "index.tar"
        path.write_bytes(Tarball.raw([("aeson/9.9/package.json", b"")], closing=False))
        assert HackageIndex.entries(path, self.WANTED, "package.json") == {("aeson", "9.9"): b""}

    @pytest.mark.parametrize("size", [1, 511, 512, 513, 1024])
    def test_the_next_header_is_found_after_a_body_of_any_size(
        self, tmp_path: Path, size: int
    ) -> None:
        path = tmp_path / "index.tar"
        path.write_bytes(
            Tarball.raw([("pad/1.0/package.json", b"x" * size), ("aeson/9.9/package.json", b"ok")])
        )
        assert HackageIndex.entries(path, self.WANTED, "package.json") == {("aeson", "9.9"): b"ok"}

    def test_an_entry_of_exactly_a_mebibyte_is_taken_and_one_byte_more_is_not(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "index.tar"
        path.write_bytes(Tarball.raw([("aeson/9.9/package.json", b"x" * (1 << 20))]))
        taken = HackageIndex.entries(path, self.WANTED, "package.json")
        assert len(taken[("aeson", "9.9")]) == 1 << 20
        path.write_bytes(Tarball.raw([("aeson/9.9/package.json", b"x" * ((1 << 20) + 1))]))
        assert HackageIndex.entries(path, self.WANTED, "package.json") == {}

    def test_a_name_of_the_full_hundred_characters_is_read_whole(self, tmp_path: Path) -> None:
        name = "p" * 83 + "/1.0/package.json"
        assert len(name) == 100
        path = tmp_path / "index.tar"
        path.write_bytes(Tarball.raw([(name, b"long")]))
        found = HackageIndex.entries(path, {("p" * 83, "1.0")}, "package.json")
        assert found == {("p" * 83, "1.0"): b"long"}

    def test_a_name_that_is_not_utf8_is_read_with_the_bad_byte_replaced(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "index.tar"
        path.write_bytes(
            Tarball.raw([("aeson/\udcff/package.json", b"bad"), ("aeson/9.9/package.json", b"ok")])
        )
        wanted = {("aeson", "9.9"), ("aeson", "�")}
        assert HackageIndex.entries(path, wanted, "package.json") == {
            ("aeson", "�"): b"bad",
            ("aeson", "9.9"): b"ok",
        }

    def test_a_header_whose_size_is_not_octal_is_refused(self, tmp_path: Path) -> None:
        path = Tarball.write(tmp_path / "index.tar", [("aeson/9.9/package.json", b"{}")])
        raw = bytearray(path.read_bytes())
        raw[124:136] = b"zzzzzzzzzzz\0"
        path.write_bytes(bytes(raw))
        with pytest.raises(InstallRefused, match="an entry Cordon cannot read"):
            HackageIndex.entries(path, self.WANTED, "package.json")


class TestTheHashesOfARelease:
    KEY = ("aeson", "2.3.0.0")

    @staticmethod
    def signed(targets: Any) -> bytes:
        return json.dumps({"signed": {"targets": targets}}).encode()

    def test_the_digests_of_the_releases_tarball_are_read(self) -> None:
        text = self.signed(
            {"<repo>/package/aeson-2.3.0.0.tar.gz": {"hashes": {"sha256": "aa", "md5": "bb"}}}
        )
        assert HackageIndex.hashes(text, self.KEY) == {"sha256": "aa", "md5": "bb"}

    def test_a_digest_that_is_not_text_is_dropped(self) -> None:
        text = self.signed(
            {"<repo>/package/aeson-2.3.0.0.tar.gz": {"hashes": {"sha256": "aa", "n": 5}}}
        )
        assert HackageIndex.hashes(text, self.KEY) == {"sha256": "aa"}

    @pytest.mark.parametrize(
        "text",
        [
            b"not json",
            b'{"signed": []}',
            b'{"signed": {}}',
            json.dumps({"signed": {"targets": []}}).encode(),
            json.dumps(
                {"signed": {"targets": {"<repo>/package/aeson-2.3.0.0.tar.gz": 3}}}
            ).encode(),
            json.dumps(
                {"signed": {"targets": {"<repo>/package/aeson-2.3.0.0.tar.gz": {"hashes": []}}}}
            ).encode(),
            json.dumps(
                {
                    "signed": {
                        "targets": {"<repo>/package/other-1.0.tar.gz": {"hashes": {"sha256": "aa"}}}
                    }
                }
            ).encode(),
        ],
    )
    def test_anything_else_holds_no_digests(self, text: bytes) -> None:
        assert HackageIndex.hashes(text, self.KEY) == {}

    def test_a_release_whose_entry_states_no_digests_is_left_out(self, tmp_path: Path) -> None:
        empty = self.signed({"<repo>/package/aeson-2.3.0.0.tar.gz": {"hashes": {}}})
        path = Tarball.write(tmp_path / "index.tar", [("aeson/2.3.0.0/package.json", empty)])
        assert HackageIndex.targets(path, {self.KEY}) == {}


class TestThePlan:
    def freeze(self, tmp_path: Path, text: str) -> Path:
        (tmp_path / "cabal.project.freeze").write_text(text, encoding="utf-8")
        return tmp_path

    def test_a_project_whose_freeze_pins_releases_is_planned_from_the_signed_hashes(
        self, tmp_path: Path
    ) -> None:
        project = self.freeze(
            tmp_path, "constraints: any.aeson ==2.3.0.0,\n             any.ghc-prim ==0.11.0\n"
        )

        def hashes(wanted: set[tuple[str, str]]) -> dict[tuple[str, str], dict[str, str]]:
            return {("aeson", "2.3.0.0"): {"sha256": "ab" * 32}}

        plan = HackagePlanner.plan(["build"], project, hashes)
        assert [(f.name, f.version) for f in plan.files] == [("aeson", "2.3.0.0")]

    def test_a_freeze_that_pins_nothing_is_refused(self, tmp_path: Path) -> None:
        project = self.freeze(tmp_path, "constraints:\nflags: +x\n")
        with pytest.raises(InstallRefused, match=r"cabal\.project\.freeze pins no package version"):
            HackagePlanner.plan(["build"], project, lambda wanted: {})

    def test_a_hash_that_is_not_hex_is_refused(self, tmp_path: Path) -> None:
        project = self.freeze(tmp_path, "constraints: any.aeson ==2.3.0.0\n")
        with pytest.raises(InstallRefused, match="holds no SHA-256 for this release"):
            HackagePlanner.plan(
                ["build"], project, lambda wanted: {("aeson", "2.3.0.0"): {"sha256": "z" * 64}}
            )


class TestThePrivateRepository:
    def test_a_package_name_cabals_repository_cannot_hold_is_refused(self, tmp_path: Path) -> None:
        file = PackageFile(
            "hackage", "../escape", "1.0", "https://hackage.haskell.org/x", "sha256",
            b"\0" * 32, separator="-",
        )  # fmt: skip
        with pytest.raises(InstallRefused, match="a package name cabal's repository cannot hold"):
            HackageRepository.build(InstallPlan("hackage", [file]), tmp_path, {}, tmp_path / "repo")
        assert not any((tmp_path / "repo").iterdir())

    def test_a_tarball_without_a_revision_is_copied_alone(self, tmp_path: Path) -> None:
        file = PackageFile(
            "hackage", "split", "0.2.5.1", "https://hackage.haskell.org/x", "sha256",
            b"\0" * 32, separator="-",
        )  # fmt: skip
        (tmp_path / file.filename).write_bytes(b"tarball")
        HackageRepository.build(InstallPlan("hackage", [file]), tmp_path, {}, tmp_path / "repo")
        assert [p.name for p in (tmp_path / "repo").iterdir()] == ["split-0.2.5.1.tar.gz"]

    def test_a_project_that_names_no_other_source_passes(self) -> None:
        HackageRepository.refuse_own_sources({"cabal.project": "packages: .\n"}, ["build", "all"])

    @pytest.mark.parametrize("word", ["-z", "--project-file=other.project", "--project-dir=/x"])
    def test_a_flag_that_points_cabal_at_other_configuration_is_refused(self, word: str) -> None:
        with pytest.raises(InstallRefused, match="points cabal at a configuration Cordon does not"):
            HackageRepository.refuse_own_sources({}, ["build", word])
