"""What the parent keeps of an expander's answer: each section checked against what it may hold,
each member read back only if it is still the size and digest the expander gave, the spill
directory held by a lock and swept when no scan holds it."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest

from cordon_scanner.engine.isolation import expander as expander_module
from cordon_scanner.engine.isolation.expander import (
    PREFIX,
    ArchiveExpander,
    ExpandWork,
    RefusalReasons,
    SpillDirectory,
)
from cordon_scanner.foundation.errors import ArchiveError
from cordon_scanner.foundation.files.locks import FileLocks
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from support import Private


class Spills:
    """Spill directories under a temp area of the test's own."""

    @pytest.fixture(autouse=True)
    def temp_area(self, tmp_path, monkeypatch):
        area = tmp_path / "temp"
        area.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(area))
        self.area = area

    def abandoned(self, *, ready: bool, locked: bool, age: float = 0.0) -> Path:
        entry = self.area / f"{PREFIX}{os.urandom(4).hex()}"
        entry.mkdir(mode=0o700)
        if ready:
            (entry / SpillDirectory.READY).write_text("", encoding="utf-8")
        if locked:
            (entry / SpillDirectory.LOCK).write_text("", encoding="utf-8")
        past = time.time() - age
        os.utime(entry, (past, past))
        return entry


class TestTheSpillDirectoryOfAScan(Spills):
    def test_a_live_scans_directory_is_private_and_held(self) -> None:
        spill = SpillDirectory()
        try:
            assert Private.holds(spill.path, 0o700)
            assert spill.path.parent == self.area
            assert SpillDirectory._abandoned(spill.path, 0.0) is False
        finally:
            spill.remove()
        assert not spill.path.exists()

    def test_a_lock_held_by_another_scan_means_the_directory_is_not_ours(self, monkeypatch) -> None:
        monkeypatch.setattr(FileLocks, "take", staticmethod(lambda fd: False))
        with pytest.raises(OSError, match="held elsewhere"):
            SpillDirectory._hold(self.area / "lock")

    def test_a_platform_with_no_locking_holds_nothing(self, monkeypatch) -> None:
        monkeypatch.setattr(FileLocks, "available", staticmethod(lambda: False))
        assert SpillDirectory._hold(self.area / "lock") is None
        assert not (self.area / "lock").exists()

    def test_a_directory_whose_scan_is_gone_is_abandoned_at_once(self) -> None:
        entry = self.abandoned(ready=True, locked=True)
        assert SpillDirectory._abandoned(entry, 0.0) is True

    def test_a_directory_not_yet_ready_is_judged_by_its_age(self) -> None:
        entry = self.abandoned(ready=False, locked=True)
        assert SpillDirectory._abandoned(entry, 10.0) is False
        assert SpillDirectory._abandoned(entry, SpillDirectory.STALE_SECONDS + 1) is True

    def test_a_ready_directory_with_no_lock_is_judged_by_its_age(self) -> None:
        entry = self.abandoned(ready=True, locked=False)
        assert SpillDirectory._abandoned(entry, 10.0) is False
        assert SpillDirectory._abandoned(entry, SpillDirectory.STALE_SECONDS + 1) is True

    def test_where_there_is_no_locking_only_age_decides(self, monkeypatch) -> None:
        monkeypatch.setattr(FileLocks, "available", staticmethod(lambda: False))
        entry = self.abandoned(ready=True, locked=True)
        assert SpillDirectory._abandoned(entry, 10.0) is False
        assert SpillDirectory._abandoned(entry, SpillDirectory.STALE_SECONDS + 1) is True

    def test_a_sweep_removes_what_no_scan_holds_and_keeps_the_rest(self) -> None:
        live = SpillDirectory()
        gone = self.abandoned(ready=True, locked=True)
        recent = self.abandoned(ready=False, locked=False)
        plain_file = self.area / f"{PREFIX}file"
        plain_file.write_text("x", encoding="utf-8")
        link = self.area / f"{PREFIX}link"
        link.symlink_to(self.area, target_is_directory=True)
        try:
            assert SpillDirectory.sweep() == 1
            assert not gone.exists()
            assert (
                live.path.exists() and recent.exists() and plain_file.exists() and link.is_symlink()
            )
        finally:
            live.remove()

    def test_a_directory_that_vanishes_during_a_sweep_is_skipped(self, monkeypatch) -> None:
        self.abandoned(ready=True, locked=True)
        real = Path.lstat

        def failing(self, *args, **kwargs):
            if self.name.startswith(PREFIX):
                raise OSError("gone")
            return real(self, *args, **kwargs)

        monkeypatch.setattr(Path, "lstat", failing)
        assert SpillDirectory.sweep() == 0


class TestMembersLeavingTheExpander(Spills):
    def test_bytes_are_written_under_a_generated_name_with_their_digest(self) -> None:
        name, size, digest, prefix = ExpandWork.spill(b"hello", self.area)
        assert len(name) == 32 and (self.area / name).read_bytes() == b"hello"
        assert (size, prefix) == (5, -1)
        assert digest == hashlib.sha256(b"hello").hexdigest()
        assert Private.holds(self.area / name, 0o600)

    def test_a_member_kept_on_disk_is_moved_and_its_prefix_recorded(self) -> None:
        from cordon_scanner.foundation.files.spill import SpilledBytes

        source = self.area / "big"
        source.write_bytes(b"0123456789")
        target = self.area / "out"
        target.mkdir()
        member = SpilledBytes(b"0123", str(source), 10)
        name, size, digest, prefix = ExpandWork.spill(member, target)
        assert (size, prefix) == (10, 4)
        assert digest == hashlib.sha256(b"0123456789").hexdigest()
        assert (target / name).read_bytes() == b"0123456789" and not source.exists()

    def test_an_expander_with_no_scan_state_refuses_to_run(self, monkeypatch) -> None:
        from cordon_scanner.engine.parallel import ParallelScanner

        monkeypatch.setattr(ParallelScanner, "_worker", None)
        with pytest.raises(RuntimeError, match="no scan state"):
            ExpandWork.run(("a", "a", None, "d"))


class TestReadingAMemberBack(Spills):
    @staticmethod
    def spilled(directory: Path, data: bytes) -> tuple[Path, int, str]:
        name = os.urandom(16).hex()
        (directory / name).write_bytes(data)
        return directory / name, len(data), hashlib.sha256(data).hexdigest()

    def test_bytes_that_are_what_was_said_come_back_and_the_file_goes(self) -> None:
        path, size, digest = self.spilled(self.area, b"payload")
        assert ArchiveExpander._read_back(path, size, digest, -1) == b"payload"
        assert not path.exists()

    def test_a_missing_file_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="could not be read back"):
            ArchiveExpander._read_back(self.area / "absent", 1, "0" * 64, -1)

    def test_a_link_is_never_followed(self, monkeypatch) -> None:
        target = self.area / "secret"
        target.write_bytes(b"payload")
        link = self.area / "link"
        digest = hashlib.sha256(b"payload").hexdigest()
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            # An account that may not make links (Windows without the privilege) cannot be handed one: what it is handed instead is
            # the entry `lstat` reports as a link, which the product refuses the same way.
            monkeypatch.setattr(
                expander_module.os,
                "lstat",
                lambda p: SimpleNamespace(st_mode=0o120777, st_file_attributes=0),
            )
            monkeypatch.delattr(expander_module.os, "O_NOFOLLOW", raising=False)
            link = target
            with pytest.raises(ArchiveError, match="a link is never followed"):
                ArchiveExpander._read_back(link, 7, digest, -1)
            return
        with pytest.raises(ArchiveError, match="could not be read back"):
            ArchiveExpander._read_back(link, 7, digest, -1)

    def test_without_a_no_follow_open_a_link_is_refused_before_it_is_opened(
        self, monkeypatch
    ) -> None:
        monkeypatch.delattr(expander_module.os, "O_NOFOLLOW", raising=False)
        path, size, digest = self.spilled(self.area, b"payload")
        linked = SimpleNamespace(st_mode=0o120777, st_file_attributes=0)
        monkeypatch.setattr(expander_module.os, "lstat", lambda p: linked)
        with pytest.raises(ArchiveError, match="a link is never followed"):
            ArchiveExpander._read_back(path, size, digest, -1)

    def test_without_a_no_follow_open_a_reparse_point_is_refused(self, monkeypatch) -> None:
        monkeypatch.delattr(expander_module.os, "O_NOFOLLOW", raising=False)
        path, size, digest = self.spilled(self.area, b"payload")
        junction = SimpleNamespace(st_mode=0o100644, st_file_attributes=0x400)
        monkeypatch.setattr(expander_module.os, "lstat", lambda p: junction)
        with pytest.raises(ArchiveError, match="a link is never followed"):
            ArchiveExpander._read_back(path, size, digest, -1)

    def test_without_a_no_follow_open_a_file_that_cannot_be_examined_is_refused(
        self, monkeypatch
    ) -> None:
        monkeypatch.delattr(expander_module.os, "O_NOFOLLOW", raising=False)
        with pytest.raises(ArchiveError, match="could not be read back"):
            ArchiveExpander._read_back(self.area / "absent", 1, "0" * 64, -1)

    def test_without_a_no_follow_open_a_file_swapped_after_it_was_examined_is_refused(
        self, monkeypatch
    ) -> None:
        monkeypatch.delattr(expander_module.os, "O_NOFOLLOW", raising=False)
        path, size, digest = self.spilled(self.area, b"payload")
        other, _, _ = self.spilled(self.area, b"other")
        before = other.stat()
        monkeypatch.setattr(expander_module.os, "lstat", lambda p: before)
        with pytest.raises(ArchiveError, match="replaced by a link"):
            ArchiveExpander._read_back(path, size, digest, -1)

    def test_without_a_no_follow_open_an_ordinary_file_is_read(self, monkeypatch) -> None:
        monkeypatch.delattr(expander_module.os, "O_NOFOLLOW", raising=False)
        path, size, digest = self.spilled(self.area, b"payload")
        assert ArchiveExpander._read_back(path, size, digest, -1) == b"payload"

    def test_a_file_changed_since_the_expander_wrote_it_is_refused(self) -> None:
        path, size, digest = self.spilled(self.area, b"payload")
        path.write_bytes(b"PAYLOAD")
        with pytest.raises(ArchiveError, match="changed between"):
            ArchiveExpander._read_back(path, size, digest, -1)

    def test_a_file_longer_than_the_size_given_is_refused(self) -> None:
        path, size, digest = self.spilled(self.area, b"payload")
        with pytest.raises(ArchiveError, match="changed between"):
            ArchiveExpander._read_back(path, size - 1, digest, -1)

    def test_a_member_kept_on_disk_comes_back_as_the_same_kind_of_bytes(self) -> None:
        from cordon_scanner.foundation.files.spill import SpilledBytes

        path, size, digest = self.spilled(self.area, b"0123456789")
        got = ArchiveExpander._read_back(path, size, digest, 4)
        assert isinstance(got, SpilledBytes) and bytes(got) == b"0123" and got.size == 10

    @pytest.mark.parametrize("change", ["size", "prefix", "digest"])
    def test_a_member_kept_on_disk_must_still_match_what_was_said(self, change) -> None:
        path, size, digest = self.spilled(self.area, b"0123456789")
        args = {
            "size": (size + 1, digest, 4),
            "prefix": (size, digest, 12),
            "digest": (size, "0" * 64, 4),
        }[change]
        with pytest.raises(ArchiveError, match="changed between"):
            ArchiveExpander._read_back(path, *args)


class TheAnswer:
    """A well-formed answer, and the ways to spoil it."""

    DIGEST: ClassVar[str] = "a" * 64
    NAME: ClassVar[str] = "b" * 32

    @staticmethod
    def member(**changes) -> list:
        base = ["pkg/a.txt", TheAnswer.NAME, 5, TheAnswer.DIGEST, -1, 0, False]
        for index, value in changes.items():
            base[int(index[1:])] = value
        return base

    @staticmethod
    def document(**changes) -> dict:
        base = {
            "members": [TheAnswer.member()],
            "rejected": [],
            "error": None,
            "image": None,
            "findings": [],
            "complete": True,
            "gaps": [],
        }
        base.update(changes)
        return base

    @staticmethod
    def expander(**limits) -> ArchiveExpander:
        config = SimpleNamespace(limits=dataclasses.replace(DEFAULT_LIMITS, **limits))
        return ArchiveExpander(SimpleNamespace(config=config))

    @staticmethod
    def accept(document, **limits):
        return TheAnswer.expander(**limits).accept(json.dumps(document), "a.tgz")


class TestAnAnswerThatIsRefused:
    @pytest.mark.parametrize(
        ("document", "why"),
        [
            (TheAnswer.document(members="no"), "more members than an archive may hold"),
            (
                TheAnswer.document(members=[TheAnswer.member(), TheAnswer.member()]),
                "a member of the wrong shape",
            ),
            (TheAnswer.document(members=[["short"]]), "a member of the wrong shape"),
            (
                TheAnswer.document(members=[TheAnswer.member(e0="")]),
                "a member of the wrong shape",
            ),
            (
                TheAnswer.document(members=[TheAnswer.member(e1="../../etc/passwd")]),
                "a member of the wrong shape",
            ),
            (
                TheAnswer.document(members=[TheAnswer.member(e2=-1)]),
                "a member of the wrong shape",
            ),
            (
                TheAnswer.document(members=[TheAnswer.member(e3="xyz")]),
                "a member of the wrong shape",
            ),
            (
                TheAnswer.document(members=[TheAnswer.member(e4=-2)]),
                "a member of the wrong shape",
            ),
            (
                TheAnswer.document(members=[TheAnswer.member(e5=1)]),
                "a member naming refusals the answer does not hold",
            ),
            (
                TheAnswer.document(members=[TheAnswer.member(e6="yes")]),
                "a member of the wrong shape",
            ),
            (TheAnswer.document(rejected="none"), "refusals of the wrong shape"),
            (TheAnswer.document(rejected=[["a", "b"]]), "refusals of the wrong shape"),
            (
                TheAnswer.document(rejected=[["a", "b", 3]]),
                "refusals of the wrong shape",
            ),
            (TheAnswer.document(error=5), "a reader error of the wrong shape"),
            (TheAnswer.document(error="x" * 4097), "a reader error of the wrong shape"),
            (
                TheAnswer.document(image={"junk": 1}),
                "an image inventory of the wrong shape",
            ),
            (TheAnswer.document(findings="none"), "findings of the wrong shape"),
            (
                TheAnswer.document(findings=[{"rule_id": "x"}]),
                "a finding of the wrong shape",
            ),
            (TheAnswer.document(complete="yes"), "coverage of the wrong shape"),
            (TheAnswer.document(gaps="none"), "coverage of the wrong shape"),
            (TheAnswer.document(gaps=[["only one"]]), "coverage of the wrong shape"),
            (TheAnswer.document(gaps=[["a", 3]]), "coverage of the wrong shape"),
        ],
    )
    def test_a_section_of_the_wrong_shape_refuses_the_answer(self, document, why) -> None:
        accepted, reason = TheAnswer.accept(document)
        assert accepted is None and reason == why

    def test_a_document_that_is_not_json_is_refused(self) -> None:
        accepted, why = TheAnswer.expander().accept("{not json", "a.tgz")
        assert accepted is None and why == "an answer that is not JSON within the decoder's limits"

    def test_a_document_missing_a_section_or_holding_another_is_refused(self) -> None:
        short = TheAnswer.document()
        del short["gaps"]
        for document in (short, {**TheAnswer.document(), "extra": 1}, ["members"]):
            accepted, why = TheAnswer.accept(document)
            assert accepted is None and why == "an answer whose sections are not the declared ones"

    def test_a_document_nested_past_the_declared_shape_is_refused(self) -> None:
        deep = "[" * 20 + "]" * 20
        accepted, why = TheAnswer.expander().accept(deep, "a.tgz")
        assert accepted is None and why == "an answer nested past its declared shape"

    def test_an_answer_past_the_memory_bound_is_refused(self) -> None:
        accepted, why = TheAnswer.expander(max_memory_bytes=1).accept(
            "x" * ((256 << 20) + 1), "a.tgz"
        )
        assert accepted is None and "past 268435456" in why

    def test_more_members_than_the_scan_reads_at_all_are_refused(self) -> None:
        document = TheAnswer.document(members=[TheAnswer.member(), TheAnswer.member(e1="c" * 32)])
        accepted, why = TheAnswer.accept(document, max_files=1)
        assert accepted is None and why == "more members than an archive may hold"

    def test_members_past_the_scans_byte_budget_are_refused(self) -> None:
        document = TheAnswer.document(members=[TheAnswer.member(e2=11)])
        accepted, why = TheAnswer.accept(document, max_total_bytes=10)
        assert accepted is None and why == "members past the scan's byte budget"

    def test_a_member_past_the_largest_file_a_scan_reads_is_refused(self) -> None:
        document = TheAnswer.document(
            members=[TheAnswer.member(e4=DEFAULT_LIMITS.max_file_bytes + 1)]
        )
        accepted, why = TheAnswer.accept(document)
        assert accepted is None and why == "a member of the wrong shape"


class TestAnAnswerThatIsKept:
    def test_a_well_formed_answer_comes_back_as_records(self) -> None:
        document = TheAnswer.document(
            rejected=[["m", "reason", "text"]],
            error="stopped",
            gaps=[["rule", "path"]],
            complete=False,
        )
        document["members"] = [TheAnswer.member(e5=1, e6=True)]
        accepted, why = TheAnswer.accept(document)
        assert why == ""
        image, members, rejected, error, findings, complete, gaps = accepted
        assert image is None and len(members) == 1 and members[0][0] == "pkg/a.txt"
        assert rejected == [("m", "reason", "text")]
        assert (error, findings, complete, gaps) == (
            "stopped",
            [],
            False,
            [("rule", "path")],
        )


class TestReplayingWhatTheReaderYielded:
    def test_refusals_are_added_where_the_reader_added_them_and_its_error_ends_the_stream(
        self, tmp_path
    ) -> None:
        expander = TheAnswer.expander()
        expander.spill = SimpleNamespace(path=tmp_path)
        names = []
        for data in (b"one", b"two"):
            name = os.urandom(16).hex()
            (tmp_path / name).write_bytes(data)
            names.append((name, len(data), hashlib.sha256(data).hexdigest()))
        members = [
            ["a", names[0][0], names[0][1], names[0][2], -1, 0, True],
            ["b", names[1][0], names[1][1], names[1][2], -1, 1, False],
        ]
        reader_rejected = [("x", "r", "1"), ("y", "r", "2")]
        rejected: list = []
        marked: set[str] = set()
        stream = expander._replay(members, reader_rejected, "ended here", rejected, marked)
        assert next(stream) == ("a", b"one")
        assert rejected == [] and marked == {"a"}
        assert next(stream) == ("b", b"two")
        assert rejected == [("x", "r", "1")]
        with pytest.raises(ArchiveError, match="ended here"):
            next(stream)
        assert rejected == [("x", "r", "1"), ("y", "r", "2")]


class TestWhyAnArchiveWasNotRead:
    @pytest.mark.parametrize(
        "why",
        [
            "[Errno 28] No space left",
            "No space left on device",
            "3 bytes free, less than the archive's own 9 bytes",
        ],
    )
    def test_a_full_temp_area_is_the_machines_reason(self, why) -> None:
        rule, code = RefusalReasons.of(why)
        assert (rule, code) == (
            RefusalReasons.TEMP_SPACE_RULE,
            RefusalReasons.TEMP_SPACE,
        )
        assert why in RefusalReasons.message(code, why)
        assert "TMPDIR" in RefusalReasons.remediation(code)

    def test_anything_else_is_the_archives_own_refusal(self) -> None:
        rule, code = RefusalReasons.of("a bomb")
        assert (rule, code) == (ArchiveExpander.RULE, RefusalReasons.REFUSED)
        assert (
            RefusalReasons.message(code, "a bomb")
            == "The archive was refused and not scanned: a bomb."
        )
        assert "unexamined" in RefusalReasons.remediation(code)

    def test_a_member_refused_for_want_of_space_is_recognised(self) -> None:
        assert ArchiveExpander._ran_out_of_space([["m", "r", "[Errno 28] No space left"]]) is True
        assert ArchiveExpander._ran_out_of_space([["m", "r", "bad header"]]) is False
        assert ArchiveExpander._ran_out_of_space([["m", "r"]]) is False
        assert ArchiveExpander._ran_out_of_space("none") is False


class TestWaitingForSpace(Spills):
    def test_the_free_space_of_a_directory_that_cannot_be_asked_is_not_a_refusal(
        self, monkeypatch
    ) -> None:
        expander = TheAnswer.expander()
        expander.spill = SimpleNamespace(path=self.area)

        def failing(_path):
            raise OSError("gone")

        monkeypatch.setattr(expander_module.shutil, "disk_usage", failing)
        assert expander._short_of_space(10) is None

    def test_an_archive_larger_than_the_free_space_is_named_with_both_sizes(
        self, monkeypatch
    ) -> None:
        expander = TheAnswer.expander()
        expander.spill = SimpleNamespace(path=self.area)
        monkeypatch.setattr(
            expander_module.shutil, "disk_usage", lambda _p: SimpleNamespace(free=5)
        )
        assert expander._short_of_space(5) is None
        assert (
            expander._short_of_space(6)
            == "the temp space has 5 bytes free, less than the archive's own 6 bytes"
        )

    def test_the_waits_are_spent_after_the_set_number_and_before_the_deadline(
        self,
    ) -> None:
        assert ArchiveExpander._pause(ArchiveExpander.SPACE_WAITS, float("inf")) is None
        assert ArchiveExpander._pause(0, float("inf")) is not None
        assert ArchiveExpander._pause(0, time.monotonic()) is None


class FakeSupervisor:
    """A supervisor that runs nothing and answers what the test says."""

    outcome: ClassVar[SimpleNamespace] = SimpleNamespace(results={}, failed={}, unstarted=[])

    def __init__(self, *_args, **_kwargs) -> None:
        self.template = None

    def run_or_lose(self, _units):
        return FakeSupervisor.outcome


class TestAnExpanderThatSaidNothing(Spills):
    @staticmethod
    def run(tmp_path, monkeypatch, outcome):
        from cordon_scanner.engine.isolation import supervisor as supervisor_module

        FakeSupervisor.outcome = outcome
        monkeypatch.setattr(supervisor_module, "Supervisor", FakeSupervisor)
        archive = tmp_path / "a.tgz"
        archive.write_bytes(b"x")
        engine = SimpleNamespace(config=SimpleNamespace(limits=DEFAULT_LIMITS), _template=object())
        expander = ArchiveExpander(engine)
        found: list = []
        acc = SimpleNamespace(incomplete=found.append)
        try:
            image, members = expander.source(archive, acc, [], float("inf"))
        finally:
            expander.end()
        return image, list(members), found

    @pytest.mark.parametrize(
        ("outcome", "why"),
        [
            (
                SimpleNamespace(results={}, failed={}, unstarted=[]),
                "its expander gave no answer",
            ),
            (
                SimpleNamespace(results={}, failed={0: "killed"}, unstarted=[]),
                "its expander ended: killed",
            ),
            (
                SimpleNamespace(results={}, failed={}, unstarted=[0]),
                "the scan's time budget was spent while it was being expanded",
            ),
            (
                SimpleNamespace(results={0: "{not json"}, failed={}, unstarted=[]),
                "an answer that is not JSON within the decoder's limits",
            ),
        ],
    )
    def test_the_archive_is_refused_and_the_reason_is_named(
        self, tmp_path, monkeypatch, outcome, why
    ) -> None:
        image, members, found = self.run(tmp_path, monkeypatch, outcome)
        assert image is None and members == []
        assert len(found) == 1
        assert found[0].rule_id == ArchiveExpander.RULE
        assert found[0].location.path == "a.tgz"
        assert why in found[0].message

    def test_an_answer_that_is_in_shape_is_replayed_and_its_findings_kept(
        self, tmp_path, monkeypatch
    ) -> None:
        document = TheAnswer.document(members=[], complete=False, gaps=[["rule", "a.tgz"]])
        outcome = SimpleNamespace(results={0: json.dumps(document)}, failed={}, unstarted=[])
        from cordon_scanner.engine.isolation import supervisor as supervisor_module

        FakeSupervisor.outcome = outcome
        monkeypatch.setattr(supervisor_module, "Supervisor", FakeSupervisor)
        archive = tmp_path / "a.tgz"
        archive.write_bytes(b"x")
        expander = ArchiveExpander(
            SimpleNamespace(config=SimpleNamespace(limits=DEFAULT_LIMITS), _template=object())
        )
        absorbed: list = []
        acc = SimpleNamespace(
            incomplete=lambda f: None,
            append=lambda f: None,
            absorb=lambda *a: absorbed.append(a),
        )
        try:
            image, members = expander.source(archive, acc, [], float("inf"))
            assert image is None and list(members) == []
        finally:
            expander.end()
        assert absorbed == [(False, (("rule", "a.tgz"),))]
