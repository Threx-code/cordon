"""The expander's own side and the parent's setup of it, run in this process: the worker's answer for an archive (members spilled to
files, the reader's error kept), a worker with no scan state, a spill directory removed twice, and an expansion with no template."""

from __future__ import annotations

import json
import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine.isolation import supervisor as supervisor_module
from cordon_scanner.engine.isolation.expander import (
    ArchiveExpander,
    ExpandWork,
    SpillDirectory,
)
from cordon_scanner.engine.parallel import ParallelScanner
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.errors import ArchiveError


class Built:
    @staticmethod
    def engine(members: Any) -> Any:
        def source(*args: Any, **keywords: Any) -> tuple[None, Any]:
            return None, members()

        return types.SimpleNamespace(
            config=Config.default(),
            stages=types.SimpleNamespace(),
            archive_stages=types.SimpleNamespace(source=source),
        )

    @staticmethod
    def empty_answer() -> str:
        return json.dumps(
            {
                "members": [],
                "rejected": [],
                "error": None,
                "image": None,
                "findings": [],
                "complete": True,
                "gaps": [],
            }
        )


class TestTheWorkersAnswer:
    def test_a_worker_with_no_scan_state_refuses_to_expand(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(ParallelScanner, "_worker", None)
        with pytest.raises(RuntimeError, match="has no scan state"):
            ExpandWork.run((str(tmp_path / "a.tar"), "a.tar", None, str(tmp_path)))

    def test_each_member_is_spilled_and_listed_with_its_size(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        archive = tmp_path / "a.tar"
        archive.write_bytes(b"archive bytes")
        spill = tmp_path / "spill"
        spill.mkdir()
        engine = Built.engine(lambda: iter([("pkg/a.txt", b"hello")]))
        monkeypatch.setattr(ParallelScanner, "_worker", types.SimpleNamespace(engine=engine))
        document = json.loads(ExpandWork.run((str(archive), "a.tar", 123.0, str(spill))))
        [member] = document["members"]
        assert (member[0], member[2]) == ("pkg/a.txt", 5)
        assert (spill / member[1]).read_bytes() == b"hello"
        assert document["error"] is None and document["complete"] is True

    def test_the_readers_error_is_kept_with_the_members_before_it(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        archive = tmp_path / "a.tar"
        archive.write_bytes(b"archive bytes")
        spill = tmp_path / "spill"
        spill.mkdir()

        def members() -> Any:
            yield "pkg/a.txt", b"hello"
            raise ArchiveError("a member past the budget")

        engine = Built.engine(members)
        monkeypatch.setattr(ParallelScanner, "_worker", types.SimpleNamespace(engine=engine))
        document = json.loads(ExpandWork.run((str(archive), "a.tar", None, str(spill))))
        assert len(document["members"]) == 1
        assert document["error"] == "a member past the budget"


class TestASpillDirectoryRemovedTwice:
    def test_the_second_removal_has_no_lock_to_close_and_no_directory_to_remove(self) -> None:
        spill = SpillDirectory()
        spill.remove()
        spill.remove()
        assert not spill.path.exists()


class TestAnExpansionWithNoTemplate:
    def test_the_worker_is_set_up_from_the_settings_and_the_spill_is_kept_for_the_next(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        setups: list[Any] = []

        class Stand:
            def __init__(self, context: Any, setup: Any, *rest: Any, **keywords: Any) -> None:
                setups.append(setup)

            def run_or_lose(self, units: list[Any]) -> Any:
                return types.SimpleNamespace(
                    results={0: Built.empty_answer()}, failed={}, unstarted=[]
                )

        monkeypatch.setattr(supervisor_module, "Supervisor", Stand)
        archive = tmp_path / "a.tar"
        archive.write_bytes(b"archive bytes")
        expander = ArchiveExpander(types.SimpleNamespace(config=Config.default()))  # type: ignore[arg-type]
        try:
            for _ in range(2):
                acc = Accumulator(finding_cap=10)
                _image, members = expander.source(archive, acc, [], float("inf"))
                assert list(members) == []
        finally:
            expander.end()
        assert [setup[0].endswith("ParallelScanner._initialise") for setup in setups] == [True] * 2
