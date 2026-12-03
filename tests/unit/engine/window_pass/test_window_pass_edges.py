"""The window pass at its edges: detectors that read no windows, a file that changed between its two reads, a scan whose stream total
cannot cover reading a Python file again, and a Python file that changes while its windows are read."""

from __future__ import annotations

import types
from typing import Any

import pytest

from cordon_scanner.engine import window_pass as module
from cordon_scanner.engine.window_pass import WindowPass
from cordon_scanner.foundation.files.windows import BytesWindows, WindowSourceChanged
from cordon_scanner.foundation.limits import DEFAULT_LIMITS


class Built:
    @staticmethod
    def unit(language: str = "python", truncated: bool = True) -> Any:
        data = b"x = 1\n" * 5
        content = types.SimpleNamespace(
            window_source=BytesWindows(data),
            raw=data,
            size=len(data),
            limits=DEFAULT_LIMITS,
            truncated=truncated,
        )
        return types.SimpleNamespace(content=content, language=language)

    @staticmethod
    def changed(*args: Any, **keywords: Any) -> Any:
        raise WindowSourceChanged("replaced")


class TestWhichDetectorsReadWindows:
    def test_detectors_that_read_no_windows_find_nothing_past_the_prefix(self) -> None:
        found = WindowPass.run(
            Built.unit(), [types.SimpleNamespace(id="other")], lambda d, p: [], []
        )
        assert found == ([], True)

    def test_a_file_that_changed_between_the_two_reads_is_reported_unreadable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module.Windows, "iterate", staticmethod(Built.changed))
        found = WindowPass.run(
            Built.unit(), [types.SimpleNamespace(id="capability")], lambda d, p: [], []
        )
        assert found == ([], False)


class TestAPythonFileReadInWindows:
    def test_a_stream_total_that_cannot_cover_it_leaves_the_decision_to_the_prefix(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(WindowPass, "charged", staticmethod(lambda unit, budget: False))
        assert WindowPass.unparsed_decision(Built.unit()) is None

    def test_a_file_that_changes_while_its_windows_are_read_has_no_decision(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module.Windows, "aligned", staticmethod(Built.changed))
        assert WindowPass.unparsed_decision(Built.unit()) is None
