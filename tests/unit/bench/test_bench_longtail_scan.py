"""The long-tail scanner reads every archive in its queue, and stops when the scanner is broken.

```
  queue file name           scanned?      why
  ───────────────────────   ──────────    ──────────────────────────────────────────────
  npm/left-pad-1.3.0.tgz    yes           an archive
  rubygems/.omghi-2.gem     yes           a package may start with a dot (it was skipped once)
  npm/x-1.0.0.tgz.part      no            still being written by the fetcher
  .fetch-done               no            the queue's own marker

  first 50 results, >= 90% exit 2 or unparseable  ──▶  stop with exit 3, never record "clean"
```
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import types
from pathlib import Path

from support import ROOT as REPO

sys.path.insert(0, str(REPO / "bench" / "tools"))
sys.path.insert(0, str(REPO / "bench" / "suites"))
sys.path.insert(0, str(REPO / "bench"))

from longtail_scan import BrokenScanner, LongtailScan


class TestQueued:
    def test_an_archive_is_scanned(self) -> None:
        assert LongtailScan.queued("left-pad-1.3.0.tgz")

    def test_a_package_named_with_a_leading_dot_is_scanned(self) -> None:
        assert LongtailScan.queued(".omghi-2.gem")

    def test_a_file_being_written_is_not(self) -> None:
        assert not LongtailScan.queued("x-1.0.0.tgz.part")

    def test_the_queue_marker_is_not(self) -> None:
        assert not LongtailScan.queued(".fetch-done")


class TestBrokenScanner:
    @staticmethod
    def feed(guard: BrokenScanner, records: list[dict]) -> bool:
        return any(guard.observe(r) for r in records)

    def test_a_run_of_scanner_errors_stops(self) -> None:
        guard = BrokenScanner()
        assert self.feed(guard, [{"exit": 2}] * BrokenScanner.CHECK_AFTER)
        assert "scanner error" in guard.reason()

    def test_unparseable_output_counts_as_a_scanner_error(self) -> None:
        guard = BrokenScanner()
        assert self.feed(guard, [{"exit": 0, "parse_error": "x"}] * BrokenScanner.CHECK_AFTER)

    def test_a_healthy_run_continues(self) -> None:
        guard = BrokenScanner()
        records = [{"exit": 0, "findings": []}] * 45 + [{"exit": 2}] * 5
        assert not self.feed(guard, records)

    def test_the_check_happens_once_then_stays_out_of_the_way(self) -> None:
        guard = BrokenScanner()
        self.feed(guard, [{"exit": 0, "findings": []}] * BrokenScanner.CHECK_AFTER)
        assert not self.feed(guard, [{"exit": 2}] * 500)

    def test_nothing_is_decided_before_enough_results(self) -> None:
        guard = BrokenScanner()
        assert not self.feed(guard, [{"exit": 2}] * (BrokenScanner.CHECK_AFTER - 1))


class TestThePeakMemoryOfAScan:
    @staticmethod
    def usage(maxrss: int) -> types.SimpleNamespace:
        return types.SimpleNamespace(ru_maxrss=maxrss)

    def test_linux_counts_kilobytes_and_macos_bytes(self) -> None:
        assert LongtailScan.peak_rss_mb(self.usage(512 * 1024), "linux") == 512.0
        assert LongtailScan.peak_rss_mb(self.usage(512 * 1024 * 1024), "darwin") == 512.0

    def test_it_is_rounded_to_a_tenth_of_a_megabyte(self) -> None:
        assert LongtailScan.peak_rss_mb(self.usage(1_234_567), "linux") == 1205.6

    def test_a_child_that_was_not_reaped_for_its_usage_has_none(self) -> None:
        assert LongtailScan.peak_rss_mb(None) is None

    def test_a_row_carries_it_next_to_the_seconds(self, tmp_path: Path) -> None:
        out = tmp_path / "scan.json"
        out.write_text(json.dumps({"findings": [], "content_complete": True}), encoding="utf-8")
        # kilobytes on Linux, bytes on macOS: the row is read with this platform's unit
        unit = 1 << 20 if sys.platform == "darwin" else 1 << 10
        row = LongtailScan.record("npm/a.tgz", 0, out, 1.234, self.usage(300 * unit))
        assert (row["seconds"], row["peak_rss_mb"]) == (1.23, 300.0)

    def test_a_row_without_usage_has_no_peak(self, tmp_path: Path) -> None:
        out = tmp_path / "scan.json"
        out.write_text(json.dumps({"findings": []}), encoding="utf-8")
        assert "peak_rss_mb" not in LongtailScan.record("npm/a.tgz", 0, out, 1.0)

    def test_a_child_that_holds_memory_is_read_by_wait4(self) -> None:
        if not hasattr(os, "wait4"):
            # Windows has no `wait4`: there is no child usage record to read, which is the whole of its contract here.
            assert sys.platform == "win32"
            return
        # A child process started by subprocess, not os.fork: forking a test process that other
        # tests left threads in raises a DeprecationWarning on newer Pythons.
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "b = bytearray(80 * 1024 * 1024); b[::4096] = b'x' * len(b[::4096])",
            ]
        )
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        assert os.waitstatus_to_exitcode(status) == 0
        assert LongtailScan.peak_rss_mb(usage) >= 80.0
