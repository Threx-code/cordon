"""The caches' ownership checks, on POSIX and as Windows sees them.

The rule-engine caches called os.getuid() directly: on Windows that does not exist, and 11 tests of
the match and compile caches failed there with AttributeError (4 Nov, the first Windows run since
CI came back on). Ownership answers on both, and on Windows never asks for a uid."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cordon_scanner.foundation.files.ownership import Ownership
from support import Private


class TestOnThisPlatform:
    @pytest.mark.parametrize(
        ("mode", "private", "closed_to_writers"),
        [(0o600, True, True), (0o644, False, True), (0o666, False, False), (0o620, False, False)],
    )
    def test_the_modes_contract_is_this_platforms(
        self, tmp_path: Path, mode: int, private: bool, closed_to_writers: bool
    ) -> None:
        """POSIX: the mode bits decide. Windows: `chmod` only toggles the read-only flag, so a mode changes no answer; with no path
        nothing is private (the module's own rule), and with the path all three questions ask the same security descriptor."""
        file = tmp_path / "entry"
        file.write_bytes(b"x")
        file.chmod(mode)
        st = file.stat()
        if os.name == "nt":
            assert not Ownership.private(st) and not Ownership.mine(st)
            answers = {
                Ownership.mine(st, file),
                Ownership.private(st, file),
                Ownership.others_cannot_write(st, file),
            }
            assert len(answers) == 1, "one descriptor, one answer: the mode asked changes nothing"
        else:
            assert Ownership.mine(st)
            assert Ownership.private(st) is private
            assert Ownership.others_cannot_write(st) is closed_to_writers


class TestPrivateAsTheTestsAskIt:
    def test_the_owner_only_bits_hold_on_posix_and_a_loose_file_does_not(
        self, tmp_path: Path
    ) -> None:
        tight, loose = tmp_path / "tight", tmp_path / "loose"
        tight.write_bytes(b"x")
        loose.write_bytes(b"x")
        tight.chmod(0o600)
        loose.chmod(0o644)
        if os.name == "nt":
            # `chmod` only toggles the read-only flag there: two files made the same way have the same ACL, whatever mode was asked.
            assert Private.holds(tight) == Private.holds(loose)
            return
        assert Private.holds(tight) and Private.holds(tight, 0o600)
        assert not Private.holds(loose) and not Private.holds(tight, 0o700)

    def test_on_windows_what_holds_is_the_files_acl_not_its_place(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        asked: list[Path] = []

        def private(st: object, path: Path | None = None) -> bool:
            asked.append(path)  # type: ignore[arg-type]
            return path is not None and path.name == "mine"

        monkeypatch.setattr(Ownership, "private", staticmethod(private))
        monkeypatch.setattr(Ownership, "others_cannot_write", staticmethod(private))
        monkeypatch.setattr(os, "name", "nt")
        for name in ("mine", "theirs"):
            (tmp_path / name).write_bytes(b"x")
        assert Private.holds(tmp_path / "mine") and not Private.holds(tmp_path / "theirs")
        assert Private.closed_to_writers(tmp_path / "mine") and not Private.closed_to_writers(
            tmp_path / "theirs"
        )
        assert asked == [tmp_path / "mine", tmp_path / "theirs"] * 2


class TestAsWindowsSeesIt:
    """No uid is asked for, and the place is never trusted: the file's own access list answers (`WindowsAcl`), and
    with no path to read one, nothing is private."""

    def test_no_uid_is_asked_for_and_the_access_list_answers(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        file = tmp_path / "entry"
        file.write_bytes(b"x")
        st = file.stat()
        monkeypatch.setattr(os, "name", "nt")
        monkeypatch.delattr(os, "getuid", raising=False)
        asked: list[Path] = []

        def acl(path: Path) -> bool:
            asked.append(path)
            return True

        monkeypatch.setattr(Ownership, "_windows_private", staticmethod(acl))
        assert Ownership.mine(st, file) and Ownership.private(st, file)
        assert Ownership.others_cannot_write(st, file)
        assert asked == [file, file, file]
        monkeypatch.setattr(Ownership, "_windows_private", staticmethod(lambda path: False))
        assert not Ownership.private(st, file) and not Ownership.others_cannot_write(st, file)

    def test_without_a_path_nothing_is_private(self, tmp_path: Path, monkeypatch) -> None:
        file = tmp_path / "entry"
        file.write_bytes(b"x")
        monkeypatch.setattr(os, "name", "nt")
        assert not Ownership.private(file.stat()) and not Ownership.mine(file.stat())
