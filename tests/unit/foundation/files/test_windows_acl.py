"""A cache folder is trusted only when its own access list (Windows) or its owner and mode (POSIX) closes it to everyone
but this user: never because of where it is. Each platform proves its own mechanism; none skips."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

from cordon_scanner.foundation.files.ownership import Ownership
from cordon_scanner.foundation.files.windows_acl import WindowsAcl

ME = "S-1-5-21-1-2-3-1001"
OTHER = "S-1-5-21-1-2-3-1002"
EVERYONE = "S-1-1-0"
SYSTEM, ADMINS = "S-1-5-18", "S-1-5-32-544"


class TestTheRule:
    def test_owned_by_me_and_open_only_to_me_and_the_machine_is_private(self) -> None:
        assert WindowsAcl.judge(ME, [ME, SYSTEM, ADMINS], ME) is True
        assert WindowsAcl.judge(ADMINS, [ME, SYSTEM], ME) is True  # an elevated process's files

    def test_any_other_principal_allowed_in_is_not(self) -> None:
        assert WindowsAcl.judge(ME, [ME, OTHER], ME) is False
        assert WindowsAcl.judge(ME, [ME, EVERYONE], ME) is False

    def test_another_owner_is_not(self) -> None:
        assert WindowsAcl.judge(OTHER, [ME], ME) is False

    def test_what_cannot_be_read_is_not(self) -> None:
        assert WindowsAcl.judge(ME, None, ME) is False  # a NULL DACL allows everyone
        assert WindowsAcl.judge(None, [ME], ME) is False
        assert WindowsAcl.judge(ME, [ME], None) is False

    def test_a_check_given_no_path_on_windows_is_not_private(self, monkeypatch) -> None:
        monkeypatch.setattr(Ownership, "windows", staticmethod(lambda: True))
        st = SimpleNamespace(st_uid=0, st_mode=0o100600)
        assert Ownership.private(st) is False  # type: ignore[arg-type]
        assert Ownership.others_cannot_write(st) is False  # type: ignore[arg-type]
        assert Ownership.mine(st) is False  # type: ignore[arg-type]

    def test_the_folder_descriptor_names_only_this_user_and_system_and_inherits_nothing(
        self,
    ) -> None:
        assert WindowsAcl.descriptor(ME) == f"D:P(A;OICI;FA;;;{ME})(A;OICI;FA;;;SY)"


class TestTheCallsAreDeclared:
    def test_every_call_has_its_prototype(self) -> None:
        import ctypes
        from ctypes import wintypes

        def call() -> SimpleNamespace:
            return SimpleNamespace(restype=0, argtypes=None)

        names_a = [
            "OpenProcessToken",
            "GetTokenInformation",
            "ConvertSidToStringSidW",
            "GetNamedSecurityInfoW",
            "GetAclInformation",
            "GetAce",
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            "GetSecurityDescriptorDacl",
            "SetNamedSecurityInfoW",
        ]
        advapi = SimpleNamespace(**{n: call() for n in names_a})
        kernel = SimpleNamespace(GetCurrentProcess=call(), CloseHandle=call(), LocalFree=call())
        assert WindowsAcl.declared(advapi, kernel) == (advapi, kernel)
        assert all(getattr(advapi, n).argtypes is not None for n in names_a)
        assert advapi.GetNamedSecurityInfoW.argtypes[0] is wintypes.LPCWSTR
        assert advapi.GetNamedSecurityInfoW.restype is wintypes.DWORD
        assert kernel.GetCurrentProcess.restype is wintypes.HANDLE
        assert advapi.OpenProcessToken.argtypes[2] == ctypes.POINTER(wintypes.HANDLE)


class TestOnThisPlatform:
    """The real mechanism, end to end: a folder made private reads private; opened to everyone it does not."""

    def test_a_folder_made_private_is_and_one_opened_to_everyone_is_not(
        self, tmp_path: Path
    ) -> None:
        folder = tmp_path / "cache"
        folder.mkdir()
        assert Ownership.make_private(folder) is True
        st = folder.stat()
        assert Ownership.private(st, folder) is True
        if os.name == "nt":
            # Everyone (S-1-1-0) given read: icacls, the system's own tool, so the grant is the platform's.
            subprocess.run(
                ["icacls", str(folder), "/grant", "*S-1-1-0:(R)"], check=True, capture_output=True
            )
        else:
            folder.chmod(0o755)
        assert Ownership.private(folder.stat(), folder) is False


class TestWhatThePlatformGrantsTheOwner:
    OWNER_RIGHTS = "S-1-3-4"

    def test_an_entry_for_the_owner_s_own_rights_does_not_open_the_file_to_anyone_else(
        self,
    ) -> None:
        # `mkdir(mode=0o700)` on Windows lists OWNER RIGHTS beside SYSTEM and the Administrators, and what is made
        # inside inherits it: it names whoever owns the file, who the rule already requires to be this user.
        assert WindowsAcl.judge(ME, [ME, SYSTEM, ADMINS, self.OWNER_RIGHTS], ME) is True
        assert WindowsAcl.judge(ADMINS, [SYSTEM, ADMINS, self.OWNER_RIGHTS], ME) is True

    def test_it_does_not_make_a_file_another_user_owns_private(self) -> None:
        assert WindowsAcl.judge(OTHER, [OTHER, self.OWNER_RIGHTS], ME) is False
        assert WindowsAcl.judge(ME, [ME, self.OWNER_RIGHTS, OTHER], ME) is False

    def test_a_file_made_in_a_folder_made_with_mode_0700_is_private(self, tmp_path: Path) -> None:
        import tempfile

        folder = tmp_path / "ab"
        folder.mkdir(mode=0o700)
        descriptor, name = tempfile.mkstemp(dir=folder)
        os.close(descriptor)
        entry = Path(name)
        assert Ownership.private(entry.stat(), entry), WindowsAcl.explain(entry)
