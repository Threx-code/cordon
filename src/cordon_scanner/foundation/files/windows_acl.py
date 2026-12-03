"""Whether a Windows file or folder is closed to everyone but this user, read from its security descriptor.

POSIX answers "is this mine and nobody else's" from `st_uid` and the mode bits. Windows has neither: `st_mode` is 0o666
whatever the access list says. The caches used to treat every Windows path as private because the default cache sits in
the user's profile, but the cache folder follows `CORDON_CACHE_DIR` and the profile follows `USERPROFILE`, so a shared
folder another user can write was trusted, and with it the keys that sign every cached result and pickled rule pack.

`WindowsAcl.private(path)` reads the owner and the DACL (`GetNamedSecurityInfoW`) and answers True only when the owner is
this user and every access-allowed entry names this user, SYSTEM, the Administrators group (who control the machine
whatever an access list says) or OWNER RIGHTS (the owner, again). A NULL DACL (everyone), an entry it cannot read, or any error is not private.
`WindowsAcl.make_private(path)` gives a folder a protected DACL of this user and SYSTEM, inheriting nothing.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar


class WindowsAcl:
    """The security-descriptor reads and writes the caches need, with every Windows call declared."""

    SE_FILE_OBJECT: ClassVar[int] = 1
    OWNER_SECURITY_INFORMATION: ClassVar[int] = 0x1
    DACL_SECURITY_INFORMATION: ClassVar[int] = 0x4
    PROTECTED_DACL_SECURITY_INFORMATION: ClassVar[int] = 0x80000000
    TOKEN_QUERY: ClassVar[int] = 0x0008
    TOKEN_USER_CLASS: ClassVar[int] = 1
    ACCESS_ALLOWED_ACE_TYPE: ClassVar[int] = 0
    ACL_SIZE_INFORMATION_CLASS: ClassVar[int] = 2
    #: SIDs whose access does not make a file shared: the account the system runs as, and the local administrators.
    TRUSTED_SIDS: ClassVar[frozenset[str]] = frozenset({"S-1-5-18", "S-1-5-32-544"})
    #: OWNER RIGHTS: an entry that stands for whoever owns the file, which `judge` already requires to be this user or a
    #: trusted SID. A folder made with `mkdir(mode=0o700)` lists it, and what is made inside inherits it.
    OWNER_RIGHTS: ClassVar[str] = "S-1-3-4"

    @staticmethod
    def declared(advapi: Any, kernel: Any) -> tuple[Any, Any]:
        """The calls with their prototypes: handles and pointers pointer-sized, strings wide."""
        import ctypes
        from ctypes import wintypes

        pointer = ctypes.c_void_p
        kernel.GetCurrentProcess.restype, kernel.GetCurrentProcess.argtypes = wintypes.HANDLE, []
        kernel.CloseHandle.restype, kernel.CloseHandle.argtypes = wintypes.BOOL, [wintypes.HANDLE]
        kernel.LocalFree.restype, kernel.LocalFree.argtypes = pointer, [pointer]
        advapi.OpenProcessToken.restype = wintypes.BOOL
        advapi.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi.GetTokenInformation.restype = wintypes.BOOL
        advapi.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            pointer,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
        advapi.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(wintypes.LPWSTR)]
        advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
        advapi.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.POINTER(pointer),
            ctypes.POINTER(pointer),
            ctypes.POINTER(pointer),
            ctypes.POINTER(pointer),
            ctypes.POINTER(pointer),
        ]
        advapi.GetAclInformation.restype = wintypes.BOOL
        advapi.GetAclInformation.argtypes = [pointer, pointer, wintypes.DWORD, ctypes.c_int]
        advapi.GetAce.restype = wintypes.BOOL
        advapi.GetAce.argtypes = [pointer, wintypes.DWORD, ctypes.POINTER(pointer)]
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(pointer),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi.GetSecurityDescriptorDacl.argtypes = [
            pointer,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(pointer),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi.SetNamedSecurityInfoW.restype = wintypes.DWORD
        advapi.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR,
            ctypes.c_int,
            wintypes.DWORD,
            pointer,
            pointer,
            pointer,
            pointer,
        ]
        return advapi, kernel

    @staticmethod
    def _libraries() -> tuple[Any, Any]:  # pragma: no cover - only Windows runs this
        import ctypes

        return WindowsAcl.declared(
            ctypes.WinDLL("advapi32", use_last_error=True),  # type: ignore[attr-defined]
            ctypes.WinDLL("kernel32", use_last_error=True),  # type: ignore[attr-defined]
        )

    @staticmethod
    def _sid_text(
        advapi: Any, kernel: Any, sid: Any
    ) -> str | None:  # pragma: no cover - only Windows runs this
        import ctypes
        from ctypes import wintypes

        text = wintypes.LPWSTR()
        if not sid or not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return None
        try:
            return text.value
        finally:
            kernel.LocalFree(ctypes.cast(text, ctypes.c_void_p))

    @staticmethod
    def current_user() -> str | None:  # pragma: no cover - only Windows runs this
        """This process's user SID as text (`S-1-5-21-...`), or None when the token cannot be read."""
        import ctypes
        from ctypes import wintypes

        advapi, kernel = WindowsAcl._libraries()
        token = wintypes.HANDLE()
        if not advapi.OpenProcessToken(
            kernel.GetCurrentProcess(), WindowsAcl.TOKEN_QUERY, ctypes.byref(token)
        ):
            return None
        try:
            size = wintypes.DWORD(0)
            advapi.GetTokenInformation(
                token, WindowsAcl.TOKEN_USER_CLASS, None, 0, ctypes.byref(size)
            )
            if not 0 < size.value <= 4096:
                return None
            buffer = ctypes.create_string_buffer(size.value)
            if not advapi.GetTokenInformation(
                token, WindowsAcl.TOKEN_USER_CLASS, buffer, size, ctypes.byref(size)
            ):
                return None
            # TOKEN_USER begins with SID_AND_ATTRIBUTES, whose first field is the SID pointer.
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            return WindowsAcl._sid_text(advapi, kernel, sid)
        finally:
            kernel.CloseHandle(token)

    @staticmethod
    def allowed_sids(
        path: Path,
    ) -> tuple[str | None, list[str] | None]:  # pragma: no cover - only Windows runs this
        """The owner's SID and the SID of every access-allowed entry; (owner, None) for a NULL DACL, which allows
        everyone; (None, None) when the descriptor cannot be read."""
        import ctypes
        from ctypes import wintypes

        advapi, kernel = WindowsAcl._libraries()
        owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        status = advapi.GetNamedSecurityInfoW(
            str(path),
            WindowsAcl.SE_FILE_OBJECT,
            WindowsAcl.OWNER_SECURITY_INFORMATION | WindowsAcl.DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if status != 0:
            return None, None
        try:
            owner_sid = WindowsAcl._sid_text(advapi, kernel, owner)
            if not dacl:
                return owner_sid, None

            class AclSize(ctypes.Structure):
                _fields_: ClassVar = [
                    ("AceCount", wintypes.DWORD),
                    ("AclBytesInUse", wintypes.DWORD),
                    ("AclBytesFree", wintypes.DWORD),
                ]

            class AceHeader(ctypes.Structure):
                _fields_: ClassVar = [
                    ("AceType", ctypes.c_ubyte),
                    ("AceFlags", ctypes.c_ubyte),
                    ("AceSize", wintypes.WORD),
                ]

            size = AclSize()
            if not advapi.GetAclInformation(
                dacl, ctypes.byref(size), ctypes.sizeof(size), WindowsAcl.ACL_SIZE_INFORMATION_CLASS
            ):
                return owner_sid, None
            sids: list[str] = []
            for index in range(size.AceCount):
                ace = ctypes.c_void_p()
                if not advapi.GetAce(dacl, index, ctypes.byref(ace)):
                    return None, None
                header = ctypes.cast(ace, ctypes.POINTER(AceHeader)).contents
                if header.AceType != WindowsAcl.ACCESS_ALLOWED_ACE_TYPE:
                    continue  # a deny entry never opens a file to anyone
                # ACCESS_ALLOWED_ACE: header (4 bytes), mask (4 bytes), then the SID itself.
                if ace.value is None:
                    return None, None
                sid = WindowsAcl._sid_text(advapi, kernel, ctypes.c_void_p(ace.value + 8))
                if sid is None:
                    return None, None
                sids.append(sid)
            return owner_sid, sids
        finally:
            kernel.LocalFree(descriptor)

    @staticmethod
    def judge(owner: str | None, allowed: list[str] | None, user: str | None) -> bool:
        """The rule, apart from the calls that read its inputs: owned by `user`, and every allowed entry this user or a
        trusted SID. Unknown inputs are not private."""
        if user is None or owner is None or allowed is None:
            return False
        if owner != user and owner not in WindowsAcl.TRUSTED_SIDS:
            return False
        return all(
            sid in (user, WindowsAcl.OWNER_RIGHTS) or sid in WindowsAcl.TRUSTED_SIDS
            for sid in allowed
        )

    @staticmethod
    def explain(path: Path) -> str:  # pragma: no cover - only Windows runs this
        """The inputs of `private` as SIDs, for the message of a test that expected a private file: the owner, each
        access-allowed entry and this user."""
        try:
            owner, allowed = WindowsAcl.allowed_sids(path)
            return f"owner={owner} allowed={allowed} user={WindowsAcl.current_user()}"
        except (OSError, ValueError, AttributeError) as error:
            return f"unreadable: {type(error).__name__}"

    @staticmethod
    def private(path: Path) -> bool:  # pragma: no cover - only Windows runs this
        """Closed to everyone but this user (and the machine's own administrators)."""
        try:
            owner, allowed = WindowsAcl.allowed_sids(path)
            return WindowsAcl.judge(owner, allowed, WindowsAcl.current_user())
        except (OSError, ValueError, AttributeError):
            return False

    @staticmethod
    def descriptor(user: str) -> str:
        """The SDDL for a folder only `user` and SYSTEM can open, inheriting nothing from its parent (`P`), and passing
        the same to what is made inside it (`OICI`)."""
        return f"D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)"

    @staticmethod
    def make_private(path: Path) -> bool:  # pragma: no cover - only Windows runs this
        """Give `path` the protected DACL of `descriptor`; whether it was applied."""
        import ctypes
        from ctypes import wintypes

        user = WindowsAcl.current_user()
        if user is None:
            return False
        advapi, kernel = WindowsAcl._libraries()
        descriptor = ctypes.c_void_p()
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            WindowsAcl.descriptor(user), 1, ctypes.byref(descriptor), None
        ):
            return False
        try:
            present, defaulted = wintypes.BOOL(), wintypes.BOOL()
            dacl = ctypes.c_void_p()
            if not advapi.GetSecurityDescriptorDacl(
                descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
            ):
                return False
            status = advapi.SetNamedSecurityInfoW(
                str(path),
                WindowsAcl.SE_FILE_OBJECT,
                WindowsAcl.DACL_SECURITY_INFORMATION
                | WindowsAcl.PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl,
                None,
            )
            return bool(status == 0)
        finally:
            kernel.LocalFree(descriptor)


__all__ = ["WindowsAcl"]
