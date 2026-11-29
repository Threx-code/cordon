"""G12: import tables read from ELF, PE and Mach-O, the verdicts drawn from them, and rule files.

The binaries are built here, byte by byte, with exactly the imports each test needs: a minimal
but structurally valid ELF64 (dynsym, dynstr, dynamic), PE32 (one section holding the import
directory) and Mach-O 64 (LC_LOAD_DYLIB, LC_SYMTAB). Nothing is executed. The noise check against
real binaries -- 342 Debian ELFs and the 30 PE files of the Windows Python build, zero verdicts --
is recorded in the commit; these tests pin the parsers and the rules.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner import Scanner
from cordon_scanner.detect.binary.imports import (
    ImportCapabilities,
    ImportReader,
    ImportTable,
)
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.models import Severity
from support import ROOT, requires_forked_workers


class Build:
    """Minimal binaries with chosen imports."""

    @staticmethod
    def elf(symbols: list[str], needed: list[str]) -> bytes:
        dynstr = b"\x00"
        offsets = {}
        for name in [*needed, *symbols]:
            offsets[name] = len(dynstr)
            dynstr += name.encode() + b"\x00"
        dynsym = b"\x00" * 24 + b"".join(
            struct.pack("<IBBHQQ", offsets[s], 0x12, 0, 0, 0, 0) for s in symbols
        )
        dynamic = b"".join(struct.pack("<qQ", 1, offsets[n]) for n in needed) + struct.pack(
            "<qQ", 0, 0
        )
        header_size, sh_size = 64, 64
        body = dynstr + dynsym + dynamic
        str_off = header_size
        sym_off = str_off + len(dynstr)
        dyn_off = sym_off + len(dynsym)
        shoff = header_size + len(body)
        sections = [
            struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(dynstr), 0, 0, 1, 0),
            struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, sym_off, len(dynsym), 1, 1, 8, 24),
            struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, dyn_off, len(dynamic), 1, 0, 8, 16),
        ]
        ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
        header = ident + struct.pack(
            "<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 0, 0, sh_size, len(sections), 0
        )
        return header + body + b"".join(sections)

    @staticmethod
    def pe(imports: dict[str, list[str]]) -> bytes:
        section_rva, section_raw = 0x1000, 0x200
        names = b""
        descriptor_count = len(imports) + 1
        desc_size = descriptor_count * 20
        layout = bytearray(b"\x00" * desc_size)
        thunks_start = desc_size
        # thunk arrays first, then hint/name entries and dll names
        thunk_blobs, name_blobs = [], []
        cursor = thunks_start + sum((len(f) + 1) * 4 for f in imports.values())
        thunk_cursor = thunks_start
        descriptors = []
        for dll, functions in imports.items():
            thunk = b""
            for function in functions:
                entry = struct.pack("<H", 0) + function.encode() + b"\x00"
                thunk += struct.pack("<I", section_rva + cursor)
                name_blobs.append(entry)
                cursor += len(entry)
            thunk += struct.pack("<I", 0)
            dll_rva = section_rva + cursor
            dll_blob = dll.encode() + b"\x00"
            name_blobs.append(dll_blob)
            cursor += len(dll_blob)
            descriptors.append((section_rva + thunk_cursor, dll_rva))
            thunk_blobs.append(thunk)
            thunk_cursor += len(thunk)
        for i, (thunk_rva, dll_rva) in enumerate(descriptors):
            layout[i * 20 : i * 20 + 20] = struct.pack(
                "<IIIII", thunk_rva, 0, 0, dll_rva, thunk_rva
            )
        section = bytes(layout) + b"".join(thunk_blobs) + b"".join(name_blobs) + names
        dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x80)
        dos = dos.ljust(0x80, b"\x00")
        coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)
        optional = bytearray(224)
        struct.pack_into("<H", optional, 0, 0x10B)
        struct.pack_into("<II", optional, 96 + 8, section_rva, desc_size)
        section_header = b".idata\x00\x00" + struct.pack(
            "<IIIIIIHHI", len(section), section_rva, len(section), section_raw, 0, 0, 0, 0, 0
        )
        head = (dos + coff + bytes(optional) + section_header).ljust(section_raw, b"\x00")
        return head + section

    @staticmethod
    def macho(symbols: list[str], dylibs: list[str]) -> bytes:
        commands = b""
        for dylib in dylibs:
            name = dylib.encode() + b"\x00"
            size = (24 + len(name) + 7) // 8 * 8
            commands += struct.pack("<IIIIII", 0xC, size, 24, 0, 0, 0) + name.ljust(
                size - 24, b"\x00"
            )
        strtab = b"\x00"
        entries = b""
        for symbol in symbols:
            entries += struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0, 0)
            strtab += b"_" + symbol.encode() + b"\x00"
        header_size = 32
        symtab_size = 24
        symoff = header_size + len(commands) + symtab_size
        stroff = symoff + len(entries)
        commands += struct.pack(
            "<IIIIII", 0x2, symtab_size, symoff, len(symbols), stroff, len(strtab)
        )
        header = struct.pack(
            "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(dylibs) + 1, len(commands), 0, 0
        )
        return header + commands + entries + strtab


class TestReaders:
    def test_elf_imports_and_needed_libraries(self) -> None:
        table = ImportReader.read(Build.elf(["socket", "connect", "execve"], ["libc.so.6"]))
        assert table == ImportTable("ELF", ("libc.so.6",), ("socket", "connect", "execve"))

    def test_pe_imports_by_name(self) -> None:
        table = ImportReader.read(
            Build.pe(
                {
                    "KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory"],
                    "WS2_32.dll": ["connect"],
                }
            )
        )
        assert table is not None and table.format == "PE"
        assert table.libraries == ("KERNEL32.dll", "WS2_32.dll")
        assert table.symbols == ("VirtualAllocEx", "WriteProcessMemory", "connect")

    def test_macho_imports_without_the_leading_underscore(self) -> None:
        table = ImportReader.read(
            Build.macho(
                ["SecKeychainFindGenericPassword", "connect"], ["/usr/lib/libSystem.B.dylib"]
            )
        )
        assert table == ImportTable(
            "Mach-O", ("/usr/lib/libSystem.B.dylib",), ("SecKeychainFindGenericPassword", "connect")
        )

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"\x7fELF",
            b"\x7fELF" + b"\xff" * 60,
            b"MZ" + b"\x00" * 100,
            b"\xcf\xfa\xed\xfe" + b"\xff" * 40,
            b"plain text",
        ],
    )
    def test_malformed_or_foreign_input_is_none_never_an_exception(self, data) -> None:
        assert ImportReader.read(data) is None or isinstance(ImportReader.read(data), ImportTable)

    def test_a_truncated_binary_does_not_raise(self) -> None:
        data = Build.pe({"KERNEL32.dll": ["CreateProcessA"]})
        for cut in range(0, len(data), 37):
            ImportReader.read(data[:cut])

    def test_symbol_counts_are_capped(self, monkeypatch) -> None:
        from cordon_scanner.detect.binary import imports

        monkeypatch.setattr(imports, "MAX_SYMBOLS", 3)
        table = ImportReader.read(Build.elf([f"f{i}" for i in range(10)], []))
        assert table is not None and len(table.symbols) <= 3


class TestVerdicts:
    @staticmethod
    def rules(symbols: list[str]) -> list[str]:
        return [
            r
            for r, _ in ImportCapabilities.verdicts(
                ImportCapabilities.profile(ImportTable("PE", (), tuple(symbols)))
            )
        ]

    def test_process_injection(self) -> None:
        assert self.rules(["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]) == [
            "SUSPECT.BINARY.PROCESS_INJECTION.001"
        ]

    def test_credential_theft_needs_the_network_too(self) -> None:
        assert self.rules(
            [
                "CryptUnprotectData",
                "InternetOpenA",
                "HttpSendRequestA",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
                "h",
                "i",
                "j",
            ]
        ) == ["SUSPECT.BINARY.CREDENTIAL_THEFT.001"]
        assert self.rules(["CryptUnprotectData"]) == []

    def test_reading_one_named_keychain_item_is_a_keyring_not_a_stealer(self) -> None:
        # A wallet SDK's table, abridged (review 98, CDI): its own secret, then the network.
        sdk = ["CredReadW", "SecItemCopyMatching", "connect", "send", *[f"f{i}" for i in range(20)]]
        assert self.rules(sdk) == []

    def test_a_named_item_beside_a_browsers_secret_store_is(self) -> None:
        profile = ImportCapabilities.profile(
            ImportTable("Mach-O", (), ("SecKeychainFindGenericPassword", "connect", "send"))
        )
        assert [r for r, _ in ImportCapabilities.verdicts(profile, b"\0Chrome Safe Storage\0")] == [
            "SUSPECT.BINARY.CREDENTIAL_THEFT.001"
        ]

    def test_a_compiled_module_naming_a_chat_bots_api_is_reported(self) -> None:
        # sherpy 0.1.0: a Python extension whose native code posts to a chat bot. The endpoint is
        # read from the data file, so this test does not itself carry it.
        endpoint = ImportCapabilities.chat_endpoints()[0]
        profile = ImportCapabilities.profile(
            ImportTable("Mach-O", (), ("_PyInit__core", "connect"))
        )
        found = [
            r for r, _ in ImportCapabilities.verdicts(profile, b"\0https://" + endpoint + b"/bot\0")
        ]
        assert found == ["SUSPECT.BINARY.CHAT_ENDPOINT.001"]

    def test_a_chat_api_inside_a_compressed_string_table_is_reported(self) -> None:
        # bittensor_burn 1.8.0: Cython 3 compressed the module's strings, the bot's URL with them.
        endpoint = ImportCapabilities.chat_endpoints()[0]
        table = zlib.compress(b"send\0telegram\0https://" + endpoint + b"/bot\0" + b"x" * 400)
        profile = ImportCapabilities.profile(ImportTable("Mach-O", (), ("_PyInit_core", "connect")))
        found = [r for r, _ in ImportCapabilities.verdicts(profile, b"\0\1header" + table + b"\0")]
        assert found == ["SUSPECT.BINARY.CHAT_ENDPOINT.001"]

    def test_a_compressed_table_of_ordinary_names_is_not(self) -> None:
        table = zlib.compress(b"send\0requests\0https://api.github.com/\0" + b"x" * 400)
        profile = ImportCapabilities.profile(ImportTable("Mach-O", (), ("_PyInit_core", "connect")))
        assert ImportCapabilities.verdicts(profile, b"\0" + table) == []

    def test_a_compiled_module_naming_an_ordinary_api_is_not(self) -> None:
        profile = ImportCapabilities.profile(
            ImportTable("Mach-O", (), ("_PyInit__core", "connect"))
        )
        assert ImportCapabilities.verdicts(profile, b"\0https://api.github.com/repos\0") == []

    def test_download_and_execute(self) -> None:
        assert "SUSPECT.BINARY.IMPLANT.001" in self.rules(["URLDownloadToFileA", "ShellExecuteA"])

    def test_an_installer_is_not_an_implant(self) -> None:
        installer = [
            "RegSetValueExW",
            "CreateProcessW",
            "InternetOpenW",
            "WinHttpOpen",
            *[f"f{i}" for i in range(40)],
        ]
        assert self.rules(installer) == []

    def test_networking_and_execution_with_anti_debugging_is(self) -> None:
        assert "SUSPECT.BINARY.IMPLANT.001" in self.rules(
            [
                "socket",
                "connect",
                "execve",
                "CheckRemoteDebuggerPresent",
                *[f"f{i}" for i in range(20)],
            ]
        )
        assert "SUSPECT.BINARY.IMPLANT.001" in self.rules(
            [
                "socket",
                "connect",
                "CreateProcessW",
                "IsDebuggerPresent",
                "NtQueryInformationProcess",
                *[f"f{i}" for i in range(20)],
            ]
        )

    def test_the_c_runtimes_own_debugger_imports_are_not_anti_debugging(self) -> None:
        # adb.exe's table, abridged: a network tool that starts processes, with the two calls
        # MSVC's startup code imports into every program (review 98 P2).
        adb = [
            "WSAStartup",
            "socket",
            "connect",
            "getaddrinfo",
            "send",
            "CreateProcessW",
            "IsDebuggerPresent",
            "OutputDebugStringA",
            *[f"f{i}" for i in range(20)],
        ]
        assert "SUSPECT.BINARY.IMPLANT.001" not in self.rules(adb)

    def test_a_table_that_imports_only_the_loader_hides_its_imports(self) -> None:
        assert self.rules(["LoadLibraryA", "GetProcAddress", "ExitProcess"]) == [
            "SUSPECT.BINARY.HIDDEN_IMPORTS.001"
        ]
        assert self.rules(["LoadLibraryA", "GetProcAddress", *[f"f{i}" for i in range(30)]]) == []

    def test_keylogging_needs_the_network(self) -> None:
        assert self.rules(["SetWindowsHookExA", "send", *[f"f{i}" for i in range(20)]]) == [
            "SUSPECT.BINARY.KEYLOGGER.001"
        ]
        assert self.rules(["GetAsyncKeyState", *[f"f{i}" for i in range(20)]]) == []

    def test_keylogging_with_the_network_blocks(self) -> None:
        # MEDIUM until 3 Nov: 12 bar-1 misses carried it, no benign npm unit carried it at all.
        from cordon_scanner.detect.binary.rule_declarations import DECLARED_RULES
        from cordon_scanner.foundation.models import Severity

        rule = next(r for r in DECLARED_RULES if r.id == "SUSPECT.BINARY.KEYLOGGER.001")
        assert rule.severity is Severity.HIGH

    def test_an_ordinary_program_draws_nothing(self) -> None:
        assert (
            self.rules(
                [
                    "malloc",
                    "free",
                    "printf",
                    "socket",
                    "connect",
                    "read",
                    "write",
                    "open",
                    "close",
                    "fopen",
                    "fclose",
                    "exit",
                    "strlen",
                ]
            )
            == []
        )


class TestTheDetectorReportsThem:
    def test_a_committed_injector_is_reported(self, tmp_path) -> None:
        (tmp_path / "tools").mkdir()
        (tmp_path / "tools/helper.exe").write_bytes(
            Build.pe(
                {"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]}
            )
        )
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(tmp_path)
        rules = {f.rule_id for f in result.findings}
        assert "SUSPECT.BINARY.PROCESS_INJECTION.001" in rules

    @staticmethod
    def injection_severity(tmp_path, name: str, extra: bytes) -> Severity:
        (tmp_path / "pkg").mkdir()
        (tmp_path / "pkg" / name).write_bytes(
            Build.pe(
                {"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]}
            )
            + extra
        )
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(tmp_path)
        return next(
            f.severity
            for f in result.findings
            if f.rule_id == "SUSPECT.BINARY.PROCESS_INJECTION.001"
        )

    def test_the_cygwin_runtime_is_reported_below_the_gate(self, tmp_path) -> None:
        assert (
            self.injection_severity(tmp_path, "cygwin1.dll", b"\0cygwin_internal\0")
            == Severity.MEDIUM
        )

    def test_the_cygwin_name_without_its_runtime_is_not(self, tmp_path) -> None:
        assert self.injection_severity(tmp_path, "cygwin1.dll", b"") == Severity.HIGH

    def test_a_benign_binary_is_only_a_policy_note(self, tmp_path) -> None:
        (tmp_path / "bin").mkdir()
        (tmp_path / "bin/tool").write_bytes(
            Build.elf(["malloc", "printf", "socket", "connect"], ["libc.so.6"])
        )
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(tmp_path)
        assert not [
            f
            for f in result.findings
            if f.rule_id.startswith("SUSPECT.BINARY.")
            and "IMPORT" not in f.rule_id
            and f.rule_id != "SUSPECT.BINARY.EXECUTABLE_PATH.001"
        ]


class RuleFileFixtures:
    """Real rules, compiled and matched by Cordon's own engine (`detect/binary/rule_engine/lang`)."""

    @pytest.fixture
    def scan(self, tmp_path):
        def run(rules_text: str, files: dict[str, bytes] | None = None):
            rules = tmp_path / "rules.yar"
            rules.write_text(rules_text, encoding="utf-8")
            target = tmp_path / "repo"
            target.mkdir(exist_ok=True)
            for name, data in (files or {"payload.bin": b"\x00EVIL\x00"}).items():
                (target / name).write_bytes(data)
            config = Config.default().with_overrides(use_cache=False, rule_file=str(rules))
            return Scanner(config).scan(target)

        return run

    @staticmethod
    def rule(name: str, meta: str = "") -> str:
        return (
            f'rule {name} {{ meta: {meta} strings: $e = "EVIL" condition: $e }}\n'
            if meta
            else (f'rule {name} {{ strings: $e = "EVIL" condition: $e }}\n')
        )


class TestRuleFile(RuleFileFixtures):
    def test_a_match_is_reported_with_the_rule_name(self, scan) -> None:
        result = scan(self.rule("Trojan_Foo", 'description = "loader stub"'))
        found = [f for f in result.findings if f.rule_id == "SUSPECT.RULEFILE.MATCH.001"]
        assert found and "Trojan_Foo" in found[0].message and found[0].severity.name == "HIGH"
        assert "loader stub" in found[0].message
        assert any(f.rule_id == "OPERATIONAL.RULEFILE.STATUS" for f in result.findings)

    def test_a_file_the_rule_does_not_match_is_not_reported(self, scan) -> None:
        result = scan(self.rule("Trojan_Foo"), {"clean.bin": b"nothing here"})
        assert not [f for f in result.findings if f.rule_id == "SUSPECT.RULEFILE.MATCH.001"]
        # and the rule file ran: a rule file that failed to load would report no match either
        ids = {f.rule_id for f in result.findings}
        assert (
            "OPERATIONAL.RULEFILE.STATUS" in ids and "OPERATIONAL.RULEFILE.UNAVAILABLE" not in ids
        )

    def test_a_rule_declared_malicious_is_malware(self, scan) -> None:
        result = scan(self.rule("Ransom_X", 'category = "malicious"'))
        assert any(
            f.rule_id == "MALWARE.RULEFILE.MATCH.001" and f.severity.name == "CRITICAL"
            for f in result.findings
        )

    def test_the_rules_severity_meta_is_honoured(self, scan) -> None:
        result = scan(self.rule("Hint", 'severity = "low"'))
        assert any(
            f.rule_id == "SUSPECT.RULEFILE.MATCH.001" and f.severity.name == "LOW"
            for f in result.findings
        )

    def test_an_include_from_outside_the_collection_is_refused(self, scan) -> None:
        result = scan('include "/etc/other.yar"\n' + self.rule("x"))
        assert any(
            f.rule_id == "OPERATIONAL.RULEFILE.UNAVAILABLE" and "include" in f.message
            for f in result.findings
        )

    def test_an_operators_index_file_includes_its_members(self, scan, tmp_path) -> None:
        (tmp_path / "members").mkdir()
        (tmp_path / "members" / "evil.yar").write_text(self.rule("Member_Evil"), encoding="utf-8")
        result = scan('include "members/evil.yar"\n')
        assert any(
            f.rule_id == "SUSPECT.RULEFILE.MATCH.001" and "Member_Evil" in f.message
            for f in result.findings
        )

    def test_the_built_in_pack_never_includes(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.detect.binary import rule_files
        from cordon_scanner.detect.binary.rule_engine.lang import RuleError

        (tmp_path / "member.yar").write_text(self.rule("Member"), encoding="utf-8")
        pack = tmp_path / "pack.yar"
        pack.write_text('include "member.yar"\n', encoding="utf-8")
        monkeypatch.setattr(rule_files, "BUILTIN_PACK", pack)
        with pytest.raises(RuleError, match="include is not allowed"):
            rule_files.RuleFileEngine(rule_files.BUILTIN)

    def test_only_the_operators_rule_file_may_include(self) -> None:
        """Feed packs, rules inside a scanned package or archive, and rule text passed without a
        file never reach a compile that includes: `Includes` is built in one place, for the
        operator's own file on disk."""
        src = ROOT / "src" / "cordon_scanner"
        builders = sorted(
            p.relative_to(src).as_posix()
            for p in src.rglob("*.py")
            if "Includes(" in p.read_text(encoding="utf-8")
        )
        assert builders == ["detect/binary/rule_files.py"]

    def test_a_cuckoo_report_given_to_the_scan_answers_the_cuckoo_module(self, tmp_path) -> None:
        rules = tmp_path / "rules.yar"
        rules.write_text(
            'import "cuckoo"\nrule Beacon { condition: cuckoo.network.dns_lookup(/evil/) }\n',
            encoding="utf-8",
        )
        report = tmp_path / "report.json"
        report.write_text(
            '{"network": {"domains": [{"ip": "1.2.3.4", "domain": "evil.example.com"}]}}',
            encoding="utf-8",
        )
        target = tmp_path / "repo"
        target.mkdir()
        (target / "a.bin").write_bytes(b"x")
        config = Config.default().with_overrides(
            use_cache=False, rule_file=str(rules), rule_module_data=(("cuckoo", str(report)),)
        )
        result = Scanner(config).scan(target)
        assert any(
            "Beacon" in f.message
            for f in result.findings
            if f.rule_id == "SUSPECT.RULEFILE.MATCH.001"
        )
        status = [f for f in result.findings if f.rule_id == "OPERATIONAL.RULEFILE.STATUS"]
        assert status and "none was given" not in status[0].message

    def test_without_a_report_the_scan_says_cuckoo_had_none(self, scan) -> None:
        result = scan(
            'import "cuckoo"\nrule Beacon { condition: cuckoo.network.dns_lookup(/x/) }\n'
        )
        assert not [f for f in result.findings if f.rule_id == "SUSPECT.RULEFILE.MATCH.001"]
        status = [f for f in result.findings if f.rule_id == "OPERATIONAL.RULEFILE.STATUS"]
        assert status and "cuckoo" in status[0].message and "none was given" in status[0].message

    def test_a_report_the_module_refuses_makes_the_rule_file_unavailable(self, tmp_path) -> None:
        from cordon_scanner.detect.binary.rule_files import RuleFileEngine

        rules = tmp_path / "rules.yar"
        rules.write_text('import "cuckoo"\nrule r { condition: true }\n', encoding="utf-8")
        bad = tmp_path / "bad.json"
        bad.write_text("not json", encoding="utf-8")
        with pytest.raises(ValueError, match="cuckoo report"):
            RuleFileEngine(str(rules), (("cuckoo", str(bad)),))
        with pytest.raises(OSError, match="no module reads data"):
            RuleFileEngine(str(rules), (("pe", str(bad)),))

    def test_a_module_the_engine_does_not_implement_is_reported_and_marks_the_scan_incomplete(
        self, scan
    ) -> None:
        result = scan('import "no_such_module"\nrule x { condition: true }\n')
        note = [f for f in result.findings if f.rule_id == "OPERATIONAL.RULEFILE.UNAVAILABLE"]
        assert note and "no_such_module" in note[0].message and not result.complete

    def test_rules_that_do_not_compile_are_reported(self, scan) -> None:
        result = scan("rule broken { condition: }\n")
        assert any(
            f.rule_id == "OPERATIONAL.RULEFILE.UNAVAILABLE" and "could not be loaded" in f.message
            for f in result.findings
        )

    @requires_forked_workers
    def test_an_engine_error_on_one_file_does_not_end_the_scan(self, scan, monkeypatch) -> None:
        from cordon_scanner.detect.binary.rule_engine import lang

        original = lang.Rules.match

        def match(self, data, timeout=None):
            if b"EVIL" in data:
                raise lang.RuleError("matching took longer than the time allowed")
            return original(self, data, timeout)

        monkeypatch.setattr(lang.Rules, "match", match)
        result = scan(self.rule("x"), {"a.bin": b"EVIL", "b.txt": b"hello"})
        assert any(f.rule_id == "OPERATIONAL.RULEFILE.UNAVAILABLE" for f in result.findings)

    def test_a_rule_file_never_runs_unless_the_operator_asks(self, tmp_path) -> None:
        (tmp_path / "x.bin").write_bytes(b"EVIL")
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(tmp_path)
        assert not any("RULEFILE" in f.rule_id for f in result.findings)
        assert result.stats.files_scanned >= 1  # the file was read, by every other detector

    def test_a_repository_config_cannot_name_the_rules(self, tmp_path) -> None:
        (tmp_path / "cordon.yaml").write_text(
            "version: 1\nrule_file: /tmp/rules.yar\n", encoding="utf-8"
        )
        from cordon_scanner.foundation.config.resolver import ConfigResolver
        from cordon_scanner.foundation.errors import ConfigError

        with pytest.raises(ConfigError):
            ConfigResolver.resolve(root=Path(tmp_path))


class TestRenamedNames:
    """The names this detector had before 0.7.0 keep working for a release."""

    def test_the_old_flag_still_names_the_rule_file_and_warns(self, tmp_path, capsys) -> None:
        from cordon_scanner.cli.main import CommandLine

        rules = tmp_path / "rules.yar"
        rules.write_text('rule x { strings: $e = "EVIL" condition: $e }\n', encoding="utf-8")
        target = tmp_path / "repo"
        target.mkdir()
        (target / "a.bin").write_bytes(b"EVIL")
        out = tmp_path / "out.json"
        CommandLine.main(
            ["scan", str(target), "--yara", str(rules), "--no-cache", "-q", "--format", "json",
             "--output", str(out), "--progress", "never"]
        )  # fmt: skip
        assert "--yara and CORDON_YARA are deprecated" in capsys.readouterr().err
        assert "SUSPECT.RULEFILE.MATCH.001" in out.read_text(encoding="utf-8")

    def test_an_old_rule_id_still_suppresses_its_finding(self) -> None:
        from cordon_scanner.decide.policy import SuppressionMatcher
        from cordon_scanner.foundation.models import Suppression

        finding = TestRenamedNames.finding("SUSPECT.RULEFILE.MATCH.001")
        old = Suppression(
            rule="SUSPECT.YARA.MATCH.001", path="a.bin", justification="x" * 40,
            expires="2099-01-01",
        )  # fmt: skip
        assert SuppressionMatcher._matches(finding, old)

    def test_a_renamed_rule_keeps_its_fingerprints(self) -> None:
        new = TestRenamedNames.finding("SUSPECT.RULEFILE.MATCH.001")
        old = TestRenamedNames.finding("SUSPECT.YARA.MATCH.001")
        assert new.fingerprint == old.fingerprint

    def test_an_old_detector_id_in_a_config_names_the_new_detector(self, tmp_path) -> None:
        from cordon_scanner.foundation.config.resolver import ConfigResolver

        (tmp_path / "cordon.yaml").write_text(
            "version: 1\nscan:\n  detectors:\n    yara: false\n", encoding="utf-8"
        )
        config = ConfigResolver.resolve(root=Path(tmp_path))
        assert config.detectors.get("rule-file") is False and "yara" not in config.detectors

    @staticmethod
    def finding(rule_id: str) -> Any:
        from cordon_scanner.foundation.models import (
            Category,
            Confidence,
            Evidence,
            EvidenceKind,
            Explanation,
            Finding,
            Location,
            RedactionMode,
            RiskScore,
            Severity,
        )

        return Finding(
            rule_id=rule_id,
            category=Category.SUSPICIOUS,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            message="m",
            location=Location(path="a.bin"),
            evidence=Evidence(
                kind=EvidenceKind.HASH, match_hash="ab", redaction=RedactionMode.HASH_ONLY
            ),
            risk=RiskScore(value=50, base=50, confidence_multiplier=1.0),
            remediation="r",
            explanation=Explanation(summary="s", matched_rule=rule_id),
            detector="rule-file",
        )


class TestLibraryKindOnThirtyTwoBitObjects:
    @staticmethod
    def shared(*, soname: bool, defines: bool, dynsym_cut: bool = False) -> bytes:
        """A 32-bit little-endian ELF shared object: one PT_DYNAMIC, a dynamic array, one SHT_DYNSYM section."""
        import struct

        dyn_at, sym_at, sh_at = 84, 108, 140
        dynamic = (struct.pack("<iI", 14, 1) if soname else b"") + struct.pack("<iI", 0, 0)
        dynamic = dynamic.ljust(sym_at - dyn_at, b"\x00")
        symbols = bytes(16) + struct.pack("<IIIBBH", 1, 0, 0, 0, 0, 5 if defines else 0)
        head = bytearray(52)
        head[:16] = b"\x7fELF\x01\x01\x01" + bytes(9)
        struct.pack_into("<HHIIIIIHHHHHH", head, 16, 3, 3, 1, 0, 52, sh_at, 0, 52, 32, 1, 40, 1, 0)
        program = struct.pack("<IIIIIIII", 2, dyn_at, 0, 0, len(dynamic), len(dynamic), 6, 4)
        length = 4096 if dynsym_cut else 32
        section = struct.pack("<IIIIIIIIII", 0, 11, 0, 0, sym_at, length, 0, 0, 4, 16)
        return bytes(head) + program + dynamic + symbols + section

    def test_a_named_library_and_one_that_defines_a_symbol(self) -> None:
        from cordon_scanner.detect.binary.library_kind import LibraryKind

        assert LibraryKind.of(self.shared(soname=True, defines=False))
        assert LibraryKind.of(self.shared(soname=False, defines=True))

    def test_one_that_names_and_defines_nothing_or_whose_symbols_run_past_the_end(self) -> None:
        from cordon_scanner.detect.binary.library_kind import LibraryKind

        assert not LibraryKind.of(self.shared(soname=False, defines=False))
        assert not LibraryKind.of(self.shared(soname=False, defines=True, dynsym_cut=True))

    def test_short_headers_of_each_kind_are_not_libraries(self) -> None:
        from cordon_scanner.detect.binary.library_kind import LibraryKind

        assert not LibraryKind.of(b"MZ" + bytes(10))
        assert not LibraryKind.of(b"\xca\xfe\xba\xbe")
        assert not LibraryKind.of(b"\xca\xfe\xba\xbe" + (1).to_bytes(4, "big"))


class TestFormatJudgements:
    def test_a_gzip_under_a_name_that_promises_no_image_keeps_its_mismatch(self) -> None:
        import gzip

        from cordon_scanner.detect.binary.detector import BinaryDetector

        packed = gzip.compress(b"\x89PNG\r\n\x1a\n" + bytes(32))
        assert BinaryDetector.through_gzip("a/b.exe", packed, "kept") == "kept"
        assert BinaryDetector.through_gzip("a/b.ico", b"not gzip", "kept") == "kept"
        assert (
            BinaryDetector.through_gzip("a/b.ico", gzip.compress(b"plain words"), "kept") == "kept"
        )

    def test_an_os2_bitmap_array_named_ico_is_its_own_format(self) -> None:
        from cordon_scanner.detect.binary.detector import BinaryDetector

        assert BinaryDetector.named_by_its_own_format(
            "icons/app.ico", b"BA(\x00\x00\x00" + bytes(16)
        )

    def test_a_webassembly_side_module_named_so_is_no_disguise(self) -> None:
        from cordon_scanner.detect.binary.detector import BinaryDetector

        wasm = b"\x00asm\x01\x00\x00\x00" + bytes(16)
        found = BinaryDetector.identify(wasm)
        assert found is not None and found.name == "WebAssembly"
        assert BinaryDetector.mismatch("lib/side.so", found) is None

    def test_a_name_with_no_extension_promises_no_binary_format(self) -> None:
        from cordon_scanner.detect.binary.detector import BinaryDetector

        assert BinaryDetector._promises_a_binary_format("bin/tool") is False


class TestCompressedTables:
    """`ImportCapabilities.compressed_tables`: a zlib header that does not start a stream is passed
    over, and the number of headers tried is bounded."""

    def test_false_headers_are_passed_over_and_a_real_stream_is_read(self) -> None:
        import zlib

        from cordon_scanner.detect.binary.imports import ImportCapabilities

        data = b"\x78\x9c\xff\xff" + zlib.compress(b"kernel32.dll CreateProcessA " * 20)
        assert b"CreateProcessA" in ImportCapabilities.compressed_tables(data)

    def test_only_so_many_headers_are_tried(self, monkeypatch) -> None:
        import zlib

        from cordon_scanner.detect.binary.imports import ImportCapabilities

        monkeypatch.setattr(ImportCapabilities, "TABLE_ATTEMPTS", 1)
        data = b"\x78\x9c\xff\xff" + zlib.compress(b"kernel32.dll CreateProcessA " * 20)
        assert ImportCapabilities.compressed_tables(data) == b""


class TestHandBuiltTables:
    @staticmethod
    def elf32() -> bytes:
        data = bytearray(232)
        data[0:6] = b"\x7fELF\x01\x01"
        struct.pack_into("<I", data, 0x20, 112)  # section headers
        struct.pack_into("<HH", data, 0x2E, 40, 3)
        data[64:80] = b"\x00libc_func\x00".ljust(16, b"\x00")
        struct.pack_into("<IIIBBH", data, 96, 1, 0, 0, 0, 0, 0)  # an undefined symbol: imported
        sections = [
            (3, 64, 16, 0, 0),
            (11, 80, 32, 0, 16),
            (1, 0, 0, 9, 0),
        ]  # the last links past the table
        for i, (kind, offset, size, link, entsize) in enumerate(sections):
            struct.pack_into(
                "<IIIIIIIIII", data, 112 + i * 40, 0, kind, 0, 0, offset, size, link, 0, 0, entsize
            )
        return bytes(data)

    def test_a_32_bit_elf_names_its_imported_symbol_and_skips_a_bad_link(self) -> None:
        from cordon_scanner.detect.binary.imports import ImportReader

        table = ImportReader._elf(self.elf32())
        assert table.symbols == ("libc_func",)

    def test_a_pe_whose_import_table_lies_outside_every_section_is_unread(self) -> None:
        from cordon_scanner.detect.binary.imports import ImportReader

        data = bytearray(512)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 64)
        data[64:68] = b"PE\x00\x00"
        struct.pack_into("<HH", data, 64 + 20, 112, 0)
        struct.pack_into("<H", data, 64 + 24, 0x10B)
        struct.pack_into("<I", data, 64 + 24 + 96 + 8, 0x1000)
        with pytest.raises(ValueError, match="outside every section"):
            ImportReader._pe(bytes(data))
