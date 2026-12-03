"""A Python behaviour rule: a call that runs a string as code (exec, eval, compile) whose argument is itself a decode call, so
what runs is never in the source. Each case is a constructed sdist scanned whole, as a package is."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.models import Severity

DECODED_INLINE = "SUSPECT.EXECUTE.DECODED_INLINE.001"
BLOB = "aW1wb3J0IG9z" * 30


class Kit:
    @staticmethod
    def scan(tmp_path: Path, files: dict[str, str]) -> list:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, text in {
                "setup.py": "from setuptools import setup\nsetup(name='p', version='1.0.0', packages=['p'])\n",
                **files,
            }.items():
                data = text.encode()
                info = tarfile.TarInfo("p-1.0.0/" + path)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        target = tmp_path / "p-1.0.0.tar.gz"
        target.write_bytes(buffer.getvalue())
        return Scanner(Config.default().with_overrides(use_cache=False)).scan(target).findings

    @staticmethod
    def of(findings: list, rule: str) -> list:
        return [f for f in findings if f.rule_id == rule]


class TestDecodedInline:
    def test_exec_of_a_base64_decode_is_reported_high(self, tmp_path: Path) -> None:
        source = f'import base64\nB = "{BLOB}"\n\ndef run():\n    exec(base64.b64decode(B))\n'
        hits = Kit.of(
            Kit.scan(tmp_path, {"p/__init__.py": "", "p/core.py": source}), DECODED_INLINE
        )
        assert hits
        assert all(f.severity >= Severity.HIGH for f in hits)

    def test_a_chain_of_decoders_under_compile_is_reported(self, tmp_path: Path) -> None:
        source = (
            "import base64, zlib\n"
            f'B = "{BLOB}"\n'
            "exec(compile(zlib.decompress(base64.b64decode(B)), '<x>', 'exec'))\n"
        )
        assert Kit.of(Kit.scan(tmp_path, {"p/__init__.py": source}), DECODED_INLINE)

    def test_eval_of_a_hex_decode_is_reported(self, tmp_path: Path) -> None:
        source = 'import binascii\nH = "7072696e74283129"\neval(binascii.unhexlify(H))\n'
        assert Kit.of(Kit.scan(tmp_path, {"p/__init__.py": source}), DECODED_INLINE)

    def test_a_decode_that_is_only_printed_is_not(self, tmp_path: Path) -> None:
        source = f'import base64\nB = "{BLOB}"\nprint(base64.b64decode(B))\n'
        assert not Kit.of(Kit.scan(tmp_path, {"p/__init__.py": source}), DECODED_INLINE)

    def test_exec_of_a_plain_string_is_not(self, tmp_path: Path) -> None:
        source = 'code = "x = 1"\nexec(code)\n'
        assert not Kit.of(Kit.scan(tmp_path, {"p/__init__.py": source}), DECODED_INLINE)

    def test_a_decode_beside_an_exec_of_something_else_is_not(self, tmp_path: Path) -> None:
        source = f'import base64\nB = "{BLOB}"\ndata = base64.b64decode(B)\nexec("y = 2")\n'
        assert not Kit.of(Kit.scan(tmp_path, {"p/__init__.py": source}), DECODED_INLINE)
