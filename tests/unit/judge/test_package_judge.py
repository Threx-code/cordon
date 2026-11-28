"""The package judge (reviews/big-picture/15): a release read into one bounded bundle, triaged, and confirmed
only when triage flags it; a reply that does not parse is an error, never a verdict. The providers here are
scripted: nothing is dialled."""

from __future__ import annotations

import ast
import base64
import gzip
import io
import tarfile
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner.detect.agents.language_model.review import JudgeError
from cordon_scanner.judge import package_judge
from cordon_scanner.judge.package_judge import (
    Neighbour,
    PackageJudge,
    PackagePrompts,
    ReleaseBundle,
    ScanHint,
)
from cordon_scanner.judge.providers import BaseProvider


class Scripted(BaseProvider):
    NAME = "scripted"

    def __init__(self, *replies: str) -> None:
        super().__init__("m", "http://127.0.0.1:1", environ={})
        self.replies = list(replies)
        self.seen: list[tuple[str, str]] = []

    def _exchange(self, system: str, user: str) -> str:
        self.seen.append((system, user))
        return self.replies.pop(0)


class JudgeKit:
    @staticmethod
    def sdist(tmp_path: Path, files: dict[str, str]) -> Path:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(f"demo-1.0/{name}")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        path = tmp_path / "demo-1.0.tar.gz"
        path.write_bytes(buf.getvalue())
        return path

    FILES: ClassVar[dict[str, str]] = {
        "PKG-INFO": "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\nSummary: a demo\n\nLong text.\n",
        "demo/util.py": "def helper():\n    return 1\n",
        "demo/__init__.py": "from .util import helper\n",
        "setup.py": "from setuptools import setup\nsetup(name='demo')\n",
        "demo/blob.py": "DATA = '" + "A" * 400 + "'\n",
    }


class TestTheBundle:
    def test_setup_first_then_package_roots(self, tmp_path) -> None:
        text = ReleaseBundle.build(JudgeKit.sdist(tmp_path, JudgeKit.FILES))
        assert (
            text.index("## FILE setup.py")
            < text.index("## FILE demo/__init__.py")
            < text.index("## FILE demo/util.py")
        )

    def test_long_literals_are_shown_by_length(self, tmp_path) -> None:
        text = ReleaseBundle.build(JudgeKit.sdist(tmp_path, JudgeKit.FILES))
        assert "<BLOB len=400>" in text
        assert "A" * 200 not in text

    def test_metadata_and_scan_hints_are_shown(self, tmp_path) -> None:
        hints = [ScanHint("MALWARE.EXFIL.001", "demo-1.0.tar.gz!demo-1.0/demo/util.py", 2)]
        text = ReleaseBundle.build(JudgeKit.sdist(tmp_path, JudgeKit.FILES), hints)
        assert "Summary: a demo" in text
        assert "Static scan findings here: MALWARE.EXFIL.001 line 2" in text
        assert text.index("## FILE demo/util.py") < text.index("## FILE demo/blob.py")

    def test_the_budget_bounds_the_bundle(self, tmp_path) -> None:
        files = {**JudgeKit.FILES, **{f"demo/m{i}.py": "x = 1\n" * 2000 for i in range(20)}}
        assert len(ReleaseBundle.build(JudgeKit.sdist(tmp_path, files), budget=10_000)) <= 16_000


class TestWhatTheBundleCannotLeaveOut:
    """What runs without anyone calling the package -- a `.pth` line, an entry point -- and what hides in a
    data file must reach the model even when the source fills the budget."""

    @staticmethod
    def archive(tmp_path: Path, files: dict[str, bytes]) -> Path:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, data in files.items():
                info = tarfile.TarInfo(f"demo-1.0/{name}")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        path = tmp_path / "demo-1.0.tar.gz"
        path.write_bytes(buf.getvalue())
        return path

    def test_a_compiled_module_shows_its_telling_strings_first(self, tmp_path: Path) -> None:
        # A stand-in extension module: the interpreter's C API, a compiler's own source path, a
        # system function, a wide (UTF-16) address and a registry path, as a real build lays them out.
        binary = (
            b"\x00PyInit__native\x00/rustc/abc123/library/core/src/fmt/mod.rs\x00CreateProcessW\x00"
            + "https://example.invalid/fetch".encode("utf-16-le")
            + b"\x00\x00Software\\Demo\\Settings\\Values\x00ordinary words in a row\x00"
        )
        path = self.archive(
            tmp_path, {"demo/__init__.py": b"from ._native import *\n", "demo/_native.pyd": binary}
        )
        bundle = ReleaseBundle.build(path)
        section = bundle[bundle.index("## COMPILED CODE") :]
        lines = section.splitlines()[2:6]
        assert lines == [
            "https://example.invalid/fetch",
            "Software\\Demo\\Settings\\Values",
            "CreateProcessW",
            "ordinary words in a row",
        ]
        assert "PyInit" not in section and "mod.rs" not in section

    def test_a_pth_line_survives_a_full_budget(self, tmp_path: Path) -> None:
        big = {f"demo/m{i}.py": ("x = 1\n" * 4000).encode() for i in range(12)}
        path = self.archive(tmp_path, {**big, "demo_hook.pth": b"import demo.startup\n"})
        bundle = ReleaseBundle.build(path, budget=8000)
        assert "demo_hook.pth" in bundle and "import demo.startup" in bundle
        assert bundle.index("INSTALL AND STARTUP SURFACE") < bundle.index("## FILE ")

    def test_an_encoded_run_in_a_compressed_data_file_shows_as_its_shape(
        self, tmp_path: Path
    ) -> None:
        run = base64.b64encode(b"benign words, repeated " * 40)
        path = self.archive(
            tmp_path, {"demo/__init__.py": b"", "demo/words.json.gz": gzip.compress(run)}
        )
        bundle = ReleaseBundle.build(path)
        assert f"encoded run of {len(run)} chars" in bundle and "compressed" in bundle
        assert run.decode()[:60] not in bundle, "a data file is described, never shown"

    def test_what_a_package_root_imports_comes_before_the_rest(self, tmp_path: Path) -> None:
        path = self.archive(
            tmp_path,
            {
                "demo/__init__.py": b"from .agent import start\n",
                "demo/aaa_helpers.py": b"def a():\n    return 1\n",
                "demo/agent.py": b"def start():\n    return 2\n" * 50,
            },
        )
        bundle = ReleaseBundle.build(path)
        assert bundle.index("## FILE demo/agent.py") < bundle.index("## FILE demo/aaa_helpers.py")

    def test_the_run_count_is_linear(self) -> None:
        import time

        text = ("A" * 99 + "!") * 10_000 + "B" * 1_000_000
        started = time.perf_counter()
        assert ReleaseBundle.longest_run(text) == 1_000_000
        assert time.perf_counter() - started < 2.0
        assert ReleaseBundle.imported("from .a import b, c\nimport os.path, sys\n") >= {
            "a",
            "b",
            "c",
            "path",
            "sys",
        }


class TestTheCascade:
    MAL = '{"verdict": "malicious", "confidence": 95, "evidence": "sends the environment out"}'
    BEN = '{"verdict": "benign", "confidence": 90, "evidence": "an API client"}'

    def test_triage_clears_without_asking_the_confirmer(self) -> None:
        triage, confirm = Scripted(self.BEN), Scripted()
        verdict = PackageJudge(triage, confirm).judge("bundle")
        assert (verdict.verdict, verdict.stage, confirm.seen) == ("benign", 1, [])

    def test_malicious_needs_the_confirmer_to_agree(self) -> None:
        verdict = PackageJudge(Scripted(self.MAL), Scripted(self.BEN)).judge("bundle")
        assert (verdict.verdict, verdict.stage) == ("benign", 2)
        verdict = PackageJudge(Scripted(self.MAL), Scripted(self.MAL)).judge("bundle")
        assert (verdict.malicious, verdict.confidence, verdict.stage) == (True, 95, 2)

    def test_each_stage_has_its_prompt_reasoning_and_budget(self) -> None:
        triage, confirm = Scripted(self.MAL), Scripted(self.MAL)
        PackageJudge(triage, confirm).judge("bundle", similar="MALWARE: sends env")
        assert triage.seen[0][0] == PackagePrompts.TRIAGE and triage.think is False
        assert confirm.seen[0][0] == PackagePrompts.CONFIRM and confirm.think is True
        assert confirm.max_tokens > triage.max_tokens
        assert "<similar>" in confirm.seen[0][1] and "<similar>" not in triage.seen[0][1]

    def test_both_prompts_treat_the_release_as_untrusted(self) -> None:
        assert (
            "UNTRUSTED DATA" in PackagePrompts.TRIAGE and "UNTRUSTED DATA" in PackagePrompts.CONFIRM
        )


class TestAgentExtensions:
    def test_an_agent_judge_also_reads_instructions_aimed_at_the_agent(self) -> None:
        triage, confirm = Scripted(TestTheCascade.MAL), Scripted(TestTheCascade.MAL)
        PackageJudge(triage, confirm, kind="agent").judge("bundle")
        assert "tool poisoning" in triage.seen[0][0] and "tool poisoning" in confirm.seen[0][0]
        assert triage.seen[0][0].endswith(PackagePrompts.ANSWER)

    def test_a_package_judge_does_not(self) -> None:
        assert "tool poisoning" not in PackagePrompts.triage("package")

    def test_an_unknown_kind_is_refused(self) -> None:
        with pytest.raises(ValueError):
            PackageJudge(Scripted(), kind="other")


class TestTheReply:
    def test_reasoning_before_the_answer_is_ignored(self) -> None:
        verdict = PackageJudge.parse(
            '<think>hmm</think>{"verdict": "benign", "confidence": 70, "evidence": "x"}',
            stage=1,
            model="m",
        )
        assert (verdict.verdict, verdict.confidence) == ("benign", 70)

    @pytest.mark.parametrize("text", ["", "no json here", '{"verdict": "maybe"}', "{broken"])
    def test_an_unreadable_reply_is_an_error(self, text) -> None:
        with pytest.raises(JudgeError):
            PackageJudge.parse(text, stage=1, model="m")


class TestThePlainHttpAllowList:
    """The backend's model servers sit on an internal network over plain HTTP: only the hosts it names
    may be reached that way, through the real transport."""

    def test_a_listed_host_passes_the_https_rule(self) -> None:
        from cordon_scanner.judge.providers import HttpTransport, ProviderUnavailable

        post = HttpTransport.allowing(frozenset({"judge.invalid"}))
        with pytest.raises(ProviderUnavailable) as caught:
            post("http://judge.invalid:9/v1/chat/completions", {}, {}, timeout=2)
        assert "over https" not in str(caught.value)

    def test_any_other_host_still_needs_https(self) -> None:
        from cordon_scanner.judge.providers import HttpTransport, ProviderUnavailable

        post = HttpTransport.allowing(frozenset({"judge.invalid"}))
        for url in ("http://other.invalid/v1", "ftp://judge.invalid/v1"):
            with pytest.raises(ProviderUnavailable, match="over https"):
                post(url, {}, {}, timeout=2)
        with pytest.raises(ProviderUnavailable, match="over https"):
            HttpTransport.post("http://judge.invalid/v1", {}, {}, timeout=2)


class TestTheBundleHasEveryPart:
    """A fixture release gives metadata, the file list, Python in priority order, the strings it builds, the scan's findings and the neighbours, and the builder runs none of it."""

    URL = "https://example.invalid/" + "payload.sh"

    def bundle(self, tmp_path: Path) -> str:
        files = dict(JudgeKit.FILES)
        files["setup.py"] = (
            "from setuptools import setup\n"
            "U = 'https://example.' + 'invalid/' + 'payload.sh'\nsetup(name='demo')\n"
        )
        neighbours = [Neighbour("malicious", f"m{i}") for i in range(7)] + [
            Neighbour("benign", f"b{i}") for i in range(7)
        ]
        return ReleaseBundle.build(
            JudgeKit.sdist(tmp_path, files),
            [ScanHint("SUSPECT.PACKAGE.X.001", "setup.py", 2)],
            neighbours=neighbours,
        )

    def test_each_part_is_present(self, tmp_path: Path) -> None:
        text = self.bundle(tmp_path)
        for part in (
            "## METADATA",
            "## FILES",
            "## FILE setup.py",
            "## RESOLVED STRINGS",
            "SUSPECT.PACKAGE.X.001",
        ):
            assert part in text, part
        assert self.URL in text.split("## RESOLVED STRINGS", 1)[1]

    def test_setup_comes_first_among_the_python_files(self, tmp_path: Path) -> None:
        text = self.bundle(tmp_path)
        assert text.index("## FILE setup.py") < text.index("## FILE demo/util.py")

    def test_five_malicious_and_five_benign_neighbours_are_shown(self, tmp_path: Path) -> None:
        shown = self.bundle(tmp_path).split("## NEAREST LABELLED NEIGHBOURS", 1)[1]
        assert shown.count("malicious: ") == 5 and shown.count("benign: ") == 5

    def test_the_builder_imports_and_runs_nothing(self) -> None:
        source = Path(package_judge.__file__).read_text(encoding="utf-8")
        calls = [n.func for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call)]
        called = {f.id for f in calls if isinstance(f, ast.Name)} | {
            f.attr for f in calls if isinstance(f, ast.Attribute) and f.attr != "compile"
        }
        imported = {
            a.name.split(".")[0]
            for n in ast.walk(ast.parse(source))
            if isinstance(n, ast.Import)
            for a in n.names
        }
        assert not called & {
            "exec",
            "eval",
            "compile",
            "__import__",
            "import_module",
            "run",
            "Popen",
            "system",
        }
        assert not imported & {"subprocess", "importlib", "runpy", "socket"}


class TestTheBundleAndTheReplyAtTheirEdges:
    def test_a_wheels_members_are_read_in_memory(self, tmp_path) -> None:
        import zipfile

        from cordon_scanner.judge.package_judge import ReleaseBundle

        wheel = tmp_path / "p-1.0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("p/__init__.py", "x = 1\n")
            archive.writestr("p/data/", "")
        assert ReleaseBundle.members(wheel) == [("p/__init__.py", b"x = 1\n")]

    def test_a_source_that_does_not_parse_folds_nothing(self) -> None:
        from cordon_scanner.judge.package_judge import ReleaseBundle

        assert ReleaseBundle._resolved([("p/broken.py", b"def (:\n")]) == []

    def test_a_compressed_member_that_will_not_open_is_said_unreadable(self) -> None:
        from cordon_scanner.judge.package_judge import ReleaseBundle

        rows = ReleaseBundle._data_digest([("p/blob.gz", b"not gzip")])
        assert any("unreadable" in row for row in rows)

    def test_a_path_like_string_ranks_as_a_path(self) -> None:
        from cordon_scanner.judge.package_judge import NativeStrings

        assert NativeStrings.rank("/etc/ld.so.preload") == 3

    def test_an_unclosed_thinking_block_runs_to_the_end_and_a_broken_reply_is_no_verdict(
        self,
    ) -> None:
        from cordon_scanner.judge.package_judge import PackageJudge

        assert PackageJudge.without_reasoning('{"a": 1}<think>still going') == '{"a": 1}'
        with pytest.raises(JudgeError, match="without a readable verdict"):
            PackageJudge.parse("{not: json}", stage=1, model="m")
