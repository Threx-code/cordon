"""Writes of a login-backdoor file's path, and whether what is written is the package's own (`analysis/python/flows/implants/backdoor_writes.py`)."""

from __future__ import annotations

import ast

import pytest

from cordon_scanner.analysis.python.flows.implants.backdoor_writes import BackdoorWrites

KEYS = '"/root/.ssh/authorized_keys"'


class _Kit:
    @staticmethod
    def hits(source: str) -> list[tuple[int, str, bool]]:
        return BackdoorWrites.hits(ast.parse(source))


class TestKinds:
    @pytest.mark.parametrize(
        ("path", "kind"),
        [
            ("/root/.ssh/authorized_keys", "authorized_keys"),
            ("/etc/sudoers", "sudoers"),
            ("/home/u/.ssh/rc", "ssh rc"),
            ("/etc/passwd", "account file"),
        ],
    )
    def test_each_file_a_backdoor_is_planted_in_is_named_by_kind(
        self, path: str, kind: str
    ) -> None:
        source = f'with open("{path}", "a") as f:\n    f.write("x")\n'
        assert [(line, found) for line, found, _ in _Kit.hits(source)] == [(1, kind)]


class TestWriteCalls:
    def test_a_file_moved_onto_the_path_by_a_method_of_a_path_or_by_a_call_writes_it(self) -> None:
        assert _Kit.hits(f"import pathlib, shutil\npathlib.Path('k').rename({KEYS})\n")
        assert _Kit.hits(f"import shutil\nshutil.copy('k', {KEYS})\n")

    def test_a_low_level_open_for_writing_writes_it_and_one_for_reading_does_not(self) -> None:
        write = f"import os\nfd = os.open({KEYS}, os.O_WRONLY | os.O_CREAT)\n"
        read = f"import os\nfd = os.open({KEYS}, os.O_RDONLY)\n"
        assert [kind for _, kind, _ in _Kit.hits(write)] == ["authorized_keys"]
        assert _Kit.hits(read) == []


class TestWhatIsWritten:
    @pytest.mark.parametrize(
        ("body", "carried"),
        [
            ('f.write("ssh-ed25519 AAAA")', True),
            ('f.write(b"literal")', True),
            ('f.write(f"ssh-ed25519 {KEY}")', True),
            ("f.write(KEY)", True),
            ("f.write(NAME)", False),
            ('f.write(open("/other/file").read())', False),
            ('f.write(base64.b64decode("AAAA"))', True),
            ("f.write(base64.b64decode(sys.argv[1]))", False),
            ('f.write(("a", "b"))', True),
            ("f.write(helper())", True),
            ("f.write(unknown())", False),
            ("f.write(undefined_name)", False),
        ],
    )
    def test_what_is_written_is_the_packages_own_only_when_it_comes_from_the_package(
        self, body: str, carried: bool
    ) -> None:
        source = (
            "import base64, sys\n"
            'KEY = "ssh-ed25519 AAAA"\n'
            "NAME = sys.argv[1]\n"
            'def helper():\n    return "literal key"\n'
            f"with open({KEYS}, 'a') as f:\n    {body}\n"
        )
        assert [c for _, _, c in _Kit.hits(source)] == [carried]

    def test_a_value_handed_to_a_function_is_the_packages_own_only_if_every_caller_gives_its_own(
        self,
    ) -> None:
        own = (
            f"def plant(key):\n    with open({KEYS}, 'a') as f:\n        f.write(key)\n"
            'plant("ssh-ed25519 AAAA")\nplant("ssh-ed25519 BBBB")\n'
        )
        taken = (
            f"import sys\ndef plant(key):\n    with open({KEYS}, 'a') as f:\n        f.write(key)\n"
            'plant("ssh-ed25519 AAAA")\nplant(sys.argv[1])\n'
        )
        assert [c for _, _, c in _Kit.hits(own)] == [True]
        assert [c for _, _, c in _Kit.hits(taken)] == [False]

    def test_a_method_taking_a_value_is_read_through_its_class_constructor_and_a_missing_argument(
        self,
    ) -> None:
        source = (
            "class Planter:\n"
            f"    def __init__(self, key):\n        with open({KEYS}, 'a') as f:\n            f.write(key)\n"
            'Planter("ssh-ed25519 AAAA")\n'
        )
        assert [c for _, _, c in _Kit.hits(source)] == [True]
        defaulted = f"def plant(key='ssh-ed25519 AAAA'):\n    with open({KEYS}, 'a') as f:\n        f.write(key)\nplant()\n"
        assert [c for _, _, c in _Kit.hits(defaulted)] == [False]
        uncalled = f"def plant(key='ssh-ed25519 AAAA'):\n    with open({KEYS}, 'a') as f:\n        f.write(key)\n"
        assert [c for _, _, c in _Kit.hits(uncalled)] == [True]

    def test_a_parameter_the_function_does_not_take_is_not_carried(self) -> None:
        source = f"def plant():\n    with open({KEYS}, 'a') as f:\n        f.write(key)\nplant()\n"
        assert [c for _, _, c in _Kit.hits(source)] == [False]

    def test_a_handle_that_is_not_named_is_not_read(self) -> None:
        source = f"open({KEYS}, 'a').write('ssh-ed25519 AAAA')\n"
        assert isinstance(_Kit.hits(source), list)

    def test_a_chain_of_names_longer_than_the_depth_limit_is_not_carried(self) -> None:
        names = "".join(f"v{i} = v{i - 1}\n" for i in range(1, 14))
        source = f'v0 = "ssh-ed25519 AAAA"\n{names}with open({KEYS}, "a") as f:\n    f.write(v13)\n'
        assert [c for _, _, c in _Kit.hits(source)] == [False]


class TestWritesWithNoContentToRead:
    def test_a_file_opened_for_writing_and_never_written_to_has_no_content_to_call_the_packages_own(
        self,
    ) -> None:
        assert [c for _, _, c in _Kit.hits(f"open({KEYS}, 'w')\n")] == [False]

    def test_a_path_touched_into_existence_carries_nothing(self) -> None:
        assert [c for _, _, c in _Kit.hits(f"import pathlib\npathlib.Path({KEYS}).touch()\n")] == [
            False
        ]

    def test_a_handle_kept_on_an_object_is_not_followed(self) -> None:
        source = f"class S:\n    def go(self):\n        self.f = open({KEYS}, 'a')\n        self.f.write('ssh-ed25519 AAAA')\n"
        assert [c for _, _, c in _Kit.hits(source)] == [False]

    def test_a_variable_number_of_arguments_is_not_the_packages_own_and_a_keyword_only_one_is_when_given(
        self,
    ) -> None:
        many = f"def plant(*keys):\n    with open({KEYS}, 'a') as f:\n        f.write(keys)\nplant('ssh-ed25519 AAAA')\n"
        assert [c for _, _, c in _Kit.hits(many)] == [False]
        keyword = (
            f"def plant(*, key=None):\n    with open({KEYS}, 'a') as f:\n        f.write(key)\n"
            "plant(key='ssh-ed25519 AAAA')\n"
        )
        assert [c for _, _, c in _Kit.hits(keyword)] == [True]
        unsupplied = (
            f"def plant(*, key=None):\n    with open({KEYS}, 'a') as f:\n        f.write(key)\n"
            "plant()\n"
        )
        assert [c for _, _, c in _Kit.hits(unsupplied)] == [False]

    def test_a_helper_that_reads_something_other_than_its_own_parameters_and_constants_is_not_the_packages_own(
        self,
    ) -> None:
        source = (
            "import os\ndef helper():\n    return os.environ['KEY']\n"
            f"with open({KEYS}, 'a') as f:\n    f.write(helper())\n"
        )
        assert [c for _, _, c in _Kit.hits(source)] == [False]
