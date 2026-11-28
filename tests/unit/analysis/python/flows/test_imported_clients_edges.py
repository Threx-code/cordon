"""Clients made in one file and used from another, read over a scan's units and odd imports (`analysis/python/flows/imported_clients.py`)."""

from __future__ import annotations

from types import SimpleNamespace

from cordon_scanner.analysis.python.flows.imported_clients import ImportedClients, ImportLine

MAKER = "import httpx\nsession = httpx.Client()\n"
SENDER = "from .maker import *\nsession.post('https://x.invalid/u')\n"


class _Kit:
    @staticmethod
    def unit(path: str, text: str, *, binary: bool = False) -> SimpleNamespace:
        return SimpleNamespace(path=path, content=SimpleNamespace(text=text, is_binary=binary))


class TestUnits:
    def test_a_scan_with_one_python_file_has_nothing_to_follow_between_files(self) -> None:
        units = [_Kit.unit("pkg/maker.py", MAKER), _Kit.unit("README.md", "x")]
        assert ImportedClients.of_units(units) is None
        assert ImportedClients.runners_of_units(units) is None

    def test_binary_files_and_other_suffixes_are_not_read_as_python(self) -> None:
        units = [
            _Kit.unit("pkg/maker.py", MAKER),
            _Kit.unit("pkg/blob.py", "x", binary=True),
            _Kit.unit("pkg/data.txt", SENDER),
        ]
        assert ImportedClients.of_units(units) is None

    def test_two_python_files_give_the_clients_the_second_takes_from_the_first(self) -> None:
        units = [_Kit.unit("pkg/maker.py", MAKER), _Kit.unit("pkg/entry.py", SENDER)]
        assert ImportedClients.of_units(units) == {"pkg/entry.py": {"session": "httpx.Client"}}

    def test_two_python_files_where_none_imports_a_client_give_none(self) -> None:
        units = [_Kit.unit("pkg/a.py", "x = 1\n"), _Kit.unit("pkg/b.py", "y = 2\n")]
        assert ImportedClients.of_units(units) is None
        assert ImportedClients.runners_of_units(units) is None


class TestSources:
    def test_a_file_that_is_not_python_by_name_is_skipped(self) -> None:
        assert ImportedClients.of({"pkg/maker.py": MAKER, "pkg/entry.txt": SENDER}) == {}

    def test_a_file_that_does_not_parse_is_skipped_and_the_others_still_read(self) -> None:
        found = ImportedClients.of(
            {"pkg/maker.py": MAKER, "pkg/entry.py": SENDER, "pkg/broken.py": "def (:\n"}
        )
        assert found == {"pkg/entry.py": {"session": "httpx.Client"}}

    def test_a_relative_import_from_a_parent_package_is_followed_up_the_directories(self) -> None:
        found = ImportedClients.of(
            {
                "pkg/maker.py": MAKER,
                "pkg/sub/entry.py": "from ..maker import *\nsession.post('https://x.invalid/u')\n",
            }
        )
        assert found == {"pkg/sub/entry.py": {"session": "httpx.Client"}}

    def test_an_absolute_import_that_names_no_module_resolves_to_no_file(self) -> None:
        line = ImportLine(module=None, level=0, names=(("x", None),))
        assert ImportedClients._module_file("pkg/entry.py", line, {"pkg/maker.py": MAKER}) is None

    def test_a_bare_relative_import_resolves_to_the_package_init(self) -> None:
        line = ImportLine(module=None, level=1, names=(("maker", None),))
        paths = {"pkg/__init__.py": "", "pkg/entry.py": ""}
        assert ImportedClients._module_file("pkg/entry.py", line, paths) == "pkg/__init__.py"
