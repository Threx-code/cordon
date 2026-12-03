"""The files of one project, lowered, and how a name in one file finds a function in another.

A Python call `pkg.mod.f(...)` finds the file whose dotted name is `pkg.mod` (a suffix of the dotted path of the file also names it,
when it names one file only: a project kept under `src/`). A JavaScript call of an imported name is `rel:<path>:<name>`: the path
is read from the importing file's folder, with or without its extension or as a folder's `index`, and the name is what that file
exports (or, for a file that exports nothing by that name, the function of that name in it).
"""

from __future__ import annotations

import posixpath
from collections.abc import Mapping
from dataclasses import dataclass, field

from cordon_scanner.analysis.flow_engine.ir import Function, Module
from cordon_scanner.analysis.flow_engine.js_lowering import JsLowering
from cordon_scanner.analysis.flow_engine.python_lowering import PythonLowering


@dataclass(slots=True)
class Project:
    modules: dict[str, Module] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    dotted: dict[str, str] = field(default_factory=dict)

    PYTHON = (".py",)
    JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
    TRY = ("", ".js", ".mjs", ".cjs", ".ts", ".tsx", "/index.js", "/index.ts")

    @classmethod
    def of(cls, files: Mapping[str, str]) -> Project:
        """Lower every file that is Python or JavaScript; a code file that does not parse is named in `skipped`; any other file is not code and is passed over."""
        project = cls()
        for path in sorted(files):
            norm = path.replace("\\", "/")
            module = None
            if norm.endswith(cls.PYTHON):
                module = PythonLowering.lower(norm, files[path])
            elif norm.endswith(cls.JS):
                module = JsLowering.lower(norm, files[path])
            if module is not None:
                project.modules[norm] = module
            elif norm.endswith(cls.PYTHON + cls.JS):
                project.skipped.append(norm)
        project.index()
        return project

    def index(self) -> None:
        names: dict[str, list[str]] = {}
        for path, module in self.modules.items():
            if module.language != "python":
                continue
            parts = path.removesuffix(".py").split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            for start in range(len(parts)):
                names.setdefault(".".join(parts[start:]), []).append(path)
        self.dotted = {name: found[0] for name, found in names.items() if len(set(found)) == 1}

    def js_file(self, caller: str, spec: str) -> str | None:
        base = posixpath.normpath(posixpath.join(posixpath.dirname(caller), spec))
        return next((base + ext for ext in self.TRY if base + ext in self.modules), None)

    def function_in(self, path: str, name: str) -> Function | None:
        module = self.modules.get(path)
        if module is None:
            return None
        local = module.exports.get(name, name)
        found = module.functions.get(local)
        if found is not None:
            return found
        for ctor in (f"{local}.__init__", f"{local}.constructor"):
            if ctor in module.functions:
                return module.functions[ctor]
        return None

    def resolve(self, caller: str, fname: str, name: str) -> list[tuple[str, Function]]:
        """The functions of the project a call of `name` made in `caller`'s function `fname` may reach."""
        module = self.modules[caller]
        if name.startswith("rel:"):
            _, spec, target = name.split(":", 2)
            path = self.js_file(caller, spec)
            found = self.function_in(path, target.split(".")[0]) if path and target else None
            return [(path, found)] if path and found is not None else []
        if name.startswith("."):
            attr = "." + name[1:]
            return [
                (path, function)
                for path, other in sorted(self.modules.items())
                for qualified, function in other.functions.items()
                if (qualified.endswith(attr) and function.method)
                or (other.language == "javascript" and qualified in (attr[1:], attr))
                or (other.language == "javascript" and qualified.endswith(attr))
            ]
        found_here = self.local(module, fname, name)
        if found_here is not None:
            return [(caller, found_here)]
        head, _, last = name.rpartition(".")
        if head in self.dotted:
            found = self.function_in(self.dotted[head], last)
            if found is not None:
                return [(self.dotted[head], found)]
        return []

    def local(self, module: Module, fname: str, name: str) -> Function | None:
        for candidate in (f"{fname}.{name}", name, f"{name}.__init__", f"{name}.constructor"):
            if candidate in module.functions and "." not in name:
                return module.functions[candidate]
        return None
