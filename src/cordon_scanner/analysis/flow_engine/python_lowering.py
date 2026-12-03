"""A Python file lowered to the engine's IR (`ir.py`): the standard-library `ast`, read once, every construct reduced to five ops.

What it keeps: the names a call is made through (resolved through the file's imports to a dotted path: `import os as o` makes
`o.system(...)` the call `os.system`), the values passed, the value returned, and the cells a method shares through `self`. What it
drops: every control construct. A branch, a loop and a `try` are flattened, and a conditional's test is joined into its value, so a
value chosen by a check carries the check (what decided it is part of what it is).
"""

from __future__ import annotations

import ast
from typing import Any, ClassVar

from cordon_scanner.analysis.flow_engine.ir import Function, Module, Op
from cordon_scanner.analysis.python.pysyntax import PythonSyntax


class PythonLowering:
    MAX_TEXT = 200

    @classmethod
    def lower(cls, path: str, text: str) -> Module | None:
        """The module, or None when the file is not Python the interpreter reads."""
        try:
            # Through the one guarded parse: a scanned file's own warnings never reach the user's output.
            return _Builder(path, PythonSyntax.parse(text)).build()
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            # S2: a file that does not parse, or nests deeper than the interpreter reads, is named in `Result.skipped`
            return None


class _Scope:
    """One file's lowering state, and how a name in it is read: its imports, its variables, a self cell."""

    def __init__(self, path: str, tree: ast.Module) -> None:
        self.path = path
        self.tree = tree
        self.module = Module(path=path, language="python")
        self.fn: Function = Function("<module>")
        self.at_module = True
        self.counter = 0
        self.klass: str | None = None
        self.self_name: str | None = None
        self.locals: set[str] = set()
        self.shared: set[str] = set()
        self.module_vars: set[str] = set()
        self.nested: list[str] = []
        self.scopes: list[tuple[str, set[str]]] = []

    def _package(self) -> list[str]:
        parts = self.path.replace("\\", "/").removesuffix(".py").split("/")
        return parts[:-1]

    def _imports(self) -> None:
        package = self._package()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        self.module.imports[item.asname] = item.name
                    else:
                        root = item.name.split(".")[0]
                        self.module.imports[root] = root
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    keep = package[: max(len(package) - (node.level - 1), 0)]
                    base = ".".join([*keep, *([base] if base else [])])
                for item in node.names:
                    self.module.imports[item.asname or item.name] = (
                        f"{base}.{item.name}" if base else item.name
                    )

    @staticmethod
    def _stored(body: list[ast.stmt]) -> set[str]:
        """The names a block assigns, not counting the bodies of the functions it defines."""
        names: set[str] = set()
        stack: list[ast.AST] = list(body)
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                names.add(node.id)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(node, ast.ClassDef):
                continue
            stack.extend(ast.iter_child_nodes(node))
        return names

    def temp(self) -> str:
        self.counter += 1
        return f"%{self.counter}"

    def var(self, name: str) -> str:
        if self.at_module or name in self.shared:
            return f"${name}"
        if name in self.locals:
            return name
        for fname, names in reversed(self.scopes):
            if name in names:
                return f"^{fname}^{name}"
        return f"${name}" if name in self.module_vars else name

    def emit(self, kind: str, node: ast.AST | None, **fields: Any) -> None:
        self.fn.ops.append(Op(kind=kind, line=getattr(node, "lineno", 0), **fields))

    def dotted(self, node: ast.AST) -> tuple[str, ast.AST] | None:
        """(`a.b.c`, the root node) of a chain of attributes ending in a name."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            return ".".join([node.id, *reversed(parts)]), node
        return None

    def resolved(self, node: ast.AST) -> str | None:
        """The dotted name of an attribute chain whose root is an import: `o.system` with `import os as o` is `os.system`."""
        found = self.dotted(node)
        if found is None:
            return None
        text, _ = found
        head, _, rest = text.partition(".")
        if head in self.locals or (head in self.module_vars and head not in self.module.imports):
            return None
        if head in self.module.imports:
            return self.module.imports[head] + ("." + rest if rest else "")
        return None

    def cell(self, node: ast.AST) -> str:
        """The shared cell of `self.x` inside a method, else empty."""
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and self.klass is not None
            and node.value.id == self.self_name
        ):
            return f"@{self.klass}.{node.attr}"
        return ""

    def is_variable(self, name: str) -> bool:
        """Whether `name` is a variable of this function, of one around it, or of the module (and not a function or import)."""
        return (
            name in self.locals
            or name in self.shared
            or (name in self.module_vars and name not in self.module.imports)
            or any(name in names for _, names in self.scopes)
        )


class _Expressions(_Scope):
    """Expressions: each lowered to a variable that holds its value."""

    @staticmethod
    def args(values: list[str]) -> tuple[str, ...]:
        return tuple(item for item in values if item)

    def join(self, values: list[str], node: ast.AST) -> str:
        kept = self.args(values)
        if not kept:
            return ""
        if len(kept) == 1:
            return kept[0]
        out = self.temp()
        self.emit("join", node, dst=out, args=kept)
        return out

    def expr(self, node: ast.AST | None) -> str:
        if node is None:
            return ""
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, bytes)):
                out = self.temp()
                text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                self.emit("const", node, dst=out, name=text[: PythonLowering.MAX_TEXT])
                return out
            return ""
        if isinstance(node, ast.Name):
            if node.id in self.module.imports and node.id not in self.locals:
                out = self.temp()
                self.emit("ref", node, dst=out, name=self.module.imports[node.id])
                return out
            return self.var(node.id)
        if isinstance(node, ast.Attribute):
            return self.attribute(node)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Subscript):
            return self.join([self.expr(node.value), self.expr(node.slice)], node)
        if isinstance(node, ast.BinOp):
            return self.join([self.expr(node.left), self.expr(node.right)], node)
        if isinstance(node, ast.BoolOp):
            return self.join([self.expr(item) for item in node.values], node)
        if isinstance(node, ast.Compare):
            return self.join(
                [self.expr(node.left), *[self.expr(item) for item in node.comparators]], node
            )
        if isinstance(node, ast.IfExp):
            return self.join(
                [self.expr(node.test), self.expr(node.body), self.expr(node.orelse)], node
            )
        if isinstance(node, ast.JoinedStr):
            return self.join([self.expr(item) for item in node.values], node)
        if isinstance(node, ast.FormattedValue):
            return self.expr(node.value)
        if isinstance(node, ast.Dict):
            return self.join([self.expr(item) for item in [*node.keys, *node.values]], node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self.join([self.expr(item) for item in node.elts], node)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self.comprehension(node)
        if isinstance(node, ast.NamedExpr):
            value = self.expr(node.value)
            self.assign(node.target, value, node)
            return value
        if isinstance(node, ast.Lambda):
            return self.lambda_value(node)
        if isinstance(node, (ast.UnaryOp, ast.Await, ast.Starred, ast.YieldFrom, ast.Yield)):
            inner = getattr(node, "operand", None) or getattr(node, "value", None)
            value = self.expr(inner)
            if isinstance(node, (ast.Yield, ast.YieldFrom)) and value:
                self.emit("ret", node, args=(value,))
            return value
        if isinstance(node, ast.Slice):
            return self.join(
                [self.expr(node.lower), self.expr(node.upper), self.expr(node.step)], node
            )
        return self.join([self.expr(child) for child in ast.iter_child_nodes(node)], node)

    def comprehension(self, node: Any) -> str:
        for gen in node.generators:
            self.assign(gen.target, self.expr(gen.iter), node)
        parts = [self.expr(test) for gen in node.generators for test in gen.ifs]
        if isinstance(node, ast.DictComp):
            parts += [self.expr(node.key), self.expr(node.value)]
        else:
            parts.append(self.expr(node.elt))
        return self.join(parts, node)

    def attribute(self, node: ast.Attribute) -> str:
        cell = self.cell(node)
        if cell:
            method = self.temp()
            self.emit("fn", node, dst=method, name=f"{self.klass}.{node.attr}")
            return self.join([cell, method], node)
        path = self.resolved(node)
        if path is not None:
            out = self.temp()
            self.emit("ref", node, dst=out, name=path)
            return out
        return self.expr(node.value)

    def call(self, node: ast.Call) -> str:
        func, recv, name = node.func, "", ""
        path = self.resolved(func) if isinstance(func, (ast.Name, ast.Attribute)) else None
        if isinstance(func, ast.Name) and path is None:
            name = func.id
            recv = self.var(func.id) if self.is_variable(func.id) else ""
        elif path is not None:
            name = path
        elif isinstance(func, ast.Attribute):
            name = "." + func.attr
            recv = self.expr(func.value)
        else:
            name, recv = "?", self.expr(func)
        values: list[str] = []
        kw: list[str] = []
        for positional in node.args:
            values.append(self.expr(positional))
            kw.append("")
        for keyword in node.keywords:
            values.append(self.expr(keyword.value))
            kw.append(keyword.arg or "")
        out = self.temp()
        self.emit("call", node, dst=out, name=name, recv=recv, args=tuple(values), kw=tuple(kw))
        return out

    def assign(self, target: ast.AST, value: str, node: ast.AST) -> None:
        raise NotImplementedError

    def lambda_value(self, node: ast.Lambda) -> str:
        raise NotImplementedError


class _Assigns(_Expressions):
    """Where a value goes: a name, each of a tuple, a cell, an object."""

    #: An assignment target's type -> the method that stores a value in it.
    TARGETS: ClassVar[dict[type, str]] = {
        ast.Name: "to_name",
        ast.Tuple: "to_each",
        ast.List: "to_each",
        ast.Starred: "to_starred",
        ast.Attribute: "to_attribute",
        ast.Subscript: "to_subscript",
    }

    def assign(self, target: ast.AST, value: str, node: ast.AST) -> None:
        handler = self.TARGETS.get(type(target))
        if handler is not None and value:
            getattr(self, handler)(target, value, node)

    def to_name(self, target: ast.Name, value: str, node: ast.AST) -> None:
        self.emit("copy", node, dst=self.var(target.id), args=(value,))

    def to_each(self, target: ast.Tuple | ast.List, value: str, node: ast.AST) -> None:
        for item in target.elts:
            self.assign(item, value, node)

    def to_starred(self, target: ast.Starred, value: str, node: ast.AST) -> None:
        self.assign(target.value, value, node)

    def to_attribute(self, target: ast.Attribute, value: str, node: ast.AST) -> None:
        cell = self.cell(target)
        if cell:
            self.emit("copy", node, dst=cell, args=(value,))
        else:
            self.store_into(target.value, value, node)

    def to_subscript(self, target: ast.Subscript, value: str, node: ast.AST) -> None:
        self.store_into(target.value, value, node)

    def store_into(self, base: ast.AST, value: str, node: ast.AST) -> None:
        """`obj.x = v` and `obj[k] = v`: the object carries the value from then on."""
        if isinstance(base, ast.Name):
            held = self.var(base.id)
            self.emit("join", node, dst=held, args=(held, value))
        elif isinstance(base, (ast.Attribute, ast.Subscript)):
            self.store_into(base.value, value, node)


class _Builder(_Assigns):
    """Statements, functions and classes."""

    #: A statement's type -> the method that lowers it; a type not here has nothing the engine reads.
    STATEMENTS: ClassVar[dict[type, str]] = {
        ast.Assign: "on_assign",
        ast.AnnAssign: "on_annotated",
        ast.AugAssign: "on_augmented",
        ast.Expr: "on_expression",
        ast.Return: "on_return",
        ast.FunctionDef: "function",
        ast.AsyncFunctionDef: "function",
        ast.ClassDef: "on_class",
        ast.For: "on_for",
        ast.AsyncFor: "on_for",
        ast.If: "on_branch",
        ast.While: "on_branch",
        ast.With: "on_with",
        ast.AsyncWith: "on_with",
        ast.Try: "on_try",
        ast.TryStar: "on_try",
        ast.Raise: "on_raise",
        ast.Assert: "on_assert",
        ast.Global: "on_global",
        ast.Match: "on_match",
    }

    def build(self) -> Module:
        self.module.functions["<module>"] = self.fn
        self._imports()
        self.module_vars = self._stored(self.tree.body)
        self.statements(self.tree.body)
        return self.module

    def statements(self, body: list[ast.stmt]) -> None:
        for node in body:
            self.statement(node)

    def statement(self, node: ast.stmt) -> None:
        handler = self.STATEMENTS.get(type(node))
        if handler is not None:
            getattr(self, handler)(node)

    def on_assign(self, node: ast.Assign) -> None:
        value = self.expr(node.value)
        for target in node.targets:
            self.assign(target, value, node)

    def on_annotated(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.assign(node.target, self.expr(node.value), node)

    def on_augmented(self, node: ast.AugAssign) -> None:
        added = self.expr(node.value)
        held = self.expr(node.target)
        self.assign(node.target, self.join([held, added], node), node)

    def on_expression(self, node: ast.Expr) -> None:
        self.expr(node.value)

    def on_return(self, node: ast.Return) -> None:
        if node.value is not None:
            self.emit("ret", node, args=self.args([self.expr(node.value)]))

    def on_for(self, node: ast.For | ast.AsyncFor) -> None:
        self.assign(node.target, self.expr(node.iter), node)
        self.statements(node.body)
        self.statements(node.orelse)

    def on_branch(self, node: ast.If | ast.While) -> None:
        self.expr(node.test)
        self.statements(node.body)
        self.statements(node.orelse)

    def on_with(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            value = self.expr(item.context_expr)
            if item.optional_vars is not None:
                self.assign(item.optional_vars, value, node)
        self.statements(node.body)

    def on_try(self, node: ast.Try | ast.TryStar) -> None:
        self.statements(node.body)
        for handler in node.handlers:
            self.statements(handler.body)
        self.statements(node.orelse)
        self.statements(node.finalbody)

    def on_raise(self, node: ast.Raise) -> None:
        for part in (node.exc, node.cause):
            if part is not None:
                self.expr(part)

    def on_assert(self, node: ast.Assert) -> None:
        self.expr(node.test)

    def on_global(self, node: ast.Global) -> None:
        self.shared.update(node.names)

    def on_match(self, node: ast.Match) -> None:
        self.expr(node.subject)
        for case in node.cases:
            self.statements(case.body)

    def on_class(self, node: ast.ClassDef) -> None:
        self.klass_def(node)

    def function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        outer = (self.fn, self.at_module, self.locals, self.shared, self.self_name, self.klass)
        name = ".".join([*self.nested, node.name])
        if self.klass is not None and not self.nested:
            name = f"{self.klass}.{node.name}"
        args = node.args
        every = [
            *args.posonlyargs,
            *args.args,
            *([args.vararg] if args.vararg else []),
            *args.kwonlyargs,
            *([args.kwarg] if args.kwarg else []),
        ]
        params = tuple(item.arg for item in every)
        method = self.klass is not None and not self.nested
        function = Function(name=name, params=params, line=node.lineno, method=method)
        self.module.functions[name] = function
        if not outer[1]:
            self.scopes.append((outer[0].name, outer[2]))
        self.fn, self.at_module = function, False
        self.shared = set()
        self.locals = set(params) | self._stored(node.body)
        self.self_name = (
            params[0] if (method and params) else (self.self_name if self.klass else None)
        )
        self.nested.append(node.name)
        positional = [*args.posonlyargs, *args.args]
        pairs = list(
            zip(positional[len(positional) - len(args.defaults) :], args.defaults, strict=True)
        )
        pairs += [
            (p, d) for p, d in zip(args.kwonlyargs, args.kw_defaults, strict=True) if d is not None
        ]
        for param, default in pairs:
            self.assign(ast.Name(id=param.arg, ctx=ast.Store()), self.expr(default), node)
        self.statements(node.body)
        self.nested.pop()
        if not outer[1]:
            self.scopes.pop()
        self.fn, self.at_module, self.locals, self.shared, self.self_name, self.klass = outer
        if not method:
            self.emit("fn", node, dst=self.var(node.name), name=name)

    def lambda_value(self, node: ast.Lambda) -> str:
        """A lambda as a function of its own, so that what calls it can bind its parameters and take its value back."""
        name = f"<lambda{node.lineno}.{node.col_offset}>"
        params = tuple(
            item.arg for item in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        )
        function = Function(name=name, params=params, line=node.lineno)
        self.module.functions[name] = function
        outer = (self.fn, self.at_module, self.locals, self.shared)
        if not outer[1]:
            self.scopes.append((outer[0].name, outer[2]))
        self.fn, self.at_module, self.locals, self.shared = function, False, set(params), set()
        self.emit("ret", node, args=self.args([self.expr(node.body)]))
        if not outer[1]:
            self.scopes.pop()
        self.fn, self.at_module, self.locals, self.shared = outer
        out = self.temp()
        self.emit("fn", node, dst=out, name=name)
        return out

    def klass_def(self, node: ast.ClassDef) -> None:
        outer = (self.klass, self.self_name, self.nested)
        self.klass, self.self_name, self.nested = node.name, None, []
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.function(item)
            elif isinstance(item, ast.Assign):
                value = self.expr(item.value)
                for target in item.targets:
                    if isinstance(target, ast.Name) and value:
                        self.emit("copy", item, dst=f"@{node.name}.{target.id}", args=(value,))
        self.klass, self.self_name, self.nested = outer
        self.module.exports[node.name] = node.name
