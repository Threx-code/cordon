"""A JavaScript or TypeScript file lowered to the engine's IR (`ir.py`), through Cordon's own front end.

The same reduction as `python_lowering.py`: a call by its resolved dotted name (`const cp = require('child_process')` and
`import { exec } from 'child_process'` both make `cp.exec(...)` / `exec(...)` the call `child_process.exec`), the values passed, the
value returned, a class's `this.x` cells, a closure's captured variables by name (`^function^name`); control flow flattened and a
conditional's test joined into its value. What another file sees is what the module exports (`module.exports`, `exports.x`,
`export`); what it imports from a file of the project is `rel:<path>:<name>`.
"""

from __future__ import annotations

import bisect
from typing import Any

from cordon_scanner.analysis.flow_engine.ir import Function, Module, Op
from cordon_scanner.analysis.javascript.front.parser import Parser
from cordon_scanner.analysis.javascript.front.syntax import Node, Syntax


class JsLowering:
    MAX_TEXT = 200

    @classmethod
    def lower(cls, path: str, text: str) -> Module | None:
        """The module, or None when the front end gives no program (it recovers from errors, so a file almost always does)."""
        typescript = path.endswith((".ts", ".tsx", ".mts", ".cts"))
        try:
            program = Parser(text, typescript=typescript, jsx=not typescript).program()
            return _Builder(path, text, program).build()
        except (RecursionError, ValueError, MemoryError):
            # S2: a file nested deeper than the interpreter reads is named in `Result.skipped`, not dropped unseen
            return None


class _Scope:
    """The state of one file's lowering, and how a name in it is read: its imports, its variables, a chain of members."""

    FUNCTIONS = frozenset({"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"})
    STATEMENTS = frozenset({"BlockStatement", "SwitchCase", "CatchClause", "ClassBody", "Program"})

    def __init__(self, path: str, text: str, program: Node) -> None:
        self.path, self.text, self.program = path, text, program
        self.starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
        self.module = Module(path=path, language="javascript")
        self.fn = Function("<module>")
        self.at_module = True
        self.counter = 0
        self.locals: set[str] = set()
        self.module_vars: set[str] = set()
        self.klass: str | None = None
        self.scopes: list[tuple[str, set[str]]] = []

    # ------------------------------------------------------------------ names and imports

    def line(self, node: Node | None) -> int:
        return bisect.bisect_right(self.starts, node.start) if node is not None else 0

    def temp(self) -> str:
        self.counter += 1
        return f"%{self.counter}"

    def emit(self, kind: str, node: Node | None, **fields: Any) -> None:
        self.fn.ops.append(Op(kind=kind, line=self.line(node), **fields))

    @classmethod
    def declared(cls, root: Node) -> set[str]:
        """The names a body declares or receives as parameters, not counting the bodies of the functions inside it."""
        names: set[str] = set()
        stack: list[Node] = [root]
        while stack:
            node = stack.pop()
            if node.type == "VariableDeclarator":
                names.update(cls.pattern_names(node["id"]))
            elif (
                node.type in ("FunctionDeclaration", "ClassDeclaration")
                and node is not root
                and node["id"] is not None
            ):
                names.add(node["id"]["name"])
            if node.type in cls.FUNCTIONS and node is not root:
                continue
            stack.extend(Syntax.children(node))
        return names

    @classmethod
    def pattern_names(cls, node: Node | None) -> list[str]:
        if node is None:
            return []
        if node.type == "Identifier":
            return [node["name"]]
        if node.type == "AssignmentPattern":
            return cls.pattern_names(node["left"])
        if node.type in ("RestElement", "SpreadElement"):
            return cls.pattern_names(node["argument"])
        if node.type == "Property":
            return cls.pattern_names(node["value"])
        found: list[str] = []
        for child in Syntax.children(node):
            found += cls.pattern_names(child)
        return found

    @staticmethod
    def target(spec: str) -> str:
        spec = spec.removeprefix("node:")
        return f"rel:{spec}:" if spec.startswith(".") else spec

    @staticmethod
    def join_path(base: str, rest: str) -> str:
        if not rest:
            return base
        return base + rest if base.endswith(":") else f"{base}.{rest}"

    def required(self, node: Node | None) -> str | None:
        """The module a `require('x')` call names, as an import target."""
        if node is None or node.type != "CallExpression":
            return None
        callee, arguments = node["callee"], node["arguments"] or []
        if (
            callee is not None
            and callee.type == "Identifier"
            and callee["name"] == "require"
            and arguments
        ):
            first = arguments[0]
            if first.type == "Literal" and first["kind"] == "string":
                return self.target(first["value"])
        return None

    def collect_import(self, node: Node) -> None:
        if node.type == "ImportDeclaration":
            base = self.target(str(node["source"]["value"]))
            for item in node["specifiers"] or []:
                local = item["local"]["name"]
                if item.type == "ImportSpecifier":
                    self.module.imports[local] = self.join_path(base, item["imported"]["name"])
                elif item.type == "ImportDefaultSpecifier":
                    self.module.imports[local] = (
                        self.join_path(base, "default") if base.startswith("rel:") else base
                    )
                else:
                    self.module.imports[local] = base
        elif node.type == "VariableDeclarator":
            required = self.required(node["init"])
            if required is None:
                return
            base, target = required, node["id"]
            if target.type == "Identifier":
                self.module.imports[target["name"]] = base
            elif target.type == "ObjectPattern":
                for prop in target["properties"] or []:
                    key, value = prop["key"], prop["value"]
                    if prop.type == "Property" and key.type == "Identifier":
                        for name in self.pattern_names(value):
                            self.module.imports[name] = self.join_path(base, key["name"])

    def var(self, name: str) -> str:
        if self.at_module:
            return f"${name}"
        if name in self.locals:
            return name
        for fname, names in reversed(self.scopes):
            if name in names:
                return f"^{fname}^{name}"
        return f"${name}" if name in self.module_vars else name

    def chain(self, node: Node) -> tuple[str, str] | None:
        """(`a.b.c`, root name) of a chain of plain member reads that ends in a name, or in `require('x')` (root is `require`)."""
        parts: list[str] = []
        while node.type == "MemberExpression" and not node["computed"]:
            parts.append(node["property"]["name"])
            node = node["object"]
        rest = ".".join(reversed(parts))
        if node.type == "Identifier":
            return (node["name"] + ("." + rest if rest else ""), node["name"])
        base = self.required(node)
        if base is not None:
            return (self.join_path(base, rest), "require")
        return None

    def resolved(self, node: Node) -> str | None:
        found = self.chain(node)
        if found is None:
            return None
        text, root = found
        if root == "require":
            return text
        head, _, rest = text.partition(".")
        if head in self.locals or (head in self.module_vars and head not in self.module.imports):
            return None
        if head in self.module.imports:
            return self.join_path(self.module.imports[head], rest)
        return (
            text
            if head in ("process", "Buffer", "Intl", "navigator", "Atomics") or not self.known(head)
            else None
        )

    def is_local(self, name: str) -> bool:
        """A parameter or variable of this function or of one around it (not of the module, where an import is declared)."""
        return name in self.locals or any(name in names for _, names in self.scopes)

    def known(self, head: str) -> bool:
        return (
            head in self.locals
            or head in self.module_vars
            or any(head in names for _, names in self.scopes)
        )


class _Builder(_Scope):
    """The statements, functions, classes, exports and expressions of the file, lowered to ops."""

    def build(self) -> Module:
        self.module.functions["<module>"] = self.fn
        self.module_vars = self.declared(self.program)
        for node in Syntax.walk(self.program):
            self.collect_import(node)
        self.statements(self.program["body"] or [])
        return self.module

    # ------------------------------------------------------------------ statements

    def statements(self, nodes: list[Node]) -> None:
        for node in nodes:
            self.statement(node)

    def statement(self, node: Node | None) -> None:
        if node is None:
            return
        kind = node.type
        if kind == "VariableDeclaration":
            for item in node["declarations"] or []:
                self.declarator(item)
        elif kind == "FunctionDeclaration":
            declared = node["id"]["name"] if node["id"] else ""
            qualified = self.function(node, declared)
            if declared:
                self.emit("fn", node, dst=self.var(declared), name=qualified)
        elif kind == "ClassDeclaration":
            self.klass_def(node)
        elif kind == "ExpressionStatement":
            self.expr(node["expression"])
        elif kind == "ReturnStatement":
            if node["argument"] is not None:
                self.emit("ret", node, args=self.args([self.expr(node["argument"])]))
        elif kind in ("ExportNamedDeclaration", "ExportDefaultDeclaration"):
            self.export(node)
        elif kind in (
            "ImportDeclaration",
            "EmptyStatement",
            "DebuggerStatement",
            "BreakStatement",
            "ContinueStatement",
        ):
            return
        elif kind in self.STATEMENTS:
            self.statements(list(Syntax.children(node)))
        else:
            self.generic_statement(node)

    def generic_statement(self, node: Node) -> None:
        """An `if`, a loop, a `try`, a `switch`, a `throw`: what is in it is read, in order, and nothing is decided."""
        if node.type in ("ForOfStatement", "ForInStatement") and node["left"] is not None:
            left = node["left"]
            value = self.expr(node["right"])
            for name in self.pattern_names(
                left.fields.get("declarations", [None])[0]["id"]
                if left.type == "VariableDeclaration"
                else left
            ):
                if value:
                    self.emit("copy", node, dst=self.var(name), args=(value,))
            self.statement(node["body"])
            return
        for child in Syntax.children(node):
            if child.type.endswith(("Statement", "Declaration")) or child.type in self.STATEMENTS:
                self.statement(child)
            else:
                self.expr(child)

    def declarator(self, node: Node) -> None:
        target, init = node["id"], node["init"]
        if init is None:
            return
        if init.type in self.FUNCTIONS and target.type == "Identifier":
            qualified = self.function(init, target["name"])
            self.emit("fn", init, dst=self.var(target["name"]), name=qualified)
            return
        if self.required(init) is not None:
            return
        value = self.expr(init)
        self.bind(target, value, node)

    def bind(self, target: Node | None, value: str, node: Node) -> None:
        if target is None:
            return
        if target.type == "MemberExpression":
            if value:
                self.store(target, value, node)
            return
        value = self.join([value, *[self.expr(d["right"]) for d in self.defaults(target)]], node)
        for name in self.pattern_names(target):
            self.emit("copy", node, dst=self.var(name), args=(value,))

    @staticmethod
    def defaults(pattern: Node) -> list[Node]:
        """The `= default` parts inside a destructuring pattern: what a missing field becomes is a value it may hold."""
        return [
            n
            for n in Syntax.walk(pattern)
            if n.type == "AssignmentPattern" and n["right"] is not None
        ]

    def store(self, target: Node, value: str, node: Node) -> None:
        cell = self.cell(target)
        if cell:
            self.emit("copy", node, dst=cell, args=(value,))
            return
        base = target["object"]
        while base.type == "MemberExpression":
            base = base["object"]
        if base.type == "Identifier":
            held = self.var(base["name"])
            self.emit("join", node, dst=held, args=(held, value))

    def cell(self, node: Node | None) -> str:
        if (
            node is not None
            and node.type == "MemberExpression"
            and self.klass is not None
            and node["object"] is not None
            and node["object"].type == "ThisExpression"
            and not node["computed"]
        ):
            return f"@{self.klass}.{node['property']['name']}"
        return ""

    # ------------------------------------------------------------------ functions, classes, exports

    def function(self, node: Node, name: str, *, member: bool = False) -> str:
        name = name or f"<anon{self.line(node)}.{self.counter}>"
        self.counter += 1
        qualified = f"{self.klass}.{name}" if self.klass and member else name
        if qualified in self.module.functions:
            qualified = f"{qualified}~{self.counter}"
        params: list[str] = []
        pre: list[tuple[str, int]] = []
        for item in node["params"] or []:
            names = self.pattern_names(item)
            params.append(names[0] if item.type == "Identifier" else f"%param{len(params)}")
            if item.type != "Identifier":
                pre += [(n, len(params) - 1) for n in names]
        function = Function(name=qualified, params=tuple(params), line=self.line(node))
        self.module.functions[qualified] = function
        outer = (self.fn, self.at_module, self.locals)
        if not self.at_module:
            self.scopes.append((outer[0].name, outer[2]))
        self.fn, self.at_module = function, False
        body = node["body"]
        self.locals = (
            set(params) | {n for n, _ in pre} | (self.declared(body) if body is not None else set())
        )
        for n, at in pre:
            self.emit("copy", node, dst=n, args=(params[at],))
        for item in node["params"] or []:
            if item.type == "AssignmentPattern" and item["right"] is not None:
                value = self.expr(item["right"])
                for n in self.pattern_names(item["left"]):
                    if value:
                        self.emit("copy", node, dst=n, args=(value,))
        if body is not None and body.type != "BlockStatement":
            self.emit("ret", body, args=self.args([self.expr(body)]))
        else:  # a block, or no body at all (an overload or an ambient declaration)
            self.statements((body["body"] if body is not None else None) or [])
        self.fn, self.at_module, self.locals = outer
        if outer[1] is False:
            self.scopes.pop()
        return qualified

    def klass_def(self, node: Node) -> None:
        name = node["id"]["name"] if node["id"] is not None else f"<class{self.line(node)}>"
        outer = self.klass
        self.klass = name
        body = node["body"]
        members = body if isinstance(body, list) else (body["body"] if body is not None else [])
        for member in members or []:
            if member.type == "MethodDefinition" and member["value"] is not None:
                key = member["key"]
                self.function(
                    member["value"],
                    key["name"] if key is not None and key.type == "Identifier" else "",
                    member=True,
                )
        self.klass = outer
        self.module.exports[name] = name

    def export(self, node: Node) -> None:
        declaration = node["declaration"]
        default = node.type == "ExportDefaultDeclaration"
        if declaration is None:
            for item in node["specifiers"] or []:
                local, exported = item["local"], item["exported"]
                self.module.exports[exported["name"]] = local["name"]
            return
        if declaration.type == "VariableDeclaration":
            self.statement(declaration)
            for item in declaration["declarations"] or []:
                for name in self.pattern_names(item["id"]):
                    self.module.exports[name] = name
        elif declaration.type in ("FunctionDeclaration", "ClassDeclaration"):
            self.statement(declaration)
            name = declaration["id"]["name"] if declaration["id"] is not None else ""
            if name:
                self.module.exports["default" if default else name] = name
        elif default and declaration.type == "Identifier":
            self.module.exports["default"] = declaration["name"]
        elif default and declaration.type in self.FUNCTIONS:
            self.module.exports["default"] = self.function(declaration, "")
        else:
            self.expr(declaration)

    def export_assignment(self, left: Node, right: Node) -> bool:
        """`module.exports = ...`, `module.exports.x = ...`, `exports.x = ...`: what the file offers other files."""
        found = self.chain(left)
        if found is None:
            return False
        text, _ = found
        if text == "module.exports":
            if right.type == "ObjectExpression":
                for prop in right["properties"] or []:
                    key, value = prop["key"], prop["value"]
                    if prop.type != "Property" or key is None:
                        continue
                    exported = key["name"] if key.type == "Identifier" else str(key["value"])
                    self.module.exports[exported] = self.exported_name(value, exported)
            else:
                self.module.exports["default"] = self.exported_name(right, "default")
            return True
        for head in ("module.exports.", "exports."):
            if text.startswith(head) and "." not in text[len(head) :]:
                self.module.exports[text[len(head) :]] = self.exported_name(
                    right, text[len(head) :]
                )
                return True
        return False

    def exported_name(self, value: Node, fallback: str) -> str:
        if value.type == "Identifier":
            return str(value["name"])
        if value.type in self.FUNCTIONS:
            return self.function(value, fallback if fallback != "default" else "")
        return fallback

    # ------------------------------------------------------------------ expressions

    @staticmethod
    def args(values: list[str]) -> tuple[str, ...]:
        return tuple(item for item in values if item)

    def join(self, values: list[str], node: Node) -> str:
        kept = self.args(values)
        if not kept:
            return ""
        if len(kept) == 1:
            return kept[0]
        out = self.temp()
        self.emit("join", node, dst=out, args=kept)
        return out

    def expr(self, node: Node | None) -> str:
        if node is None:
            return ""
        kind = node.type
        if kind == "Literal":
            if node["kind"] == "string":
                out = self.temp()
                self.emit("const", node, dst=out, name=str(node["value"])[: JsLowering.MAX_TEXT])
                return out
            return ""
        if kind == "Identifier":
            name = node["name"]
            if name in self.module.imports and not self.is_local(name):
                out = self.temp()
                self.emit("ref", node, dst=out, name=self.module.imports[name])
                return out
            if not self.known(name) and name in ("process", "Buffer"):
                return ""
            return self.var(name)
        if kind == "MemberExpression":
            return self.member(node)
        if kind in ("CallExpression", "NewExpression"):
            return self.call(node)
        if kind == "AssignmentExpression":
            return self.assignment(node)
        if kind == "TemplateLiteral":
            parts = [self.expr(item) for item in node["expressions"] or []]
            for quasi in node["quasis"] or []:
                if quasi["cooked"]:
                    out = self.temp()
                    self.emit(
                        "const", node, dst=out, name=str(quasi["cooked"])[: JsLowering.MAX_TEXT]
                    )
                    parts.append(out)
            return self.join(parts, node)
        if kind in self.FUNCTIONS:
            out = self.temp()
            self.emit("fn", node, dst=out, name=self.function(node, ""))
            return out
        if kind == "ObjectExpression":
            return self.object_literal(node)
        if kind == "ThisExpression":
            return ""
        parts = [
            self.expr(child) for child in Syntax.children(node) if child.type not in self.STATEMENTS
        ]
        return self.join(parts, node)

    def object_literal(self, node: Node) -> str:
        parts: list[str] = []
        for prop in node["properties"] or []:
            if prop.type == "Property":
                value = prop["value"]
                key = prop["key"]
                if value is not None and value.type in self.FUNCTIONS:
                    name = key["name"] if key is not None and key.type == "Identifier" else ""
                    self.function(value, name)
                    continue
                if prop["computed"]:
                    parts.append(self.expr(key))
                parts.append(self.expr(value))
            else:
                parts.append(self.expr(prop))
        return self.join(parts, node)

    def member(self, node: Node) -> str:
        cell = self.cell(node)
        if cell:
            method = self.temp()
            self.emit("fn", node, dst=method, name=f"{self.klass}.{node['property']['name']}")
            return self.join([cell, method], node)
        path = self.resolved(node)
        if path is not None:
            out = self.temp()
            self.emit("ref", node, dst=out, name=path)
            return out
        parts = [self.expr(node["object"])]
        if node["computed"]:
            parts.append(self.expr(node["property"]))
        return self.join(parts, node)

    def assignment(self, node: Node) -> str:
        left, right = node["left"], node["right"]
        if (
            node["operator"] == "="
            and left is not None
            and right is not None
            and self.export_assignment(left, right)
        ):
            return ""
        value = self.expr(right)
        if node["operator"] != "=":
            value = self.join([self.expr(left), value], node)
        if left is not None and left.type in (
            "ObjectPattern",
            "ArrayPattern",
            "Identifier",
            "MemberExpression",
        ):
            self.bind(left, value, node)
        return value

    def call(self, node: Node) -> str:
        callee = Syntax.callee(node)
        name, recv = "", ""
        arguments = node["arguments"] or []
        base = self.required(node)
        if base is not None:
            return ""
        path = (
            self.resolved(callee)
            if callee is not None and callee.type in ("Identifier", "MemberExpression")
            else None
        )
        if callee is not None and callee.type == "Identifier" and path is None:
            name = callee["name"]
            recv = self.var(name) if self.known(name) and name not in self.module.imports else ""
        elif path is not None:
            name = path
        elif callee is not None and callee.type == "MemberExpression":
            prop = callee["property"]
            name = "." + (
                prop["name"] if prop.type == "Identifier" and not callee["computed"] else "?"
            )
            recv = self.expr(callee["object"])
            if callee["computed"]:
                recv = self.join([recv, self.expr(prop)], node)
        else:
            name, recv = "?", self.expr(callee)
        if (
            callee is not None
            and callee.type == "Identifier"
            and callee["name"] == "require"
            and arguments
            and arguments[0].type != "Literal"
        ):
            name = "require_dynamic"
        values = [self.expr(item) for item in arguments]
        out = self.temp()
        self.emit(
            "call", node, dst=out, name=name, recv=recv, args=tuple(values), kw=("",) * len(values)
        )
        return out
