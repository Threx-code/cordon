"""The semantic engine: values carry where they came from, and a call that does something with one is an effect.

Abstract values are sets of `Origin`s (the kind of source and where it was read). The engine runs the IR of every file of a project
to a fixpoint: each variable holds the union of what any assignment may give it, a call binds its arguments to the parameters of the
project function it reaches (in this file or another) and takes that function's returned value back, and an unknown call's result
carries what went into it. Whatever reaches a sink with an effect (`FlowVocabulary`) is a `Flow`: which source, what effect, where
each is. It is over-approximate on purpose, like `PythonValueFlow` and `JsFlow` it is to replace: a value that may be carried is
carried, and the facts are not findings.

Bounds: a variable holds at most `MAX_ORIGINS` origins and the fixpoint stops after `MAX_ROUNDS` rounds; `Result.converged` says
whether it stopped by itself.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from cordon_scanner.analysis.flow_engine.ir import Function, Op
from cordon_scanner.analysis.flow_engine.project import Project
from cordon_scanner.analysis.flow_engine.vocabulary import FlowVocabulary
from cordon_scanner.foundation.capabilities import Capability


@dataclass(frozen=True, slots=True, order=True)
class Origin:
    """Where a value came from. A `fn` origin is a function used as a value: `ref` names it in `path`."""

    kind: str
    path: str
    line: int
    ref: str = ""


@dataclass(frozen=True, slots=True)
class Flow:
    """A value of `source` kind, read at `source_at`, reaches a call at `sink_at` whose effect is `effect`."""

    source: str
    source_capability: Capability | None
    source_at: tuple[str, int]
    effect: Capability
    sink_at: tuple[str, int]
    sink: str


@dataclass(frozen=True, slots=True)
class Result:
    flows: tuple[Flow, ...]
    skipped: tuple[str, ...]
    converged: bool
    rounds: int


class FlowEngine:
    MAX_ORIGINS: ClassVar[int] = 64
    MAX_ROUNDS: ClassVar[int] = 40
    EMPTY: ClassVar[frozenset[Origin]] = frozenset()

    @classmethod
    def analyse(cls, files: Mapping[str, str]) -> Result:
        return _Run(Project.of(files)).run()


class _Run:
    def __init__(self, project: Project) -> None:
        self.project = project
        self.env: dict[tuple[str, str], dict[str, frozenset[Origin]]] = {}
        self.returns: dict[tuple[str, str], frozenset[Origin]] = {}
        self.flows: dict[tuple[object, ...], Flow] = {}
        self.changed = False

    def run(self) -> Result:
        rounds = 0
        while rounds < FlowEngine.MAX_ROUNDS:
            rounds += 1
            self.changed = False
            for path, module in sorted(self.project.modules.items()):
                for fname, function in module.functions.items():
                    for op in function.ops:
                        self.step(path, fname, op)
            if not self.changed:
                break
        ordered = sorted(
            self.flows.values(), key=lambda f: (f.source_at, f.sink_at, f.effect.value, f.source)
        )
        return Result(tuple(ordered), tuple(self.project.skipped), not self.changed, rounds)

    # ------------------------------------------------------------------ variables

    def slot(self, path: str, fname: str, var: str) -> tuple[dict[str, frozenset[Origin]], str]:
        if var[0] in "$@":
            key = (path, "<cells>")
        elif var[0] == "^":
            _, owner, var = var.split("^", 2)
            key = (path, owner)
        else:
            key = (path, fname)
        return self.env.setdefault(key, {}), var

    def get(self, path: str, fname: str, var: str) -> frozenset[Origin]:
        if not var:
            return FlowEngine.EMPTY
        table, name = self.slot(path, fname, var)
        return table.get(name, FlowEngine.EMPTY)

    def put(self, path: str, fname: str, var: str, values: frozenset[Origin]) -> None:
        if not var or not values:
            return
        table, name = self.slot(path, fname, var)
        held = table.get(name, FlowEngine.EMPTY)
        merged = held | values
        if len(merged) > FlowEngine.MAX_ORIGINS:
            room = max(FlowEngine.MAX_ORIGINS - len(held), 0)
            merged = held | frozenset(sorted(values - held)[:room])
        if merged != held:
            table[name] = merged
            self.changed = True

    def union(self, path: str, fname: str, names: tuple[str, ...]) -> frozenset[Origin]:
        out: frozenset[Origin] = FlowEngine.EMPTY
        for name in names:
            out = out | self.get(path, fname, name)
        return out

    # ------------------------------------------------------------------ ops

    def step(self, path: str, fname: str, op: Op) -> None:
        if op.kind in ("copy", "join"):
            self.put(path, fname, op.dst, self.union(path, fname, op.args))
        elif op.kind == "const":
            made = FlowVocabulary.literal_kind(op.name)
            self.put(
                path, fname, op.dst, frozenset(Origin(kind, path, op.line) for kind in made if kind)
            )
        elif op.kind == "ref":
            self.reference(path, fname, op)
        elif op.kind == "fn":
            self.put(path, fname, op.dst, self.function_values([(path, op.name)], op.line))
        elif op.kind == "ret":
            key = (path, fname)
            held = self.returns.get(key, FlowEngine.EMPTY)
            now = held | self.union(path, fname, op.args)
            if now != held:
                self.returns[key] = now
                self.changed = True
        else:
            self.call(path, fname, op)

    def reference(self, path: str, fname: str, op: Op) -> None:
        """A name read as a value: a source (`os.environ`), or a function of the project (a callback passed by name)."""
        found = {
            (where, function.name) for where, function in self.project.resolve(path, fname, op.name)
        }
        kind = FlowVocabulary.source_of(op.name)
        values = self.function_values(sorted(found), op.line)
        if kind is not None:
            values = values | {Origin(kind, path, op.line)}
        self.put(path, fname, op.dst, values)

    @staticmethod
    def function_values(places: list[tuple[str, str]], line: int) -> frozenset[Origin]:
        return frozenset(Origin("fn", where, line, name) for where, name in places)

    def functions_in(self, values: frozenset[Origin]) -> list[tuple[str, Function]]:
        """The project functions a set of values holds as function values."""
        found = []
        for origin in sorted(values):
            function = (
                self.project.modules[origin.path].functions.get(origin.ref)
                if origin.kind == "fn"
                else None
            )
            if function is not None:
                found.append((origin.path, function))
        return found

    def call(self, path: str, fname: str, op: Op) -> None:
        args = [self.get(path, fname, name) for name in op.args]
        recv = self.get(path, fname, op.recv)
        carried = recv.union(*args) if args else recv
        targets = self.project.resolve(path, fname, op.name) if op.name not in ("", "?") else []
        result: frozenset[Origin] = FlowEngine.EMPTY
        if targets:
            for where, function in targets:
                result = result | self.bind(path, op, where, function, args, recv)
            if self.is_constructor(targets):
                result = result | carried
        else:
            result = self.unknown(path, fname, op, args, recv, carried)
        self.put(path, fname, op.dst, result)

    def unknown(
        self,
        path: str,
        fname: str,
        op: Op,
        args: list[frozenset[Origin]],
        recv: frozenset[Origin],
        carried: frozenset[Origin],
    ) -> frozenset[Origin]:
        """A call the project does not define: a variable holding a function, a returned function, a library call that may call
        the function it is given back, or a library call whose result carries what went in."""
        result = carried
        if not op.name.startswith("."):
            for where, function in self.functions_in(recv):
                result = result | self.bind(path, op, where, function, args, FlowEngine.EMPTY)
        callbacks = [item for value in args for item in self.functions_in(value)]
        callbacks += self.functions_in(recv) if op.name.startswith(".") else []
        if callbacks:
            given = frozenset(o for value in [*args, recv] for o in value if o.kind != "fn")
            for where, function in callbacks:
                for param in function.params:
                    self.put(where, function.name, param, given)
                result = result | self.returns.get((where, function.name), FlowEngine.EMPTY)
        if op.recv and op.name[:1] == "." and op.name[1:] in FlowVocabulary.STORES:
            self.put(path, fname, op.recv, self.union(path, fname, op.args))
        self.vocabulary(path, op, carried)
        kind = FlowVocabulary.source_of(op.name)
        if kind is not None:
            result = result | {Origin(kind, path, op.line)}
        if op.name in FlowVocabulary.CODEC_DECODERS and any(o.kind == "codec" for o in carried):
            result = result | {Origin("decoded", path, op.line)}
        return result

    @staticmethod
    def is_constructor(targets: list[tuple[str, Function]]) -> bool:
        return all(function.name.endswith((".__init__", ".constructor")) for _, function in targets)

    def bind(
        self,
        here: str,
        op: Op,
        where: str,
        function: Function,
        args: list[frozenset[Origin]],
        recv: frozenset[Origin],
    ) -> frozenset[Origin]:
        params = list(function.params)
        offset = 0
        if function.method and self.project.modules[where].language == "python":
            if params:
                self.put(where, function.name, params[0], recv)
            offset = 1
        for index, (name, value) in enumerate(zip(op.kw, args, strict=True)):
            if name and name in params:
                self.put(where, function.name, name, value)
            elif index + offset < len(params):
                self.put(where, function.name, params[index + offset], value)
            elif name:
                for param in params[offset:]:
                    self.put(where, function.name, param, value)
        return self.returns.get((where, function.name), FlowEngine.EMPTY)

    def vocabulary(self, path: str, op: Op, carried: frozenset[Origin]) -> None:
        group = FlowVocabulary.sink_of(op.name)
        if group is None:
            return
        for origin in carried:
            effect = FlowVocabulary.effect(origin.kind, group)
            if effect is not None:
                self.record(origin, effect, path, op)
            if origin.kind == "network" and group in ("execute", "spawn"):
                self.record(origin, Capability.FETCH_EXEC, path, op)

    def record(self, origin: Origin, effect: Capability, path: str, op: Op) -> None:
        key = (origin, effect, path, op.line, op.name)
        if key not in self.flows:
            capability = FlowVocabulary.SOURCE_CAPABILITY.get(origin.kind)
            self.flows[key] = Flow(
                origin.kind,
                capability,
                (origin.path, origin.line),
                effect,
                (path, op.line),
                op.name,
            )
            self.changed = True
