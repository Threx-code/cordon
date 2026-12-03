"""The one intermediate form both languages are lowered to: values, copies, calls and returns, nothing else.

A function is a list of `Op`s over named variables. There is no control flow: a branch, a loop and a `try` are flattened, so a
variable holds everything any assignment to it may give it (flow-insensitive, over-approximate, like the engines it extends).
What a language adds on top of that (a method, a closure's name, a destructuring pattern, a template string, a conditional) is
reduced by its lowering to the five kinds below, so the engine is written once.

    const   dst = a literal (`name` is its text)
    copy    dst = args[0]
    join    dst = every value in args (a concatenation, a format, a container, a conditional with its test)
    ref     dst = the dotted path `name` read as a value (`os.environ`, `process.env`, `time.tzname`)
    call    dst = name(args), `recv` the variable a method is called on, `kw[i]` the keyword args[i] was passed as; an argument
            that carries no value is the empty name, so a position is always its place in the call
    ret     the function returns the join of args
    fn      dst = the function named `name` of this file, as a value (a callback, a returned function)

Variables starting with `@` are a class's attribute cells and those starting with `$` a module's own variables: each is shared
by every function of its module. `^function^name` is the variable `name` of an enclosing function (a closure's capture). Every
other name belongs to its function.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Op:
    kind: str
    dst: str = ""
    args: tuple[str, ...] = ()
    name: str = ""
    recv: str = ""
    kw: tuple[str, ...] = ()
    line: int = 0


@dataclass(slots=True)
class Function:
    name: str
    params: tuple[str, ...] = ()
    ops: list[Op] = field(default_factory=list)
    line: int = 0
    #: A method: its first parameter is the object it is called on (Python's `self`).
    method: bool = False


@dataclass(slots=True)
class Module:
    """One file: its functions (`<module>` is the code that runs on import), what it imports and what it exports."""

    path: str
    language: str
    functions: dict[str, Function] = field(default_factory=dict)
    #: A name in this file -> what it stands for: a dotted path (`os.system`), or `rel:<path>:<name>` for another file.
    imports: dict[str, str] = field(default_factory=dict)
    #: The name another file sees -> the function here that it is.
    exports: dict[str, str] = field(default_factory=dict)
