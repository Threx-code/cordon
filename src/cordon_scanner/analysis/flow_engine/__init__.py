"""One semantic engine for Python and JavaScript: where a value is read, where it is sent, and what the sending is.

Both languages are lowered to one small IR (`ir.py`), the files of a project are run to a fixpoint together (`engine.py`), and the
answer is a list of `Flow`s: a source kind (environment, identity, a credential store, the clipboard, a decoder's output, what a
request returned ...), the effect a call has on it (execute, spawn, egress, persist, destroy ...), and where each is. Sources and
effects are named in the vocabulary of `foundation/capabilities.py` (`vocabulary.py`).

What it does not do, written here so a reader does not have to find out:

- It is flow- and context-insensitive on purpose, and over-approximate like `PythonValueFlow` and `JsFlow`: a variable holds what
  any assignment to it may give it, a function's parameter holds what any caller passes it. The one implicit flow it models is a
  conditional expression carrying its test (`a if check() else b`); an `if` statement that only guards a sink is not a flow.
- Function values are followed where they are named, held or handed on: a function or lambda passed to a call, held in a
  variable, returned from a call and called, or passed as `target=` or to `.then`, `map`, `forEach` or `setTimeout`. A callback
  given to a call the project does not define is called with everything else that call was given (its other arguments and the
  object it was called on), and its value is taken back. A function kept in a list or a dictionary is followed when it is
  called through it. Not followed: a function stored in an object's field and called as a method of that object, `getattr` or
  `bind`/`call`/`apply` reaching a function by a computed name, and a function stored in a registry another file reads by name.
- Its vocabulary (`vocabulary.py`) is a first table written for this engine. It is not yet reconciled with the capability patterns
  the rules read, so a name one knows and the other does not is a difference to close, not a bug in either.
- The flows are facts for rule files (`package.engine_flow`, `engine/pipeline/flows`); no rule and no verdict reads them yet. That it loses nothing the older structures (`py_resolve`, `PythonValueFlow`, the JavaScript flow
  summaries) find on the recorded corpus is shown by paired scans when the rules move onto it, not by this package's tests.

Bounds: a variable holds at most `FlowEngine.MAX_ORIGINS` origins and a run stops after `FlowEngine.MAX_ROUNDS` rounds;
`Result.converged` says whether it finished on its own, and `Result.skipped` names a code file that could not be read.
"""
