"""The parameters of a reason, as the templates of `contracts/data/reason-templates-v1.json` read them.

A reason is made from a few facts: the policy rule that fired, the rule id and severity of a finding, the id of an approval.
Those facts are what `decision/v2` writes instead of a sentence, and what the template turns back into one. A path, a
condition's text or any other free string is never a parameter: it is hashed (`path_hash`, `conditions_digest`) so the record
says THAT it was there without carrying it.
"""

from __future__ import annotations

import hashlib
from typing import Any

from cordon_scanner.contracts.digests import ALGORITHM

#: A reason's parameters, as a reason holds them: sorted name and value pairs (a list value is a tuple), hashable.
Params = tuple[tuple[str, Any], ...]


class ReasonParams:
    #: How many ids `covers` of R901 may list; the rest are counted in `covers_count`.
    COVERS = 8

    @staticmethod
    def of(**values: Any) -> Params:
        """The pairs of the parameters that have a value, in name order; a list becomes a tuple."""
        return tuple(
            (name, tuple(value) if isinstance(value, list) else value)
            for name, value in sorted(values.items())
            if value is not None
        )

    @staticmethod
    def as_dict(params: Params) -> dict[str, Any]:
        """The parameters as the JSON of `decision/v2` and the renderer take them: a tuple value is a list."""
        return {name: list(value) if isinstance(value, tuple) else value for name, value in params}

    @staticmethod
    def digest(text: str) -> str:
        """`sha256:<hex>` of a string: how a path or a list of conditions is named without being written."""
        return f"{ALGORITHM}:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"
