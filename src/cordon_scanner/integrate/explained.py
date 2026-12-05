"""Generated text that explains itself: each line may carry the reason it is there."""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence


@dataclass(frozen=True, slots=True)
class Line:
    """One generated line and, when it needs one, the sentence that explains it."""

    text: str
    why: str = ""


class Explained:
    """Renders lines as a file with the explanations as comments, or as a plain explanation."""

    WIDTH = 100

    @classmethod
    def render(cls, lines: Iterable[Line], comment: str, close: str = "") -> str:
        """The file text: each explanation as comment lines directly above its line, indented
        with it, so it reads correctly in YAML, Groovy and shell alike."""
        out: list[str] = []
        for line in lines:
            if line.why:
                indent = line.text[: len(line.text) - len(line.text.lstrip())]
                width = max(40, cls.WIDTH - len(indent) - len(comment) - 1)
                out.extend(
                    f"{indent}{comment} {part.replace('--', '- -') if close else part}{close}"
                    for part in textwrap.wrap(line.why, width)
                )
            out.append(line.text)
        return "\n".join(out) + "\n"

    @staticmethod
    def explain(path: str, lines: Sequence[Line]) -> str:
        """`--explain`: every explained line of one file, with its reason, and nothing written."""
        rows = [f"{path}"]
        explaining = False
        for line in lines:
            if not line.text.strip():
                continue
            if line.why:
                rows.append(f"  {line.text.strip()}")
                rows.extend(f"      {part}" for part in textwrap.wrap(line.why, 92))
                explaining = True
            elif explaining:
                # The lines a reason covers (a step's `run:`, a key's values) follow it.
                rows.append(f"    {line.text.strip()}")
        return "\n".join(rows) + "\n"
