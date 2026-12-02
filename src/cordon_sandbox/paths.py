"""Where the sandbox package's own files are: found from the package itself, not from how deep the module asking sits."""

from __future__ import annotations

import functools
import sys
from pathlib import Path

import cordon_sandbox


class SandboxPaths:
    @staticmethod
    @functools.cache
    def root() -> Path:
        """The `cordon_sandbox` package directory."""
        return Path(str(sys.modules[cordon_sandbox.__name__].__file__)).resolve().parent
