"""The helper programs the run table calls inside the analysis image, and the lines that put them there."""

from __future__ import annotations

import base64
import re
from typing import ClassVar, Final

from cordon_sandbox.paths import SandboxPaths

#: The folder every helper is installed into inside the image.
INSTALL_DIR: Final = "/opt/cordon"


class GuestFiles:
    #: Where each helper sits in the image, and the file in `guest/` it comes from.
    SOURCES: ClassVar[dict[str, str]] = {
        f"{INSTALL_DIR}/imagerun.py": "imagerun.py",
        f"{INSTALL_DIR}/actions_shim.sh": "actions_shim.sh",
        f"{INSTALL_DIR}/extrun.js": "extrun.js",
    }
    NAMED: ClassVar[re.Pattern[str]] = re.compile(
        rf"{re.escape(INSTALL_DIR)}/[A-Za-z0-9_.]+"
    )

    @classmethod
    def dockerfile_lines(cls) -> str:
        """One RUN per helper: base64, so that no quoting can change the file."""
        lines = []
        for target, name in sorted(cls.SOURCES.items()):
            data = (SandboxPaths.root() / "guest" / name).read_bytes()
            encoded = base64.b64encode(data).decode("ascii")
            lines.append(
                f"RUN mkdir -p {INSTALL_DIR} && echo {encoded} | base64 -d > {target}\n"
            )
        return "".join(lines)

    @classmethod
    def named_in(cls, command: str) -> set[str]:
        """Every path under the install folder that a command mentions."""
        return set(cls.NAMED.findall(command))
