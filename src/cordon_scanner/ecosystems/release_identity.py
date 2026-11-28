"""Where a published archive names the release it is: an ecosystem's declaration, and the defaults (EcosystemReleaseIdentity)."""

from __future__ import annotations

import re


class ReleaseIdentityDefaults:
    """Where a release names itself (EcosystemReleaseIdentity): the defaults."""

    def identity_in_metadata(self) -> bool:
        """Whether a published archive names its release in the metadata its checks read."""
        return False

    def release_manifest(self) -> re.Pattern[str] | None:
        """The member of a published archive that names the release, as a path pattern."""
        return None

    def release_identity(
        self, path: str, text: str, found: re.Match[str]
    ) -> tuple[str, str] | None:
        """(name, version) from that member: its path, its text, and the pattern's match."""
        return None

    def release_unnamed(self) -> str:
        """Why no member of a published archive names the release it is, for an ecosystem that declares none: empty where one does."""
        return ""

    def release_placeholder(self, version: str, text: str) -> bool:
        """Whether the release a member names is a placeholder the registry holds a name with (npm's security holding package)."""
        return False
