"""Asking a public ecosystem reader of a private registry instead.

Every reader that speaks a public registry builds its addresses from that registry's own origin and
sends them through `RegistryHttp.get`. A route set for the current thread changes what that one
function does, and nothing else:

* an address on one of the route's public origins is rewritten to the same path under the private
  registry's base, and carries the operator's credential;
* an address already under the private registry's base carries the credential;
* any other address is refused. A package that lives in a private registry must never be asked
  about at a public one (its name would tell a third party what the organisation depends on), and
  the credential must never leave the registry it was named for.

The route is per thread, so scans that run side by side never see each other's.
"""

from __future__ import annotations

import threading
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass


@dataclass(frozen=True)
class Route:
    """One private registry standing in for the public origins of one ecosystem."""

    base: str
    host: str
    authorization: str
    #: Public addresses (an origin, or an origin and a path) the private registry answers in their place.
    origins: frozenset[str]
    variable: str


class PrivateRoute:
    _state = threading.local()

    @classmethod
    def current(cls) -> Route | None:
        return getattr(cls._state, "route", None)

    @classmethod
    @contextmanager
    def use(cls, route: Route) -> Iterator[None]:
        previous = cls.current()
        cls._state.route = route
        try:
            yield
        finally:
            cls._state.route = previous

    @classmethod
    def apply(cls, url: str) -> tuple[str, dict[str, str]]:
        """The address to ask and the headers to add: unchanged and none when no route is set."""
        from cordon_scanner.intel.registries.registry_request import RegistryError

        route = cls.current()
        if route is None:
            return url, {}
        parsed = urllib.parse.urlsplit(url)
        lowered = f"{parsed.scheme}://{parsed.netloc.lower()}{url[len(parsed.scheme) + 3 + len(parsed.netloc) :]}"
        for prefix in route.origins:
            if lowered == prefix or lowered.startswith((prefix + "/", prefix + "?")):
                return route.base + lowered[len(prefix) :], {"Authorization": route.authorization}
        on_the_registry = parsed.scheme == "https" and parsed.netloc.lower() == route.host
        if on_the_registry and (url == route.base or url.startswith(route.base + "/")):
            return url, {"Authorization": route.authorization}
        raise RegistryError(
            f"refusing to ask {parsed.netloc} about a package from {route.host}: "
            f"{route.variable} was named for {route.host} alone"
        )
