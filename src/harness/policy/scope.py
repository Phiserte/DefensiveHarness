"""Scope fence — the non-bypassable allowlist consulted by every agent.

All agents in the harness fleet import this single module. There is one
fence, one allowlist, one place to audit. No agent hardcodes a target.

Usage::

    from harness.policy.scope import ScopeService, ScopeViolation

    scope = ScopeService.from_toml("config/lab_targets.toml")
    scope.assert_in_scope("keycloak.lab.local")   # ok
    scope.assert_in_scope("evil.com")             # raises ScopeViolation

Rules enforced here:
- Exact match only. No wildcards, no CIDR, no suffix matching.
- Empty allowlist → every host refused (fail closed).
- Normalization is centralized: strip scheme, lowercase, keep host:port.
  Callers pass raw values; this module normalizes both sides.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Union


class ScopeViolation(Exception):
    """Raised when a target host is not in the lab allowlist."""


def _normalize(host: str) -> str:
    """Strip scheme and trailing slashes; lowercase; keep host:port as-is.

    Examples:
        "https://keycloak.lab.local/auth" -> "keycloak.lab.local"
        "HTTP://Flask-App.Lab.Local:5000"  -> "flask-app.lab.local:5000"
        "127.0.0.1:5000"                   -> "127.0.0.1:5000"
    """
    h = host.strip().lower()
    # strip scheme
    for scheme in ("https://", "http://"):
        if h.startswith(scheme):
            h = h[len(scheme):]
            break
    # strip path and query after the host:port part
    h = h.split("/")[0]
    h = h.split("?")[0]
    h = h.split("#")[0]
    return h


@dataclass(frozen=True)
class ScopeService:
    """Immutable allowlist. Shared singleton per process; thread-safe."""

    # frozenset of normalized host strings
    _allowed: frozenset[str] = field(default_factory=frozenset)

    # ------------------------------------------------------------------ #
    # Construction
    # ------------------------------------------------------------------ #

    @classmethod
    def from_toml(cls, path: Union[str, Path]) -> "ScopeService":
        """Load the allowlist from a TOML file.

        The file must contain::

            allowed_hosts = ["host1", "host2:port", ...]

        An empty list is valid and means every task will be refused.
        """
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            try:
                import tomli as tomllib  # backport
            except ImportError as exc:
                raise ImportError(
                    "tomllib (Python 3.11+) or tomli backport required for scope config"
                ) from exc

        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Lab targets file not found: {p}")

        with p.open("rb") as fh:
            data = tomllib.load(fh)

        raw: list = data.get("allowed_hosts", [])
        if not isinstance(raw, list):
            raise ValueError(
                f"allowed_hosts in {p} must be a list, got {type(raw).__name__}"
            )

        normalized = frozenset(_normalize(h) for h in raw if isinstance(h, str) and h.strip())
        return cls(_allowed=normalized)

    @classmethod
    def from_hosts(cls, hosts: list[str]) -> "ScopeService":
        """Construct directly from a list of host strings (useful in tests)."""
        normalized = frozenset(_normalize(h) for h in hosts if h.strip())
        return cls(_allowed=normalized)

    # ------------------------------------------------------------------ #
    # Checks
    # ------------------------------------------------------------------ #

    def is_in_scope(self, host: str) -> bool:
        """Return True iff *host* is in the allowlist after normalization."""
        return _normalize(host) in self._allowed

    def assert_in_scope(self, host: str) -> None:
        """Raise ScopeViolation if *host* is not in the allowlist.

        This is the chokepoint every agent calls before acting on a target.
        """
        if not self.is_in_scope(host):
            norm = _normalize(host)
            raise ScopeViolation(
                f"Target {host!r} (normalized: {norm!r}) is not in the lab allowlist. "
                f"Add it to config/lab_targets.toml to authorize this target."
            )

    def list_allowed(self) -> list[str]:
        """Return sorted list of allowed (normalized) hosts — for logging/display."""
        return sorted(self._allowed)

    def __len__(self) -> int:
        return len(self._allowed)

    def __bool__(self) -> bool:
        # False when allowlist is empty (everything refused)
        return len(self._allowed) > 0
