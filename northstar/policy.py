"""Client-side policy guard mirroring Fly.io Sprites Connector rules.

Official Fly.io semantics:
  - Deny-by-default: empty allow-list denies all paths.
  - Block rules are evaluated BEFORE allow rules (block wins on overlap).
  - Patterns support exact paths or trailing/inline wildcards (*).
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Iterable, Tuple

BLOCKED_HTTP_METHODS = frozenset({"DELETE", "TRACE", "CONNECT"})
FORBIDDEN_OUTBOUND_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-github-token",
        "x-api-key",
        "cookie",
        "private-token",
    }
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    matched_rule: str | None = None
    normalized_path: str = ""
    method: str = ""


def normalize_path(path: str) -> str:
    """Normalize a provider API path and reject traversal tricks."""
    raw = path.strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    # Reject query injection or fragment smuggling inside path matching
    path_only = raw.split("?", 1)[0].split("#", 1)[0]
    path_only = re.sub(r"/{2,}", "/", path_only)
    if ".." in path_only.split("/"):
        raise ValueError(f"Path traversal segment rejected: {path!r}")
    return path_only


def _matches(path: str, pattern: str) -> bool:
    pat = pattern.strip()
    if not pat.startswith("/"):
        pat = "/" + pat
    return fnmatch.fnmatchcase(path, pat)


def evaluate_policy(
    method: str,
    path: str,
    allowed_endpoints: Iterable[str],
    blocked_endpoints: Iterable[str],
    headers: dict[str, str] | None = None,
) -> PolicyDecision:
    upper_method = method.strip().upper()
    try:
        norm = normalize_path(path)
    except ValueError as exc:
        return PolicyDecision(
            allowed=False,
            reason=str(exc),
            matched_rule="path-traversal-guard",
            normalized_path=path,
            method=upper_method,
        )

    # Zero-secret invariant: never attach credential headers to Sprites gateway calls
    if headers:
        for hname in headers:
            if hname.strip().lower() in FORBIDDEN_OUTBOUND_HEADERS:
                return PolicyDecision(
                    allowed=False,
                    reason=(
                        f"Forbidden outbound header {hname!r} rejected: Sprites Connectors "
                        "attach credentials at the gateway; the Sprite must never send them."
                    ),
                    matched_rule="zero-secret-header-guard",
                    normalized_path=norm,
                    method=upper_method,
                )

    if upper_method in BLOCKED_HTTP_METHODS:
        return PolicyDecision(
            allowed=False,
            reason=f"HTTP method {upper_method} is blocked by Northstar's safety policy.",
            matched_rule=f"method:{upper_method}",
            normalized_path=norm,
            method=upper_method,
        )

    # Block rules ALWAYS win over allow rules (per Sprites connector docs)
    for rule in blocked_endpoints:
        if rule.strip() and _matches(norm, rule):
            return PolicyDecision(
                allowed=False,
                reason=f"Endpoint {norm!r} matched explicit block rule {rule!r} (block wins over allow).",
                matched_rule=f"block:{rule}",
                normalized_path=norm,
                method=upper_method,
            )

    allowed_list: Tuple[str, ...] = tuple(r.strip() for r in allowed_endpoints if r.strip())
    if not allowed_list:
        return PolicyDecision(
            allowed=False,
            reason="Deny-by-default: no allowed endpoints are configured.",
            matched_rule="deny-by-default",
            normalized_path=norm,
            method=upper_method,
        )

    for rule in allowed_list:
        if _matches(norm, rule):
            return PolicyDecision(
                allowed=True,
                reason=f"Allowed by rule {rule!r} after passing block and zero-secret checks.",
                matched_rule=f"allow:{rule}",
                normalized_path=norm,
                method=upper_method,
            )

    return PolicyDecision(
        allowed=False,
        reason=f"Deny-by-default: endpoint {norm!r} did not match any allow rule.",
        matched_rule="deny-by-default",
        normalized_path=norm,
        method=upper_method,
    )
