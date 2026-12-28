"""Runtime configuration and zero-secret environment self-audit for Northstar."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

SPRITES_V2_GATEWAY = "http://sprite.internal/v1/gateway"
SPRITES_V1_GATEWAY = "https://api.sprites.dev/v1/gateway"

REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
CONN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
ORG_SLUG_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Names of secret-bearing environment variables that should NOT sit inside a Sprite
# when Sprites Connectors are used properly. We inspect key names ONLY, never values.
RISKY_ENV_VAR_NAMES = (
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_PAT",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "STRIPE_SECRET_KEY",
    "SLACK_BOT_TOKEN",
)


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    data_dir: Path
    connector_mode: str  # "fixture" | "mock_gateway" | "live"
    sprites_generation: str  # "v2" | "v1"
    gateway_base: str
    github_connection_id: str
    openrouter_connection_id: str
    fly_connector_id: str
    fly_org: str
    openrouter_model: str
    default_repo: str
    allowed_endpoints: tuple[str, ...]
    blocked_endpoints: tuple[str, ...]
    max_body_bytes: int = 16384
    request_timeout_sec: float = 10.0
    allow_live_network: bool = False

    @property
    def db_path(self) -> Path:
        return self.data_dir / "northstar.db"

    def public_summary(self) -> Dict[str, object]:
        return {
            "connector_mode": self.connector_mode,
            "sprites_generation": self.sprites_generation,
            "gateway_base": self.gateway_base,
            "github_connection_id": self.github_connection_id or None,
            "openrouter_connection_id": self.openrouter_connection_id or None,
            "fly_connector_configured": bool(self.fly_connector_id and self.fly_org),
            "openrouter_model": self.openrouter_model,
            "default_repo": self.default_repo,
            "allowed_endpoints": list(self.allowed_endpoints),
            "blocked_endpoints": list(self.blocked_endpoints),
            "max_body_bytes": self.max_body_bytes,
            "request_timeout_sec": self.request_timeout_sec,
            "allow_live_network": self.allow_live_network,
        }


def _split_csv(value: str, fallback: tuple[str, ...]) -> tuple[str, ...]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    return tuple(items) if items else fallback


def validate_repo(repo: str) -> str:
    cleaned = repo.strip()
    if not REPO_PATTERN.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid repository coordinate: {repo!r}. Expected owner/repo.")
    return cleaned


def validate_connection_id(conn_id: str) -> str:
    cleaned = conn_id.strip()
    if not cleaned:
        return ""
    if not CONN_ID_PATTERN.match(cleaned):
        raise ValueError(f"Invalid Sprites connection ID: {conn_id!r}.")
    return cleaned


def validate_org_slug(org_slug: str) -> str:
    cleaned = org_slug.strip().lower()
    if not ORG_SLUG_PATTERN.fullmatch(cleaned):
        raise ValueError("Invalid Fly organization slug.")
    return cleaned


def load_settings(env: Dict[str, str] | None = None) -> Settings:
    source = env if env is not None else os.environ
    mode = source.get("NORTHSTAR_CONNECTOR_MODE", "fixture").strip().lower()
    if mode not in {"fixture", "mock_gateway", "live"}:
        raise ValueError(f"Unsupported NORTHSTAR_CONNECTOR_MODE: {mode!r}")

    gen = source.get("SPRITES_GENERATION", "v2").strip().lower()
    if gen not in {"v1", "v2"}:
        gen = "v2"

    default_gateway = SPRITES_V2_GATEWAY if gen == "v2" else SPRITES_V1_GATEWAY
    gateway_base = source.get("SPRITES_GATEWAY_BASE", default_gateway).strip().rstrip("/")

    default_repo = validate_repo(source.get("NORTHSTAR_DEFAULT_REPO", "example-org/northstar-notes"))
    owner, name = default_repo.split("/", 1)
    default_allowed = (
        f"/repos/{owner}/{name}/issues",
        f"/repos/{owner}/{name}/issues/*",
        f"/repos/{owner}/{name}",
    )
    default_blocked = (
        "/admin*",
        "/orgs/*/settings*",
        "/user/keys*",
        "/repos/*/*/collaborators*",
        "/repos/*/*/hooks*",
        "/repos/*/*/actions/secrets*",
    )

    data_dir = Path(source.get("NORTHSTAR_DATA_DIR", str(Path(__file__).resolve().parent.parent / "data")))
    host = source.get("HOST", "127.0.0.1").strip()
    port = int(source.get("PORT", "8080"))

    return Settings(
        host=host,
        port=port,
        data_dir=data_dir,
        connector_mode=mode,
        sprites_generation=gen,
        gateway_base=gateway_base,
        github_connection_id=validate_connection_id(source.get("SPRITES_GITHUB_CONNECTION_ID", "")),
        openrouter_connection_id=validate_connection_id(source.get("SPRITES_OPENROUTER_CONNECTION_ID", "")),
        fly_connector_id=validate_connection_id(source.get("NORTHSTAR_FLY_CONNECTOR_ID", "")),
        fly_org=validate_org_slug(source.get("NORTHSTAR_FLY_ORG", "")) if source.get("NORTHSTAR_FLY_ORG", "").strip() else "",
        openrouter_model=source.get("NORTHSTAR_OPENROUTER_MODEL", "openai/gpt-4o-mini").strip(),
        default_repo=default_repo,
        allowed_endpoints=_split_csv(source.get("NORTHSTAR_ALLOWED_ENDPOINTS", ""), default_allowed),
        blocked_endpoints=_split_csv(source.get("NORTHSTAR_BLOCKED_ENDPOINTS", ""), default_blocked),
        allow_live_network=(mode == "live"),
    )


def audit_environment(env: Dict[str, str] | None = None) -> Dict[str, object]:
    """Check key names only (never reading or returning values) for stray secrets."""
    source = env if env is not None else os.environ
    present_risky: List[str] = [k for k in RISKY_ENV_VAR_NAMES if k in source and bool(source.get(k))]
    # Also flag suspiciously named env vars ending with _TOKEN / _API_KEY / _SECRET
    for k in sorted(source.keys()):
        upper = k.upper()
        if k in present_risky:
            continue
        if upper.startswith("NORTHSTAR_") or upper.startswith("SPRITES_"):
            continue
        if upper.endswith(("_TOKEN", "_API_KEY", "_SECRET_KEY", "_PAT")) and bool(source.get(k)):
            # Do not report harmless sandbox system env vars outside common API tokens
            if any(p in upper for p in ("GITHUB", "GH_", "OPENROUTER", "ANTHROPIC", "SLACK", "STRIPE", "GITLAB")):
                present_risky.append(k)

    return {
        "status": "clean" if not present_risky else "warning",
        "secret_env_vars_detected": present_risky,
        "checked_count": len(RISKY_ENV_VAR_NAMES),
        "note": (
            "No common API token environment variables detected inside this process."
            if not present_risky
            else "Detected credential-named environment variables. On a Sprite, move them into Sprites Connectors so the Sprite never holds tokens."
        ),
    }
