"""API authentication and Role-Based Access Control (RBAC) utilities."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from enum import StrEnum

import jwt
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from backend.app.core.config import Settings, get_settings


class Role(StrEnum):
    """Supported RBAC roles ordered by privilege."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


ROLE_RANK: dict[Role, int] = {
    Role.VIEWER: 1,
    Role.OPERATOR: 2,
    Role.ADMIN: 3,
}


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity and assigned role."""

    subject: str
    role: Role
    auth_method: str


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)


def _match_api_key(provided_key: str, settings: Settings) -> Role | None:
    """Constant-time comparison of API keys mapped to RBAC roles."""
    key_map = {
        Role.ADMIN: settings.api_key_admin,
        Role.OPERATOR: settings.api_key_operator,
        Role.VIEWER: settings.api_key_viewer,
    }
    for role, expected in key_map.items():
        if expected and hmac.compare_digest(provided_key, expected):
            return role
    return None


def create_access_token(subject: str, role: Role, settings: Settings) -> str:
    """Mint a signed JWT for programmatic clients."""
    payload = {"sub": subject, "role": role.value}
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def get_current_principal(
    api_key: str | None = Security(api_key_header),
    bearer: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> Principal:
    """Authenticate request via X-API-Key header or Bearer JWT."""
    if api_key:
        role = _match_api_key(api_key, settings)
        if role is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key.",
            )
        return Principal(subject=f"api-key:{role.value}", role=role, auth_method="api_key")

    if bearer and bearer.credentials:
        try:
            payload = jwt.decode(
                bearer.credentials,
                settings.jwt_secret_key,
                algorithms=[settings.jwt_algorithm],
            )
            role = Role(payload.get("role", ""))
            subject = str(payload.get("sub") or "jwt-client")
            return Principal(subject=subject, role=role, auth_method="jwt")
        except (jwt.PyJWTError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired bearer token.",
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication credentials required via X-API-Key or Bearer token.",
    )


def require_role(minimum_role: Role):
    """FastAPI dependency enforcing minimum RBAC role."""

    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if ROLE_RANK[principal.role] < ROLE_RANK[minimum_role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role.value}' lacks required '{minimum_role.value}' permission.",
            )
        return principal

    return _dependency
