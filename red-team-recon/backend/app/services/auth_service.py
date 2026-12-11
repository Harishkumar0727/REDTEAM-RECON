"""Phase 11 Identity, PBKDF2 Password Hashing, HMAC-SHA256 Session Tokens, OIDC Callback & Multi-Tenant RBAC."""

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import uuid
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.models.db_models import Assessment, OrganizationMembership, Role, User


@dataclass(frozen=True)
class Principal:
    user_id: str
    email: str
    display_name: str
    organization_id: str
    role: str
    permissions: set[str]
    allowed_assessment_ids: set[str]
    mfa_verified: bool
    is_authenticated: bool


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt_bytes = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 120_000)
    return f"pbkdf2_sha256${base64.b64encode(salt_bytes).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, b64_salt, b64_dk = stored_hash.split("$", 2)
        if alg != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(b64_salt.encode("ascii"))
        expected = base64.b64decode(b64_dk.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(txt: str) -> bytes:
    pad = "=" * (-len(txt) % 4)
    return base64.urlsafe_b64decode((txt + pad).encode("ascii"))


def issue_session_token(
    *,
    user: User,
    membership: OrganizationMembership,
    role: Role,
    mfa_verified: bool = True,
    ttl_minutes: int = 480,
) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": user.id,
        "email": user.email,
        "name": user.display_name,
        "org": membership.organization_id,
        "role": role.id,
        "perms": list(role.permissions_json or []),
        "assessments": list(membership.allowed_assessment_ids_json or []),
        "mfa": mfa_verified,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
        "jti": uuid.uuid4().hex[:12],
    }
    payload_b64 = _b64u_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(
        settings.rtr_session_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64u_encode(sig)}"


def decode_and_verify_session_token(token: str) -> Principal:
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            settings.rtr_session_secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        actual_sig = _b64u_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid token signature")
        claims = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(datetime.now(timezone.utc).timestamp()):
            raise ValueError("Session expired")
        return Principal(
            user_id=claims["sub"],
            email=claims["email"],
            display_name=claims.get("name", claims["email"]),
            organization_id=claims["org"],
            role=claims["role"],
            permissions=set(claims.get("perms", [])),
            allowed_assessment_ids=set(claims.get("assessments", [])),
            mfa_verified=bool(claims.get("mfa", False)),
            is_authenticated=True,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication session: {exc}",
        ) from exc


def get_current_principal(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Principal:
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(status_code=401, detail="Authorization header must use Bearer token scheme.")
        principal = decode_and_verify_session_token(token.strip())
        user = db.get(User, principal.user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=401, detail="Authenticated user account is inactive or missing.")
        return principal

    if settings.rtr_require_auth:
        raise HTTPException(status_code=401, detail="Authentication session token required.")

    return Principal(
        user_id="DEV-SYSTEM",
        email="dev-system@nexora.local",
        display_name="Development System Session",
        organization_id="ORG-NEXORA",
        role="PlatformAdmin",
        permissions={"*"},
        allowed_assessment_ids=set(),
        mfa_verified=True,
        is_authenticated=False,
    )


def enforce_tenant_assessment_scope(
    db: Session,
    principal: Principal,
    *,
    required_perm: str,
    organization_id: str | None = None,
    assessment_id: str | None = None,
) -> None:
    """Enforce RBAC role permission + tenant organization + assessment isolation when authenticated or required."""
    if not principal.is_authenticated and not settings.rtr_require_auth:
        return

    if "*" not in principal.permissions and required_perm not in principal.permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{principal.role}' lacks required permission '{required_perm}'.",
        )

    target_org = organization_id
    if assessment_id:
        asm = db.get(Assessment, assessment_id)
        if asm is not None:
            target_org = asm.organization_id

    if target_org and principal.role != "PlatformAdmin" and target_org != principal.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cross-tenant access denied for organization '{target_org}'.",
        )

    if (
        assessment_id
        and principal.role != "PlatformAdmin"
        and principal.allowed_assessment_ids
        and assessment_id not in principal.allowed_assessment_ids
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied to assessment '{assessment_id}'.",
        )
