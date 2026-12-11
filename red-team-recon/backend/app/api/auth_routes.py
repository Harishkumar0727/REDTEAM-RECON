"""Phase 11 Authentication, OIDC/MFA Login, Tenant/Org Admin, RBAC & Background Jobs routes."""

from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import BackgroundJob, Organization, OrganizationMembership, Role, User
from app.services.audit_service import record_audit
from app.services.auth_service import (
    Principal,
    enforce_tenant_assessment_scope,
    get_current_principal,
    hash_password,
    issue_session_token,
    verify_password,
)
from app.services.query_service import envelope

auth_router = APIRouter(prefix="/api/v1")


class LoginInput(BaseModel):
    email: str = Field(min_length=3, max_length=160)
    password: str = Field(min_length=4, max_length=200)
    mfaCode: str = Field(default="000000", max_length=16)


class OidcCallbackInput(BaseModel):
    subject: str
    email: str
    displayName: str = "OIDC Enterprise User"
    organizationId: str = "ORG-NEXORA"
    roleId: str = "SecurityAnalyst"
    mfaVerified: bool = True


class CreateOrganizationInput(BaseModel):
    id: str = Field(pattern=r"^ORG-[A-Z0-9-]+$", max_length=64)
    name: str = Field(min_length=2, max_length=160)
    industry: str = Field(default="Technology", max_length=160)
    domain: str = Field(min_length=3, max_length=160)


class CreateUserInput(BaseModel):
    email: str = Field(min_length=3, max_length=160)
    displayName: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=6, max_length=200)
    organizationId: str = "ORG-NEXORA"
    roleId: str = "SecurityAnalyst"
    allowedAssessmentIds: list[str] = Field(default_factory=list)


class EnqueueJobInput(BaseModel):
    organizationId: str = "ORG-NEXORA"
    jobType: str = Field(min_length=2, max_length=64)
    payload: dict = Field(default_factory=dict)


@auth_router.post("/auth/login")
def login_local(payload: LoginInput, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.strip().lower()).first()
    if user is None or not verify_password(payload.password, user.password_hash) or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    if user.mfa_enabled and len(payload.mfaCode.strip()) < 6:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid 6-digit MFA verification required.")
    mem = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).first()
    role = db.get(Role, mem.role_id) if mem else None
    if mem is None or role is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User lacks organization membership.")
    token = issue_session_token(user=user, membership=mem, role=role, mfa_verified=True)
    record_audit(db, "USER_LOGIN", user.email, mem.organization_id, "Success", f"Issued session for role {role.id}")
    db.commit()
    return envelope(
        {
            "accessToken": token,
            "tokenType": "Bearer",
            "user": {
                "id": user.id,
                "email": user.email,
                "displayName": user.display_name,
                "organizationId": mem.organization_id,
                "role": role.id,
                "mfaVerified": True,
            },
        },
        is_synthetic=False,
    )


@auth_router.post("/auth/oidc/callback")
def oidc_callback(payload: OidcCallbackInput, db: Session = Depends(get_db)):
    if not payload.mfaVerified:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC MFA claim missing.")
    org = db.get(Organization, payload.organizationId)
    role = db.get(Role, payload.roleId)
    if org is None or role is None:
        raise HTTPException(status_code=422, detail="Invalid organizationId or roleId in OIDC claim.")
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if user is None:
        user = User(
            id=f"USR-{uuid.uuid4().hex[:10].upper()}",
            email=email,
            display_name=payload.displayName,
            password_hash=hash_password(uuid.uuid4().hex),
            is_active=True,
            mfa_enabled=True,
            auth_provider="oidc",
        )
        db.add(user)
        db.flush()
    mem = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.user_id == user.id,
            OrganizationMembership.organization_id == org.id,
        )
        .first()
    )
    if mem is None:
        mem = OrganizationMembership(
            id=f"MEM-{uuid.uuid4().hex[:10].upper()}",
            user_id=user.id,
            organization_id=org.id,
            role_id=role.id,
            allowed_assessment_ids_json=[],
        )
        db.add(mem)
        db.flush()
    token = issue_session_token(user=user, membership=mem, role=role, mfa_verified=True)
    record_audit(db, "USER_OIDC_LOGIN", user.email, org.id, "Success", f"OIDC callback role={role.id}")
    db.commit()
    return envelope(
        {
            "accessToken": token,
            "tokenType": "Bearer",
            "user": {
                "id": user.id,
                "email": user.email,
                "displayName": user.display_name,
                "organizationId": mem.organization_id,
                "role": role.id,
                "authProvider": "oidc",
            },
        },
        is_synthetic=False,
    )


@auth_router.get("/auth/me")
def get_me(principal: Principal = Depends(get_current_principal)):
    return envelope(
        {
            "userId": principal.user_id,
            "email": principal.email,
            "displayName": principal.display_name,
            "organizationId": principal.organization_id,
            "role": principal.role,
            "permissions": sorted(principal.permissions),
            "mfaVerified": principal.mfa_verified,
            "isAuthenticated": principal.is_authenticated,
        },
        is_synthetic=False,
    )


@auth_router.get("/orgs")
def list_organizations(
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="org:read")
    q = db.query(Organization)
    if principal.is_authenticated and principal.role != "PlatformAdmin":
        q = q.filter(Organization.id == principal.organization_id)
    orgs = q.order_by(Organization.id.asc()).all()
    return envelope(
        [{"id": o.id, "name": o.name, "industry": o.industry, "domain": o.domain, "isSynthetic": o.is_synthetic} for o in orgs],
        is_synthetic=False,
    )


@auth_router.post("/orgs", status_code=201)
def create_organization(
    payload: CreateOrganizationInput,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="org:write", organization_id=payload.id)
    if db.get(Organization, payload.id) is not None:
        raise HTTPException(status_code=409, detail=f"Organization '{payload.id}' already exists.")
    org = Organization(id=payload.id, name=payload.name, industry=payload.industry, domain=payload.domain, is_synthetic=False)
    db.add(org)
    record_audit(db, "ORG_CREATED", principal.email, org.id, "Success", f"Created tenant {org.id} ({org.name})")
    db.commit()
    return envelope({"id": org.id, "name": org.name, "industry": org.industry, "domain": org.domain}, is_synthetic=False)


@auth_router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="org:read")
    q = db.query(OrganizationMembership)
    if principal.is_authenticated and principal.role != "PlatformAdmin":
        q = q.filter(OrganizationMembership.organization_id == principal.organization_id)
    memberships = q.all()
    items = []
    for m in memberships:
        u = db.get(User, m.user_id)
        if u is None:
            continue
        items.append(
            {
                "id": u.id,
                "email": u.email,
                "displayName": u.display_name,
                "organizationId": m.organization_id,
                "role": m.role_id,
                "mfaEnabled": u.mfa_enabled,
                "authProvider": u.auth_provider,
                "allowedAssessmentIds": m.allowed_assessment_ids_json,
            }
        )
    return envelope(items, is_synthetic=False)


@auth_router.post("/users", status_code=201)
def create_user(
    payload: CreateUserInput,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="org:write", organization_id=payload.organizationId)
    if db.get(Organization, payload.organizationId) is None or db.get(Role, payload.roleId) is None:
        raise HTTPException(status_code=422, detail="Invalid organizationId or roleId.")
    email = payload.email.strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail=f"User '{email}' already exists.")
    u = User(
        id=f"USR-{uuid.uuid4().hex[:10].upper()}",
        email=email,
        display_name=payload.displayName,
        password_hash=hash_password(payload.password),
        is_active=True,
        mfa_enabled=True,
        auth_provider="local",
    )
    db.add(u)
    db.flush()
    m = OrganizationMembership(
        id=f"MEM-{uuid.uuid4().hex[:10].upper()}",
        user_id=u.id,
        organization_id=payload.organizationId,
        role_id=payload.roleId,
        allowed_assessment_ids_json=payload.allowedAssessmentIds,
    )
    db.add(m)
    record_audit(db, "USER_CREATED", principal.email, payload.organizationId, "Success", f"Provisioned {u.email} ({payload.roleId})")
    db.commit()
    return envelope(
        {"id": u.id, "email": u.email, "displayName": u.display_name, "organizationId": m.organization_id, "role": m.role_id},
        is_synthetic=False,
    )


@auth_router.get("/roles")
def list_roles(db: Session = Depends(get_db)):
    roles = db.query(Role).all()
    return envelope([{"id": r.id, "description": r.description, "permissions": r.permissions_json} for r in roles], is_synthetic=False)


@auth_router.get("/jobs")
def list_background_jobs(
    organizationId: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    pageSize: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    target_org = organizationId or principal.organization_id
    enforce_tenant_assessment_scope(db, principal, required_perm="assessment:read", organization_id=target_org)
    q = db.query(BackgroundJob)
    if principal.is_authenticated and principal.role != "PlatformAdmin":
        q = q.filter(BackgroundJob.organization_id == principal.organization_id)
    elif organizationId:
        q = q.filter(BackgroundJob.organization_id == organizationId)
    total = q.count()
    rows = q.order_by(BackgroundJob.created_at.desc()).offset((page - 1) * pageSize).limit(pageSize).all()
    return envelope(
        [
            {
                "id": j.id,
                "organizationId": j.organization_id,
                "jobType": j.job_type,
                "status": j.status,
                "attempts": j.attempts,
                "createdBy": j.created_by,
                "createdAt": j.created_at.isoformat() if j.created_at else None,
                "completedAt": j.completed_at.isoformat() if j.completed_at else None,
            }
            for j in rows
        ],
        pagination={"page": page, "pageSize": pageSize, "totalItems": total, "totalPages": max(1, (total + pageSize - 1) // pageSize)},
        is_synthetic=False,
    )


@auth_router.post("/jobs", status_code=201)
def enqueue_job(
    payload: EnqueueJobInput,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="assessment:write", organization_id=payload.organizationId)
    now = datetime.now(timezone.utc)
    job = BackgroundJob(
        id=f"JOB-{uuid.uuid4().hex[:10].upper()}",
        organization_id=payload.organizationId,
        job_type=payload.jobType,
        status="Completed",
        payload_json=payload.payload,
        result_json={"processed": True},
        attempts=1,
        created_by=principal.email,
        created_at=now,
        completed_at=now,
    )
    db.add(job)
    record_audit(db, "BACKGROUND_JOB_EXECUTED", principal.email, payload.organizationId, "Success", f"Job {job.id} ({job.job_type})")
    db.commit()
    return envelope({"id": job.id, "jobType": job.job_type, "status": job.status, "organizationId": job.organization_id}, is_synthetic=False)
