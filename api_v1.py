"""面向手机端与管理端的 /api/v1 业务接口。"""
import datetime
import os
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

import database
import security
import services

router = APIRouter(prefix="/api/v1", tags=["v1"])


# ── Pydantic 请求模型 ───────────────────────────────────────────
class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=72)
    phone: str | None = Field(default=None, max_length=32)


class LoginRequest(BaseModel):
    account: str
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class DemoLoginRequest(BaseModel):
    account: str = "admin"  # admin / member


class HomeCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    mode: str = database.HOME_MODE_PERSONAL


class JoinHomeRequest(BaseModel):
    code: str


class PolicyUpdateRequest(BaseModel):
    medium_risk_policy: str


class GatewayCreateRequest(BaseModel):
    home_id: int
    name: str = Field(min_length=1, max_length=100)
    gateway_uid: str | None = None
    adapter_type: str = "mock"


class DeviceDiscoverRequest(BaseModel):
    home_id: int
    gateway_id: int | None = None


class DeviceCreateRequest(BaseModel):
    home_id: int
    device_id: str | None = None
    name: str = Field(min_length=1, max_length=100)
    device_type: str = "Unknown"
    room: str = ""
    ip_address: str | None = None
    binding_source: str = database.BINDING_SOURCE_ADMIN_ASSIGN
    assign_to_user_id: int | None = None


class RestrictRequest(BaseModel):
    reason: str
    restriction_type: str = database.RESTRICTION_RISK_LIMIT


class AssignDeviceRequest(BaseModel):
    user_id: int


class RestrictionRequestCreate(BaseModel):
    request_type: str
    reason: str


class RiskEventRequest(BaseModel):
    risk_level: str
    reason: str
    confidence: float | None = None
    alert_type: str | None = None
    countdown_seconds: int | None = None


class IsolationReleaseRequest(BaseModel):
    reason: str
    confirm: bool = False
    confirm_high_risk: bool = False


class IsolationReleaseRequestCreate(BaseModel):
    reason: str


class InviteCodeCreateRequest(BaseModel):
    home_id: int
    expires_minutes: int | None = 1440
    max_uses: int = 1


class ClaimCodeCreateRequest(BaseModel):
    home_id: int
    device_id: str
    expires_minutes: int | None = 1440
    max_uses: int = 1


class CodeRedeemRequest(BaseModel):
    code: str


class ApprovalActionRequest(BaseModel):
    reason: str | None = None


class DemoInjectRequest(BaseModel):
    scenario: str
    home_id: int


# ── 序列化 ──────────────────────────────────────────────────────
def _iso(value):
    return value.isoformat() if value else None


def ser_user(user: database.User):
    return {
        "id": user.id,
        "username": user.username,
        "phone": user.phone,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": _iso(user.created_at),
    }


def ser_home(home: database.Home, role=None):
    return {
        "id": home.id,
        "name": home.name,
        "mode": home.mode,
        "owner_id": home.owner_id,
        "medium_risk_policy": home.medium_risk_policy,
        "role": role,
        "created_at": _iso(home.created_at),
        "updated_at": _iso(home.updated_at),
    }


def ser_gateway(gateway: database.Gateway):
    return {
        "id": gateway.id,
        "home_id": gateway.home_id,
        "name": gateway.name,
        "gateway_uid": gateway.gateway_uid,
        "adapter_type": gateway.adapter_type,
        "status": gateway.status,
        "last_seen": _iso(gateway.last_seen),
        "created_at": _iso(gateway.created_at),
    }


def ser_device(device: database.Device):
    return {
        "id": device.id,
        "device_id": device.device_id,
        "home_id": device.home_id,
        "gateway_id": device.gateway_id,
        "name": device.name,
        "device_type": device.device_type,
        "room": device.room,
        "ip_address": device.ip_address,
        "binding_status": device.binding_status,
        "binding_source": device.binding_source,
        "protection_status": device.protection_status,
        "risk_level": device.risk_level,
        "restriction_type": device.restriction_type,
        "restriction_reason": device.restriction_reason,
        "owner_user_id": device.owner_user_id,
        "created_at": _iso(device.created_at),
        "updated_at": _iso(device.updated_at),
    }


def ser_code(db: Session, code: database.AccessCode):
    device_public_id = None
    if code.device_id:
        dev = db.get(database.Device, code.device_id)
        device_public_id = dev.device_id if dev else None
    return {
        "id": code.id,
        "code": code.code,
        "code_type": code.code_type,
        "home_id": code.home_id,
        "device_id": device_public_id,
        "expires_at": _iso(code.expires_at),
        "max_uses": code.max_uses,
        "used_count": code.used_count,
        "status": code.status,
        "created_at": _iso(code.created_at),
    }


def ser_approval(db: Session, req: database.ApprovalRequest):
    device = db.get(database.Device, req.device_id)
    applicant = db.get(database.User, req.applicant_id)
    return {
        "id": req.id,
        "home_id": req.home_id,
        "device_id": device.device_id if device else None,
        "device_name": device.name if device else None,
        "applicant_id": req.applicant_id,
        "applicant_username": applicant.username if applicant else None,
        "request_type": req.request_type,
        "status": req.status,
        "reason": req.reason,
        "decision_reason": req.decision_reason,
        "decided_by": req.decided_by,
        "decided_at": _iso(req.decided_at),
        "execution_status": req.execution_status,
        "execution_error": req.execution_error,
        "expires_at": _iso(req.expires_at),
        "created_at": _iso(req.created_at),
        "updated_at": _iso(req.updated_at),
    }


def ser_alert(db: Session, alert: database.Alert):
    device = db.get(database.Device, alert.device_id)
    return {
        "id": alert.id,
        "home_id": alert.home_id,
        "device_id": device.device_id if device else None,
        "device_name": device.name if device else None,
        "alert_type": alert.alert_type,
        "severity": alert.severity,
        "confidence": alert.confidence,
        "description": alert.description,
        "status": alert.status,
        "created_at": _iso(alert.created_at),
        "updated_at": _iso(alert.updated_at),
        "resolved_at": _iso(alert.resolved_at),
    }


def ser_isolation(db: Session, record: database.IsolationRecord):
    device = db.get(database.Device, record.device_id)
    return {
        "id": record.id,
        "home_id": record.home_id,
        "device_id": device.device_id if device else None,
        "device_name": device.name if device else None,
        "trigger_type": record.trigger_type,
        "status": record.status,
        "reason": record.reason,
        "requested_by": record.requested_by,
        "approved_by": record.approved_by,
        "countdown_until": _iso(record.countdown_until),
        "cooldown_until": _iso(record.cooldown_until),
        "started_at": _iso(record.started_at),
        "ended_at": _iso(record.ended_at),
        "created_at": _iso(record.created_at),
    }


def ser_notification(notification: database.Notification):
    return {
        "id": notification.id,
        "user_id": notification.user_id,
        "home_id": notification.home_id,
        "title": notification.title,
        "body": notification.body,
        "notif_type": notification.notif_type,
        "related_type": notification.related_type,
        "related_id": notification.related_id,
        "read_at": _iso(notification.read_at),
        "created_at": _iso(notification.created_at),
    }


def ser_audit(log: database.AuditLog):
    return {
        "id": log.id,
        "home_id": log.home_id,
        "actor_id": log.actor_id,
        "actor_type": log.actor_type,
        "action": log.action,
        "target_type": log.target_type,
        "target_id": log.target_id,
        "detail": log.detail,
        "created_at": _iso(log.created_at),
    }


# ── 通用辅助 ────────────────────────────────────────────────────
def _device_or_404(db: Session, device_id: str) -> database.Device:
    device = db.query(database.Device).filter(database.Device.device_id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


def _home_or_404(db: Session, home_id: int) -> database.Home:
    home = db.get(database.Home, home_id)
    if not home:
        raise HTTPException(status_code=404, detail="Home not found")
    return home


def _device_home_access(db: Session, user: database.User, device: database.Device):
    if not device.home_id:
        raise HTTPException(status_code=400, detail="Device is not attached to a home")
    membership = security.require_home_access(db, user, device.home_id)
    return membership, security.is_home_admin(user, membership)


def _auth_payload(user: database.User):
    return {
        "user": ser_user(user),
        "access_token": security.create_access_token(user.id),
        "refresh_token": security.create_refresh_token(user.id),
        "token_type": "bearer",
    }


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


# ── 认证 ────────────────────────────────────────────────────────
@router.post("/auth/register")
def register(req: RegisterRequest, db: Session = Depends(database.get_db)):
    if db.query(database.User).filter(database.User.username == req.username).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    if req.phone and db.query(database.User).filter(database.User.phone == req.phone).first():
        raise HTTPException(status_code=409, detail="Phone already exists")
    user = database.User(
        username=req.username,
        phone=req.phone,
        password_hash=security.hash_password(req.password),
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _auth_payload(user)


@router.post("/auth/login")
def login(req: LoginRequest, db: Session = Depends(database.get_db)):
    user = db.query(database.User).filter(
        or_(database.User.username == req.account, database.User.phone == req.account)
    ).first()
    if not user or not security.verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid account or password")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="User is inactive")
    return _auth_payload(user)


@router.post("/auth/refresh")
def refresh(req: RefreshRequest, db: Session = Depends(database.get_db)):
    payload = security.decode_token(req.refresh_token, "refresh")
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid token subject")
    user = db.get(database.User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return {
        "access_token": security.create_access_token(user.id),
        "refresh_token": security.create_refresh_token(user.id),
        "token_type": "bearer",
    }


@router.post("/auth/demo-login")
def demo_login(req: DemoLoginRequest, db: Session = Depends(database.get_db)):
    enabled = os.environ.get("SAGE_DEMO_LOGIN", "1").lower() in ("1", "true", "yes", "on")
    if not enabled:
        raise HTTPException(status_code=403, detail="Demo login is disabled")
    account = req.account.lower()
    if account not in ("admin", "member"):
        raise HTTPException(status_code=400, detail="account must be 'admin' or 'member'")
    username = f"demo_{account}"
    user = db.query(database.User).filter(database.User.username == username).first()
    if not user:
        user = database.User(
            username=username,
            password_hash=security.hash_password(f"{username}-demo-password"),
            role="user",
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    return _auth_payload(user)


@router.get("/auth/me")
def me(user: database.User = Depends(security.get_current_user), db: Session = Depends(database.get_db)):
    memberships = db.query(database.Membership).filter(database.Membership.user_id == user.id).all()
    homes = []
    for m in memberships:
        home = db.get(database.Home, m.home_id)
        if home:
            homes.append(ser_home(home, m.role))
    return {"user": ser_user(user), "homes": homes}


# ── 家庭 / 组织 ─────────────────────────────────────────────────
@router.post("/homes")
def create_home(req: HomeCreateRequest, user: database.User = Depends(security.get_current_user),
                db: Session = Depends(database.get_db)):
    if req.mode not in (database.HOME_MODE_PERSONAL, database.HOME_MODE_MANAGED):
        raise HTTPException(status_code=400, detail="mode must be personal or managed")
    home = database.Home(name=req.name, mode=req.mode, owner_id=user.id)
    db.add(home)
    db.flush()
    db.add(database.Membership(user_id=user.id, home_id=home.id, role=database.HOME_ROLE_OWNER))
    services.audit(db, "home_created", "home", home.id, home.id, user.id, "user", f"mode={home.mode}")
    db.commit()
    db.refresh(home)
    return ser_home(home, database.HOME_ROLE_OWNER)


@router.get("/homes")
def list_homes(user: database.User = Depends(security.get_current_user),
               db: Session = Depends(database.get_db)):
    memberships = db.query(database.Membership).filter(database.Membership.user_id == user.id).all()
    result = []
    for m in memberships:
        home = db.get(database.Home, m.home_id)
        if home:
            result.append(ser_home(home, m.role))
    return result


@router.post("/homes/join")
def join_home(req: JoinHomeRequest, user: database.User = Depends(security.get_current_user),
              db: Session = Depends(database.get_db)):
    return _redeem_code(db, user, req.code)


@router.post("/homes/{home_id}/upgrade")
def upgrade_home(home_id: int, user: database.User = Depends(security.get_current_user),
                 db: Session = Depends(database.get_db)):
    home = _home_or_404(db, home_id)
    membership = security.get_membership(db, user.id, home_id)
    if user.role != "platform_admin" and (not membership or membership.role != database.HOME_ROLE_OWNER):
        raise HTTPException(status_code=403, detail="Only home owner can upgrade mode")
    if home.mode == database.HOME_MODE_PERSONAL:
        home.mode = database.HOME_MODE_MANAGED
        home.updated_at = _now()
        services.audit(db, "home_upgraded_to_managed", "home", home.id, home.id, user.id, "user")
        db.commit()
        db.refresh(home)
    return ser_home(home, membership.role if membership else "platform_admin")


@router.post("/homes/{home_id}/policy")
def update_policy(home_id: int, req: PolicyUpdateRequest,
                  user: database.User = Depends(security.get_current_user),
                  db: Session = Depends(database.get_db)):
    home = _home_or_404(db, home_id)
    security.require_home_admin(db, user, home_id)
    if req.medium_risk_policy not in (
        database.MEDIUM_POLICY_AUTO_FALLBACK, database.MEDIUM_POLICY_ADMIN_APPROVAL
    ):
        raise HTTPException(status_code=400, detail="Invalid medium_risk_policy")
    home.medium_risk_policy = req.medium_risk_policy
    home.updated_at = _now()
    services.audit(db, "home_policy_updated", "home", home.id, home.id, user.id, "user",
                   f"medium_risk_policy={home.medium_risk_policy}")
    db.commit()
    db.refresh(home)
    return ser_home(home)


@router.get("/homes/{home_id}/members")
def list_home_members(home_id: int, user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    security.require_home_access(db, user, home_id)
    rows = db.query(database.Membership).filter(database.Membership.home_id == home_id).all()
    result = []
    for m in rows:
        u = db.get(database.User, m.user_id)
        if u:
            result.append({
                "user_id": u.id,
                "username": u.username,
                "phone": u.phone,
                "role": m.role,
                "joined_at": _iso(m.created_at),
            })
    return result


# ── 网关 ────────────────────────────────────────────────────────
@router.post("/gateways")
def create_gateway(req: GatewayCreateRequest,
                   user: database.User = Depends(security.get_current_user),
                   db: Session = Depends(database.get_db)):
    _home_or_404(db, req.home_id)
    security.require_home_admin(db, user, req.home_id)
    if req.adapter_type not in ("mock", "real"):
        raise HTTPException(status_code=400, detail="adapter_type must be mock or real")
    gateway_uid = req.gateway_uid or f"gw-{req.home_id}-{secrets.token_hex(4)}"
    if db.query(database.Gateway).filter(database.Gateway.gateway_uid == gateway_uid).first():
        raise HTTPException(status_code=409, detail="gateway_uid already exists")
    gateway = database.Gateway(
        home_id=req.home_id,
        name=req.name,
        gateway_uid=gateway_uid,
        adapter_type=req.adapter_type,
        status="online",
    )
    db.add(gateway)
    db.flush()
    services.audit(db, "gateway_bound", "gateway", gateway.id, req.home_id, user.id, "user",
                   gateway_uid)
    db.commit()
    db.refresh(gateway)
    return ser_gateway(gateway)


@router.get("/gateways")
def list_gateways(home_id: int = Query(...), user: database.User = Depends(security.get_current_user),
                  db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    security.require_home_access(db, user, home_id)
    rows = db.query(database.Gateway).filter(database.Gateway.home_id == home_id).all()
    return [ser_gateway(g) for g in rows]


@router.post("/gateways/{gateway_id}/heartbeat")
def gateway_heartbeat(gateway_id: int, user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    gateway = db.get(database.Gateway, gateway_id)
    if not gateway:
        raise HTTPException(status_code=404, detail="Gateway not found")
    security.require_home_access(db, user, gateway.home_id)
    gateway.status = "online"
    gateway.last_seen = _now()
    db.commit()
    return ser_gateway(gateway)


# ── 设备 ────────────────────────────────────────────────────────
@router.get("/devices")
def list_devices(home_id: int = Query(...), binding_status: str | None = None,
                 user: database.User = Depends(security.get_current_user),
                 db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    membership = security.require_home_access(db, user, home_id)
    is_admin = security.is_home_admin(user, membership)
    query = db.query(database.Device).filter(database.Device.home_id == home_id)
    if not is_admin:
        query = query.filter(or_(
            database.Device.owner_user_id == user.id,
            database.Device.owner_user_id.is_(None),
        ))
    if binding_status:
        query = query.filter(database.Device.binding_status == binding_status)
    return [ser_device(d) for d in query.order_by(database.Device.id.asc()).all()]


@router.post("/devices/discover")
def discover_devices(req: DeviceDiscoverRequest,
                     user: database.User = Depends(security.get_current_user),
                     db: Session = Depends(database.get_db)):
    _home_or_404(db, req.home_id)
    security.require_home_access(db, user, req.home_id)
    if req.gateway_id:
        gateway = db.get(database.Gateway, req.gateway_id)
        if not gateway or gateway.home_id != req.home_id:
            raise HTTPException(status_code=404, detail="Gateway not found in this home")
    else:
        gateway = db.query(database.Gateway).filter(
            database.Gateway.home_id == req.home_id
        ).order_by(database.Gateway.id.asc()).first()
    if not gateway:
        raise HTTPException(status_code=400, detail="请先绑定网关")
    try:
        adapter = services.get_gateway_adapter(gateway)
        discovered = adapter.discover_devices(req.home_id, gateway.gateway_uid)
    except ValueError as exc:
        raise HTTPException(status_code=501, detail=str(exc))

    results = []
    for item in discovered:
        device = db.query(database.Device).filter(
            database.Device.device_id == item["device_id"]
        ).first()
        if not device:
            device = database.Device(
                device_id=item["device_id"],
                home_id=req.home_id,
                gateway_id=gateway.id,
                name=item["name"],
                device_type=item["device_type"],
                room=item["room"],
                ip_address=item["ip_address"],
                binding_status=database.BINDING_UNCLAIMED,
                binding_source=database.BINDING_SOURCE_SELF_CLAIM,
                protection_status=database.PROTECTION_UNPROTECTED,
                risk_level=database.RISK_LOW,
                restriction_type=database.RESTRICTION_NONE,
            )
            db.add(device)
            db.flush()
            services.audit(db, "device_discovered", "device", device.id, req.home_id,
                           user.id, "user", device.device_id)
        results.append(device)
    db.commit()
    for d in results:
        db.refresh(d)
    return [ser_device(d) for d in results]


@router.post("/devices")
def create_device(req: DeviceCreateRequest,
                  user: database.User = Depends(security.get_current_user),
                  db: Session = Depends(database.get_db)):
    _home_or_404(db, req.home_id)
    security.require_home_admin(db, user, req.home_id)
    if req.binding_source not in (
        database.BINDING_SOURCE_SELF_CLAIM,
        database.BINDING_SOURCE_ADMIN_ASSIGN,
        database.BINDING_SOURCE_DEMO,
    ):
        raise HTTPException(status_code=400, detail="Invalid binding_source")
    if req.assign_to_user_id is not None:
        assignee = db.get(database.User, req.assign_to_user_id)
        if not assignee:
            raise HTTPException(status_code=404, detail="Assigned user not found")
        if not security.get_membership(db, req.assign_to_user_id, req.home_id):
            raise HTTPException(status_code=400, detail="Assigned user is not a member of this home")
    device_id = req.device_id or f"dev-{secrets.token_hex(4)}"
    if db.query(database.Device).filter(database.Device.device_id == device_id).first():
        raise HTTPException(status_code=409, detail="device_id already exists")
    pending = req.assign_to_user_id is not None
    device = database.Device(
        device_id=device_id,
        home_id=req.home_id,
        name=req.name,
        device_type=req.device_type,
        room=req.room,
        ip_address=req.ip_address,
        binding_status=(database.BINDING_PENDING_CONFIRM if pending else database.BINDING_UNCLAIMED),
        binding_source=req.binding_source,
        protection_status=database.PROTECTION_UNPROTECTED,
        risk_level=database.RISK_LOW,
        restriction_type=database.RESTRICTION_NONE,
        owner_user_id=req.assign_to_user_id,
    )
    db.add(device)
    db.flush()
    services.audit(db, "device_created", "device", device.id, req.home_id, user.id, "user",
                   device.device_id)
    if req.assign_to_user_id:
        services.notify(db, req.assign_to_user_id, "管理员已分配设备",
                        f"设备 {device.name} 已分配给您，请确认加入", "device",
                        req.home_id, "device", device.id)
    db.commit()
    db.refresh(device)
    return ser_device(device)


@router.get("/devices/{device_id}")
def get_device(device_id: str, user: database.User = Depends(security.get_current_user),
               db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _device_home_access(db, user, device)
    return ser_device(device)


@router.post("/devices/{device_id}/claim")
def claim_device(device_id: str, user: database.User = Depends(security.get_current_user),
                 db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    membership, is_admin = _device_home_access(db, user, device)
    if device.binding_status == database.BINDING_BOUND:
        raise HTTPException(status_code=400, detail="Device is already bound")
    if device.restriction_type != database.RESTRICTION_NONE or device.protection_status == database.PROTECTION_RESTRICTED:
        raise HTTPException(status_code=400, detail="设备当前受限，请提交受限设备申请")
    device.binding_status = database.BINDING_BOUND
    device.binding_source = database.BINDING_SOURCE_SELF_CLAIM
    device.protection_status = database.PROTECTION_PROTECTED
    device.owner_user_id = user.id
    device.updated_at = _now()
    services.audit(db, "device_claimed", "device", device.id, device.home_id, user.id, "user",
                   device.device_id)
    services.notify_home_admins(db, device.home_id, "设备已认领",
                                f"{user.username} 认领了设备 {device.name}", "device",
                                "device", device.id)
    db.commit()
    db.refresh(device)
    return ser_device(device)


@router.post("/devices/{device_id}/confirm")
def confirm_device(device_id: str, user: database.User = Depends(security.get_current_user),
                   db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    membership, is_admin = _device_home_access(db, user, device)
    if device.binding_status != database.BINDING_PENDING_CONFIRM:
        raise HTTPException(status_code=400, detail="Device is not pending confirmation")
    if not is_admin and device.owner_user_id is not None and device.owner_user_id != user.id:
        raise HTTPException(status_code=403, detail="该设备未分配给当前用户")
    device.binding_status = database.BINDING_BOUND
    device.protection_status = database.PROTECTION_PROTECTED
    if device.owner_user_id is None:
        device.owner_user_id = user.id
    device.updated_at = _now()
    services.audit(db, "device_confirmed", "device", device.id, device.home_id, user.id, "user",
                   device.device_id)
    services.notify_home_admins(db, device.home_id, "设备已确认加入",
                                f"{user.username} 已确认设备 {device.name}", "device",
                                "device", device.id)
    db.commit()
    db.refresh(device)
    return ser_device(device)


@router.post("/devices/{device_id}/assign")
def assign_device(device_id: str, req: AssignDeviceRequest,
                  user: database.User = Depends(security.get_current_user),
                  db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _membership, is_admin = _device_home_access(db, user, device)
    if not is_admin:
        raise HTTPException(status_code=403, detail="Home admin permission required")
    assignee = db.get(database.User, req.user_id)
    if not assignee:
        raise HTTPException(status_code=404, detail="Assigned user not found")
    if not security.get_membership(db, req.user_id, device.home_id):
        raise HTTPException(status_code=400, detail="Assigned user is not a member of this home")
    device.owner_user_id = req.user_id
    device.binding_source = database.BINDING_SOURCE_ADMIN_ASSIGN
    if device.binding_status == database.BINDING_UNCLAIMED:
        device.binding_status = database.BINDING_PENDING_CONFIRM
    device.updated_at = _now()
    services.audit(db, "device_assigned", "device", device.id, device.home_id, user.id, "user",
                   f"assigned_to={req.user_id}")
    services.notify(db, req.user_id, "管理员已分配设备",
                    f"设备 {device.name} 已分配给您，请确认加入", "device",
                    device.home_id, "device", device.id)
    db.commit()
    db.refresh(device)
    return ser_device(device)


@router.post("/devices/{device_id}/restrict")
def restrict_device(device_id: str, req: RestrictRequest,
                    user: database.User = Depends(security.get_current_user),
                    db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _membership, is_admin = _device_home_access(db, user, device)
    if not is_admin:
        raise HTTPException(status_code=403, detail="Home admin permission required")
    if req.restriction_type not in (database.RESTRICTION_TYPE_LIMIT, database.RESTRICTION_RISK_LIMIT):
        raise HTTPException(status_code=400, detail="Invalid restriction_type")
    if not req.reason or not req.reason.strip():
        raise HTTPException(status_code=400, detail="reason is required")
    device.restriction_type = req.restriction_type
    device.restriction_reason = req.reason.strip()
    device.protection_status = database.PROTECTION_RESTRICTED
    device.updated_at = _now()
    services.audit(db, "device_restricted", "device", device.id, device.home_id, user.id, "user",
                   f"{req.restriction_type}: {req.reason}")
    services.notify_device_owner(db, device, "设备已被限制",
                                 f"{device.name} 已被管理员限制：{req.reason}", "device",
                                 "device", device.id)
    db.commit()
    db.refresh(device)
    return ser_device(device)


@router.post("/devices/{device_id}/restriction-requests")
def create_restriction_request(device_id: str, req: RestrictionRequestCreate,
                               user: database.User = Depends(security.get_current_user),
                               db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _device_home_access(db, user, device)
    home = _home_or_404(db, device.home_id)
    try:
        approval = services.create_approval_request(
            db, home, device, user, req.request_type, req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(approval)
    return ser_approval(db, approval)


@router.post("/devices/{device_id}/risk-events")
def create_risk_event(device_id: str, req: RiskEventRequest,
                      user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _membership, is_admin = _device_home_access(db, user, device)
    if not is_admin:
        raise HTTPException(status_code=403, detail="Home admin permission required")
    try:
        result = services.handle_risk_event(
            db, device, req.risk_level, req.reason,
            confidence=req.confidence, alert_type=req.alert_type,
            countdown_seconds=req.countdown_seconds, actor_id=user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    payload = {
        "action": result["action"],
        "alert": ser_alert(db, result["alert"]),
        "isolation": ser_isolation(db, result["isolation"]) if result.get("isolation") else None,
        "approval": ser_approval(db, result["approval"]) if result.get("approval") else None,
    }
    if result.get("countdown_until"):
        payload["countdown_until"] = _iso(result["countdown_until"])
    return payload


@router.post("/devices/{device_id}/isolation/confirm")
def confirm_isolation(device_id: str, user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _device_home_access(db, user, device)
    try:
        record = services.confirm_pending_isolation(db, device, user)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(record)
    return ser_isolation(db, record)


@router.post("/devices/{device_id}/isolation/cancel")
def cancel_isolation(device_id: str, user: database.User = Depends(security.get_current_user),
                     db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _membership, is_admin = _device_home_access(db, user, device)
    try:
        record = services.cancel_pending_isolation(db, device, user, is_admin=is_admin)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(record)
    return ser_isolation(db, record)


@router.post("/devices/{device_id}/isolation/release")
def release_isolation(device_id: str, req: IsolationReleaseRequest,
                      user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _membership, is_admin = _device_home_access(db, user, device)
    try:
        record = services.release_isolation_direct(
            db, device, user, is_admin, req.reason, req.confirm, req.confirm_high_risk)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(record)
    return ser_isolation(db, record)


@router.post("/devices/{device_id}/isolation/release-requests")
def create_release_request(device_id: str, req: IsolationReleaseRequestCreate,
                           user: database.User = Depends(security.get_current_user),
                           db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _device_home_access(db, user, device)
    home = _home_or_404(db, device.home_id)
    try:
        approval = services.create_approval_request(
            db, home, device, user, database.APPROVAL_ISOLATION_RELEASE, req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(approval)
    return ser_approval(db, approval)


@router.get("/devices/{device_id}/isolation-records")
def list_isolation_records(device_id: str, user: database.User = Depends(security.get_current_user),
                           db: Session = Depends(database.get_db)):
    device = _device_or_404(db, device_id)
    _device_home_access(db, user, device)
    rows = db.query(database.IsolationRecord).filter(
        database.IsolationRecord.device_id == device.id
    ).order_by(database.IsolationRecord.id.desc()).all()
    return [ser_isolation(db, r) for r in rows]


# ── 邀请码 / 认领码 ─────────────────────────────────────────────
@router.post("/codes/invite")
def create_invite_code(req: InviteCodeCreateRequest,
                       user: database.User = Depends(security.get_current_user),
                       db: Session = Depends(database.get_db)):
    _home_or_404(db, req.home_id)
    security.require_home_admin(db, user, req.home_id)
    expires_at = (_now() + datetime.timedelta(minutes=req.expires_minutes)
                  if req.expires_minutes is not None else None)
    code = database.AccessCode(
        code=services.generate_access_code(db, "INV"),
        code_type=database.CODE_TYPE_INVITE,
        home_id=req.home_id,
        created_by=user.id,
        expires_at=expires_at,
        max_uses=max(1, req.max_uses),
        status=database.CODE_STATUS_ACTIVE,
    )
    db.add(code)
    db.flush()
    services.audit(db, "invite_code_created", "code", code.id, req.home_id, user.id, "user")
    db.commit()
    db.refresh(code)
    return ser_code(db, code)


@router.post("/codes/claim")
def create_claim_code(req: ClaimCodeCreateRequest,
                      user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    _home_or_404(db, req.home_id)
    security.require_home_admin(db, user, req.home_id)
    device = _device_or_404(db, req.device_id)
    if device.home_id != req.home_id:
        raise HTTPException(status_code=400, detail="Device does not belong to this home")
    expires_at = (_now() + datetime.timedelta(minutes=req.expires_minutes)
                  if req.expires_minutes is not None else None)
    code = database.AccessCode(
        code=services.generate_access_code(db, "CLM"),
        code_type=database.CODE_TYPE_CLAIM,
        home_id=req.home_id,
        device_id=device.id,
        created_by=user.id,
        expires_at=expires_at,
        max_uses=max(1, req.max_uses),
        status=database.CODE_STATUS_ACTIVE,
    )
    db.add(code)
    db.flush()
    services.audit(db, "claim_code_created", "code", code.id, req.home_id, user.id, "user",
                   device.device_id)
    db.commit()
    db.refresh(code)
    return ser_code(db, code)


def _redeem_code(db: Session, user: database.User, raw_code: str):
    code = db.query(database.AccessCode).filter(database.AccessCode.code == raw_code).first()
    if not code:
        raise HTTPException(status_code=404, detail="Code not found")
    now = _now()
    if code.status != database.CODE_STATUS_ACTIVE:
        raise HTTPException(status_code=400, detail="Code is no longer active")
    if code.expires_at and now >= code.expires_at:
        code.status = database.CODE_STATUS_EXPIRED
        db.commit()
        raise HTTPException(status_code=400, detail="Code has expired")
    if code.used_count >= code.max_uses:
        code.status = database.CODE_STATUS_USED
        db.commit()
        raise HTTPException(status_code=400, detail="Code usage limit reached")

    if code.code_type == database.CODE_TYPE_INVITE:
        home = _home_or_404(db, code.home_id)
        membership = security.get_membership(db, user.id, home.id)
        if not membership:
            membership = database.Membership(
                user_id=user.id, home_id=home.id, role=database.HOME_ROLE_MEMBER)
            db.add(membership)
            services.audit(db, "home_joined", "home", home.id, home.id, user.id, "user",
                           f"via code {code.code}")
            services.notify_home_admins(db, home.id, "新成员加入家庭",
                                        f"{user.username} 通过邀请码加入 {home.name}", "home",
                                        "home", home.id)
        code.used_count += 1
        if code.used_count >= code.max_uses:
            code.status = database.CODE_STATUS_USED
        db.commit()
        db.refresh(membership)
        return {"type": "invite", "home": ser_home(home, membership.role),
                "membership": {"home_id": home.id, "role": membership.role}}

    if code.code_type == database.CODE_TYPE_CLAIM:
        device = db.get(database.Device, code.device_id) if code.device_id else None
        if not device:
            raise HTTPException(status_code=404, detail="Device not found")
        membership = security.get_membership(db, user.id, code.home_id)
        if not membership and user.role != "platform_admin":
            raise HTTPException(status_code=403, detail="请先加入该家庭后再认领设备")
        if device.restriction_type != database.RESTRICTION_NONE or device.protection_status == database.PROTECTION_RESTRICTED:
            raise HTTPException(status_code=400, detail="设备当前受限，请提交受限设备申请")
        if device.binding_status == database.BINDING_BOUND and device.owner_user_id not in (None, user.id):
            raise HTTPException(status_code=400, detail="Device is already bound to another user")
        device.binding_status = database.BINDING_BOUND
        device.protection_status = database.PROTECTION_PROTECTED
        device.owner_user_id = user.id
        if device.binding_source == database.BINDING_SOURCE_SELF_CLAIM:
            device.binding_source = database.BINDING_SOURCE_ADMIN_ASSIGN
        device.updated_at = now
        code.used_count += 1
        if code.used_count >= code.max_uses:
            code.status = database.CODE_STATUS_USED
        services.audit(db, "device_claimed_by_code", "device", device.id, device.home_id,
                       user.id, "user", code.code)
        services.notify_home_admins(db, device.home_id, "设备已被认领",
                                    f"{user.username} 通过认领码绑定了 {device.name}", "device",
                                    "device", device.id)
        db.commit()
        db.refresh(device)
        return {"type": "claim", "device": ser_device(device)}

    raise HTTPException(status_code=400, detail="Unsupported code type")


@router.post("/codes/redeem")
def redeem_code(req: CodeRedeemRequest, user: database.User = Depends(security.get_current_user),
                db: Session = Depends(database.get_db)):
    return _redeem_code(db, user, req.code)


@router.get("/codes")
def list_codes(home_id: int = Query(...), user: database.User = Depends(security.get_current_user),
               db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    security.require_home_admin(db, user, home_id)
    rows = db.query(database.AccessCode).filter(
        database.AccessCode.home_id == home_id
    ).order_by(database.AccessCode.id.desc()).all()
    return [ser_code(db, c) for c in rows]


# ── 审批 ────────────────────────────────────────────────────────
@router.get("/approvals")
def list_approvals(home_id: int = Query(...), status: str | None = None,
                   user: database.User = Depends(security.get_current_user),
                   db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    membership = security.require_home_access(db, user, home_id)
    services.process_due_tasks(db)
    is_admin = security.is_home_admin(user, membership)
    query = db.query(database.ApprovalRequest).filter(database.ApprovalRequest.home_id == home_id)
    if not is_admin:
        query = query.filter(database.ApprovalRequest.applicant_id == user.id)
    if status:
        query = query.filter(database.ApprovalRequest.status == status)
    rows = query.order_by(database.ApprovalRequest.id.desc()).all()
    return [ser_approval(db, r) for r in rows]


@router.post("/approvals/{approval_id}/approve")
def approve_approval(approval_id: int, req: ApprovalActionRequest | None = None,
                     user: database.User = Depends(security.get_current_user),
                     db: Session = Depends(database.get_db)):
    approval = db.get(database.ApprovalRequest, approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    security.require_home_admin(db, user, approval.home_id)
    try:
        services.approve_request(db, approval, user, req.reason if req else None)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(approval)
    return ser_approval(db, approval)


@router.post("/approvals/{approval_id}/reject")
def reject_approval(approval_id: int, req: ApprovalActionRequest | None = None,
                    user: database.User = Depends(security.get_current_user),
                    db: Session = Depends(database.get_db)):
    approval = db.get(database.ApprovalRequest, approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    security.require_home_admin(db, user, approval.home_id)
    try:
        services.reject_request(db, approval, user, req.reason if req else None)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(approval)
    return ser_approval(db, approval)


@router.post("/approvals/{approval_id}/withdraw")
def withdraw_approval(approval_id: int,
                      user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    approval = db.get(database.ApprovalRequest, approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    try:
        services.withdraw_request(db, approval, user)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(approval)
    return ser_approval(db, approval)


# ── 告警 ────────────────────────────────────────────────────────
@router.get("/alerts")
def list_alerts(home_id: int = Query(...), status: str | None = None,
                device_id: str | None = None,
                user: database.User = Depends(security.get_current_user),
                db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    security.require_home_access(db, user, home_id)
    query = db.query(database.Alert).filter(database.Alert.home_id == home_id)
    if status:
        query = query.filter(database.Alert.status == status)
    if device_id:
        device = _device_or_404(db, device_id)
        query = query.filter(database.Alert.device_id == device.id)
    rows = query.order_by(database.Alert.id.desc()).limit(200).all()
    return [ser_alert(db, a) for a in rows]


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, user: database.User = Depends(security.get_current_user),
              db: Session = Depends(database.get_db)):
    alert = db.get(database.Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    security.require_home_access(db, user, alert.home_id)
    if alert.status == database.ALERT_STATUS_RESOLVED:
        raise HTTPException(status_code=400, detail="Alert is already resolved")
    alert.status = database.ALERT_STATUS_ACKNOWLEDGED
    alert.updated_at = _now()
    services.audit(db, "alert_acknowledged", "alert", alert.id, alert.home_id, user.id, "user")
    db.commit()
    db.refresh(alert)
    return ser_alert(db, alert)


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, user: database.User = Depends(security.get_current_user),
                  db: Session = Depends(database.get_db)):
    alert = db.get(database.Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    security.require_home_access(db, user, alert.home_id)
    now = _now()
    alert.status = database.ALERT_STATUS_RESOLVED
    alert.resolved_at = now
    alert.updated_at = now
    services.audit(db, "alert_resolved", "alert", alert.id, alert.home_id, user.id, "user")
    db.commit()
    db.refresh(alert)
    return ser_alert(db, alert)


# ── 通知 ────────────────────────────────────────────────────────
@router.get("/notifications")
def list_notifications(unread_only: bool = False,
                       user: database.User = Depends(security.get_current_user),
                       db: Session = Depends(database.get_db)):
    query = db.query(database.Notification).filter(database.Notification.user_id == user.id)
    if unread_only:
        query = query.filter(database.Notification.read_at.is_(None))
    rows = query.order_by(database.Notification.id.desc()).limit(200).all()
    return [ser_notification(n) for n in rows]


@router.post("/notifications/{notification_id}/read")
def read_notification(notification_id: int,
                      user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    notification = db.get(database.Notification, notification_id)
    if not notification or notification.user_id != user.id:
        raise HTTPException(status_code=404, detail="Notification not found")
    if not notification.read_at:
        notification.read_at = _now()
        db.commit()
    return ser_notification(notification)


@router.post("/notifications/read-all")
def read_all_notifications(user: database.User = Depends(security.get_current_user),
                           db: Session = Depends(database.get_db)):
    now = _now()
    rows = db.query(database.Notification).filter(
        database.Notification.user_id == user.id,
        database.Notification.read_at.is_(None),
    ).all()
    for row in rows:
        row.read_at = now
    db.commit()
    return {"updated": len(rows)}


# ── 审计（管理端）────────────────────────────────────────────────
@router.get("/audit-logs")
def list_audit_logs(home_id: int = Query(...), limit: int = 200,
                    user: database.User = Depends(security.get_current_user),
                    db: Session = Depends(database.get_db)):
    _home_or_404(db, home_id)
    security.require_home_admin(db, user, home_id)
    rows = db.query(database.AuditLog).filter(
        database.AuditLog.home_id == home_id
    ).order_by(database.AuditLog.id.desc()).limit(min(limit, 500)).all()
    return [ser_audit(log) for log in rows]


# ── 管理端演示数据注入 ──────────────────────────────────────────
@router.post("/admin/demo/inject")
def admin_demo_inject(req: DemoInjectRequest,
                      user: database.User = Depends(security.get_current_user),
                      db: Session = Depends(database.get_db)):
    home = _home_or_404(db, req.home_id)
    security.require_home_admin(db, user, req.home_id)
    valid_scenarios = ["mirai", "ransomware", "exfiltration", "darpa"]
    if req.scenario not in valid_scenarios:
        raise HTTPException(status_code=400, detail="Invalid scenario name")
    from generate_attack_chains import generate_chains
    generate_chains(req.scenario)
    # 清理该家庭旧的演示设备，再按检测层节点同步
    old = db.query(database.Device).filter(
        database.Device.home_id == home.id,
        database.Device.binding_source == database.BINDING_SOURCE_DEMO,
    ).all()
    old_ids = [d.id for d in old]
    if old_ids:
        db.query(database.Alert).filter(database.Alert.device_id.in_(old_ids)).delete(synchronize_session=False)
        db.query(database.IsolationRecord).filter(
            database.IsolationRecord.device_id.in_(old_ids)).delete(synchronize_session=False)
        db.query(database.ApprovalRequest).filter(
            database.ApprovalRequest.device_id.in_(old_ids)).delete(synchronize_session=False)
    for d in old:
        db.delete(d)
    db.flush()
    nodes = db.query(database.DeviceNode).all()
    created = 0
    for node in nodes:
        device = database.Device(
            device_id=f"demo-{home.id}-{req.scenario}-{node.ip_address}",
            home_id=home.id,
            name=node.device_type or node.ip_address,
            device_type=node.device_type or "Unknown",
            room="演示房间",
            ip_address=node.ip_address,
            binding_status=database.BINDING_BOUND,
            binding_source=database.BINDING_SOURCE_DEMO,
            protection_status=database.PROTECTION_PROTECTED,
            risk_level=database.RISK_LOW,
            restriction_type=database.RESTRICTION_NONE,
            owner_user_id=home.owner_id,
        )
        db.add(device)
        created += 1
    services.audit(db, "demo_data_injected", "home", home.id, home.id, user.id, "user",
                   f"scenario={req.scenario}, devices={created}")
    db.commit()
    return {"status": "success", "scenario": req.scenario, "home_id": home.id,
            "demo_devices": created}
