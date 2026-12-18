"""业务服务层：模拟网关、审批状态机、风险分级隔离、审计/通知与定时任务。"""
import datetime
import hashlib
import logging
import os
import secrets
import string
import threading
import time
import traceback

import database

APPROVAL_TIMEOUT_MINUTES = int(os.environ.get("SAGE_APPROVAL_TIMEOUT_MINUTES", "1440"))
MEDIUM_COUNTDOWN_SECONDS = int(os.environ.get("SAGE_MEDIUM_COUNTDOWN_SECONDS", "60"))
RELEASE_COOLDOWN_SECONDS = int(os.environ.get("SAGE_RELEASE_COOLDOWN_SECONDS", "60"))
SCHEDULER_INTERVAL_SECONDS = float(os.environ.get("SAGE_SCHEDULER_INTERVAL_SECONDS", "1"))
TRAFFIC_ARCHIVE_INTERVAL_SECONDS = float(os.environ.get("SAGE_TRAFFIC_ARCHIVE_INTERVAL_SECONDS", "3600"))

logger = logging.getLogger("sage_shield")


def utcnow() -> datetime.datetime:
    """朴素 UTC 时间（与库内 DateTime 列口径一致，替代已弃用的 utcnow()）。"""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


# ── 审计 / 通知 ────────────────────────────────────────────────
def audit(db, action, target_type, target_id=None, home_id=None,
          actor_id=None, actor_type="user", detail=None):
    db.add(database.AuditLog(
        home_id=home_id,
        actor_id=actor_id,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        detail=detail,
    ))


def notify(db, user_id, title, body=None, notif_type="info", home_id=None,
           related_type=None, related_id=None):
    if not user_id:
        return
    db.add(database.Notification(
        user_id=user_id,
        home_id=home_id,
        title=title,
        body=body,
        notif_type=notif_type,
        related_type=related_type,
        related_id=related_id,
    ))


def home_admin_ids(db, home_id):
    rows = db.query(database.Membership.user_id).filter(
        database.Membership.home_id == home_id,
        database.Membership.role.in_([database.HOME_ROLE_OWNER, database.HOME_ROLE_ADMIN]),
    ).all()
    ids = {row[0] for row in rows}
    home = db.get(database.Home, home_id)
    if home and home.owner_id:
        ids.add(home.owner_id)
    return sorted(ids)


def notify_home_admins(db, home_id, title, body=None, notif_type="info",
                       related_type=None, related_id=None):
    for uid in home_admin_ids(db, home_id):
        notify(db, uid, title, body, notif_type, home_id, related_type, related_id)


def notify_device_owner(db, device, title, body=None, notif_type="info",
                        related_type=None, related_id=None):
    if device and device.owner_user_id:
        notify(db, device.owner_user_id, title, body, notif_type,
               device.home_id, related_type, related_id)


# ── 模拟网关抽象 ────────────────────────────────────────────────
class GatewayAdapter:
    def discover_devices(self, home_id: int, gateway_uid: str):
        raise NotImplementedError


class MockGatewayAdapter(GatewayAdapter):
    """测试阶段使用的模拟网关；真实网关接入时实现同一接口即可。"""

    TEMPLATES = [
        ("Smart Camera", "客厅"),
        ("Smart TV", "客厅"),
        ("Smart Speaker", "卧室"),
        ("Smart Thermostat", "卧室"),
        ("Smart Door Lock", "玄关"),
        ("Smoke Sensor", "厨房"),
    ]

    def discover_devices(self, home_id: int, gateway_uid: str):
        digest = hashlib.md5(f"{gateway_uid}:{home_id}".encode("utf-8")).hexdigest()
        count = 2 + int(digest[:2], 16) % 2  # 2~3 台
        devices = []
        for i in range(count):
            name, room = self.TEMPLATES[int(digest[i * 2:i * 2 + 2], 16) % len(self.TEMPLATES)]
            devices.append({
                "device_id": f"mock-{gateway_uid}-{i + 1}",
                "name": name,
                "device_type": name,
                "room": room,
                "ip_address": f"192.168.{home_id % 250}.{100 + i}",
            })
        return devices


def get_gateway_adapter(gateway: database.Gateway) -> GatewayAdapter:
    if gateway.adapter_type == "mock":
        return MockGatewayAdapter()
    raise ValueError(f"Gateway adapter '{gateway.adapter_type}' is not implemented yet")


# ── 编码生成 ────────────────────────────────────────────────────
def generate_access_code(db, prefix="SAGE"):
    alphabet = string.ascii_uppercase + string.digits
    for _ in range(20):
        code = prefix + "-" + "".join(secrets.choice(alphabet) for _ in range(8))
        exists = db.query(database.AccessCode).filter(database.AccessCode.code == code).first()
        if not exists:
            return code
    raise RuntimeError("Unable to generate unique access code")


# ── 隔离状态机 ──────────────────────────────────────────────────
def _active_isolation(db, device_id):
    return db.query(database.IsolationRecord).filter(
        database.IsolationRecord.device_id == device_id,
        database.IsolationRecord.status.in_([
            database.ISOLATION_PENDING_COUNTDOWN,
            database.ISOLATION_ACTIVE,
        ]),
    ).order_by(database.IsolationRecord.id.desc()).first()


def _activate_record(db, record, device, now=None, approved_by=None):
    now = now or utcnow()
    record.status = database.ISOLATION_ACTIVE
    record.started_at = now
    record.cooldown_until = now + datetime.timedelta(seconds=RELEASE_COOLDOWN_SECONDS)
    record.updated_at = now
    if approved_by is not None:
        record.approved_by = approved_by
    device.protection_status = database.PROTECTION_ISOLATED
    device.updated_at = now


def _close_pending_isolation_approvals(db, device_id, status, reason, now=None):
    now = now or utcnow()
    rows = db.query(database.ApprovalRequest).filter(
        database.ApprovalRequest.device_id == device_id,
        database.ApprovalRequest.request_type == database.APPROVAL_ISOLATION_APPROVE,
        database.ApprovalRequest.status == database.APPROVAL_STATUS_PENDING,
    ).all()
    for row in rows:
        row.status = status
        row.decision_reason = reason
        row.decided_at = now
        row.updated_at = now
        if status == database.APPROVAL_STATUS_APPROVED:
            row.execution_status = database.EXECUTION_SUCCESS
    return rows


def handle_risk_event(db, device, risk_level, reason, confidence=None,
                      alert_type=None, countdown_seconds=None, actor_id=None):
    """根据风险等级执行分级策略：高危自动隔离 / 中危倒计时 / 低危仅提醒。"""
    if risk_level not in (database.RISK_LOW, database.RISK_MEDIUM, database.RISK_HIGH):
        raise ValueError("risk_level must be low, medium or high")
    home = db.get(database.Home, device.home_id)
    if not home:
        raise ValueError("Device is not attached to a home")

    now = utcnow()
    device.risk_level = risk_level
    device.updated_at = now
    alert = database.Alert(
        home_id=device.home_id,
        device_id=device.id,
        alert_type=alert_type or f"Risk event ({risk_level})",
        severity=risk_level,
        confidence=confidence,
        description=reason,
        status=database.ALERT_STATUS_OPEN,
        created_at=now,
        updated_at=now,
    )
    db.add(alert)
    db.flush()

    if risk_level == database.RISK_LOW:
        audit(db, "risk_low_observed", "device", device.id, device.home_id, actor_id,
              "system" if actor_id is None else "user", reason)
        notify_device_owner(db, device, "设备低危提醒", f"{device.name}：{reason}",
                            "risk_low", "alert", alert.id)
        notify_home_admins(db, device.home_id, "设备低危提醒", f"{device.name}：{reason}",
                           "risk_low", "alert", alert.id)
        return {"alert": alert, "isolation": None, "action": "observe"}

    if risk_level == database.RISK_HIGH:
        existing = _active_isolation(db, device.id)
        if existing and existing.status == database.ISOLATION_ACTIVE:
            existing.reason = reason
            existing.updated_at = now
            device.protection_status = database.PROTECTION_ISOLATED
            audit(db, "high_risk_already_isolated", "device", device.id, device.home_id,
                  actor_id, "system" if actor_id is None else "user", reason)
            return {"alert": alert, "isolation": existing, "action": "already_isolated"}
        if existing and existing.status == database.ISOLATION_PENDING_COUNTDOWN:
            existing.trigger_type = database.ISOLATION_TRIGGER_AUTO_HIGH
            existing.reason = reason
            _activate_record(db, existing, device, now)
            _close_pending_isolation_approvals(
                db, device.id, database.APPROVAL_STATUS_APPROVED,
                "高危事件触发，自动隔离提前生效", now)
            audit(db, "high_risk_auto_isolate", "device", device.id, device.home_id,
                  actor_id, "system" if actor_id is None else "user", reason)
            notify_device_owner(db, device, "高危设备已自动隔离",
                                f"{device.name} 触发高危规则，系统已自动隔离：{reason}",
                                "isolation", "isolation", existing.id)
            notify_home_admins(db, device.home_id, "高危设备已自动隔离",
                               f"{device.name} 触发高危规则，系统已自动隔离：{reason}",
                               "isolation", "isolation", existing.id)
            return {"alert": alert, "isolation": existing, "action": "auto_isolated"}
        record = database.IsolationRecord(
            home_id=device.home_id,
            device_id=device.id,
            trigger_type=database.ISOLATION_TRIGGER_AUTO_HIGH,
            status=database.ISOLATION_ACTIVE,
            reason=reason,
            started_at=now,
            cooldown_until=now + datetime.timedelta(seconds=RELEASE_COOLDOWN_SECONDS),
            created_at=now,
            updated_at=now,
        )
        db.add(record)
        db.flush()
        device.protection_status = database.PROTECTION_ISOLATED
        audit(db, "high_risk_auto_isolate", "device", device.id, device.home_id, actor_id,
              "system" if actor_id is None else "user", reason)
        notify_device_owner(db, device, "高危设备已自动隔离",
                            f"{device.name} 触发高危规则，系统已自动隔离：{reason}",
                            "isolation", "isolation", record.id)
        notify_home_admins(db, device.home_id, "高危设备已自动隔离",
                           f"{device.name} 触发高危规则，系统已自动隔离：{reason}",
                           "isolation", "isolation", record.id)
        return {"alert": alert, "isolation": record, "action": "auto_isolated"}

    # 中危：倒计时自动隔离，用户可确认/取消；集体模式可按策略要求管理员审批，默认兜底
    existing = _active_isolation(db, device.id)
    if existing and existing.status == database.ISOLATION_ACTIVE:
        return {"alert": alert, "isolation": existing, "action": "already_isolated"}
    if existing and existing.status == database.ISOLATION_PENDING_COUNTDOWN:
        return {"alert": alert, "isolation": existing, "action": "countdown_already_running",
                "countdown_until": existing.countdown_until}
    seconds = MEDIUM_COUNTDOWN_SECONDS if countdown_seconds is None else int(countdown_seconds)
    countdown_until = now + datetime.timedelta(seconds=max(0, seconds))
    record = database.IsolationRecord(
        home_id=device.home_id,
        device_id=device.id,
        trigger_type=database.ISOLATION_TRIGGER_COUNTDOWN,
        status=database.ISOLATION_PENDING_COUNTDOWN,
        reason=reason,
        countdown_until=countdown_until,
        created_at=now,
        updated_at=now,
    )
    db.add(record)
    db.flush()
    device.protection_status = database.PROTECTION_PENDING_ISOLATION
    audit(db, "medium_risk_countdown_started", "device", device.id, device.home_id, actor_id,
          "system" if actor_id is None else "user", reason)

    approval = None
    if (home.mode == database.HOME_MODE_MANAGED
            and home.medium_risk_policy == database.MEDIUM_POLICY_ADMIN_APPROVAL):
        approval = database.ApprovalRequest(
            home_id=device.home_id,
            device_id=device.id,
            applicant_id=home.owner_id,
            request_type=database.APPROVAL_ISOLATION_APPROVE,
            status=database.APPROVAL_STATUS_PENDING,
            reason=reason,
            expires_at=countdown_until,
            created_at=now,
            updated_at=now,
        )
        db.add(approval)
        db.flush()

    notify_device_owner(db, device, "中危风险倒计时隔离",
                        f"{device.name} 将在倒计时结束后自动隔离：{reason}",
                        "risk_medium", "isolation", record.id)
    notify_home_admins(db, device.home_id, "中危风险倒计时隔离",
                       f"{device.name} 将在倒计时结束后自动隔离：{reason}",
                       "risk_medium", "isolation", record.id)
    return {"alert": alert, "isolation": record, "approval": approval,
            "action": "countdown_started", "countdown_until": countdown_until}


def confirm_pending_isolation(db, device, actor):
    record = _active_isolation(db, device.id)
    if not record or record.status != database.ISOLATION_PENDING_COUNTDOWN:
        raise ValueError("当前没有待确认的隔离倒计时")
    now = utcnow()
    _activate_record(db, record, device, now, approved_by=actor.id)
    _close_pending_isolation_approvals(
        db, device.id, database.APPROVAL_STATUS_APPROVED,
        "用户确认隔离，倒计时提前结束", now)
    audit(db, "medium_risk_confirmed_isolate", "device", device.id, device.home_id,
          actor.id, "user", record.reason)
    notify_home_admins(db, device.home_id, "中危设备已确认隔离",
                       f"{device.name} 已被用户确认隔离", "isolation", "isolation", record.id)
    return record


def cancel_pending_isolation(db, device, actor, is_admin=False):
    record = _active_isolation(db, device.id)
    if not record or record.status != database.ISOLATION_PENDING_COUNTDOWN:
        raise ValueError("当前没有待取消的隔离倒计时")
    home = db.get(database.Home, device.home_id)
    if (home and home.mode == database.HOME_MODE_MANAGED
            and home.medium_risk_policy == database.MEDIUM_POLICY_ADMIN_APPROVAL
            and not is_admin):
        raise PermissionError("当前集体模式策略要求管理员处理隔离审批")
    now = utcnow()
    record.status = database.ISOLATION_CANCELLED
    record.ended_at = now
    record.updated_at = now
    device.protection_status = (database.PROTECTION_PROTECTED
                                if device.binding_status == database.BINDING_BOUND
                                else database.PROTECTION_UNPROTECTED)
    device.updated_at = now
    _close_pending_isolation_approvals(
        db, device.id, database.APPROVAL_STATUS_REJECTED, "倒计时隔离已被用户取消", now)
    audit(db, "medium_risk_cancelled", "device", device.id, device.home_id,
          actor.id, "user", record.reason)
    notify_home_admins(db, device.home_id, "中危隔离倒计时已取消",
                       f"{device.name} 的隔离倒计时已被取消", "isolation", "isolation", record.id)
    return record


def _finish_release(db, record, device, actor_id, reason, actor_type="user"):
    now = utcnow()
    record.status = database.ISOLATION_RELEASED
    record.ended_at = now
    record.updated_at = now
    device.protection_status = (database.PROTECTION_PROTECTED
                                if device.binding_status == database.BINDING_BOUND
                                else database.PROTECTION_UNPROTECTED)
    device.updated_at = now
    audit(db, "isolation_released", "device", device.id, device.home_id,
          actor_id, actor_type, reason)
    notify_device_owner(db, device, "设备已解除隔离",
                        f"{device.name} 已解除隔离：{reason}", "isolation", "isolation", record.id)
    notify_home_admins(db, device.home_id, "设备已解除隔离",
                       f"{device.name} 已解除隔离：{reason}", "isolation", "isolation", record.id)
    return record


def release_isolation_direct(db, device, actor, is_admin, reason, confirm,
                             confirm_high_risk=False):
    if not confirm:
        raise ValueError("解除隔离需要二次确认")
    if not reason or not reason.strip():
        raise ValueError("解除隔离必须填写原因")
    record = _active_isolation(db, device.id)
    if not record or record.status != database.ISOLATION_ACTIVE:
        raise ValueError("当前没有生效中的隔离记录")
    home = db.get(database.Home, device.home_id)
    if home and home.mode == database.HOME_MODE_MANAGED and not is_admin:
        raise PermissionError("集体模式普通成员只能提交解除申请，由管理员审批")
    now = utcnow()
    if record.cooldown_until and now < record.cooldown_until:
        remaining = int((record.cooldown_until - now).total_seconds())
        raise ValueError(f"解除隔离冷却期未结束，还需等待 {remaining} 秒")
    if device.risk_level == database.RISK_HIGH and not confirm_high_risk:
        raise ValueError("高危设备解除隔离必须显式二次确认（confirm_high_risk=true）")
    return _finish_release(db, record, device, actor.id, reason, "user")


# ── 审批状态机 ──────────────────────────────────────────────────
def create_approval_request(db, home, device, applicant, request_type, reason,
                            expires_minutes=None):
    if request_type not in (
        database.APPROVAL_RESTRICTED_ADD,
        database.APPROVAL_RESTRICTED_REMOVE,
        database.APPROVAL_ISOLATION_RELEASE,
    ):
        raise ValueError("Unsupported request_type")
    if device.home_id != home.id:
        raise ValueError("Device does not belong to this home")
    if not reason or not reason.strip():
        raise ValueError("申请必须填写原因")

    if request_type == database.APPROVAL_RESTRICTED_ADD:
        if device.binding_status == database.BINDING_BOUND and device.protection_status == database.PROTECTION_PROTECTED:
            raise ValueError("设备当前已正常绑定并受防护，无需申请添加")
    elif request_type == database.APPROVAL_RESTRICTED_REMOVE:
        if device.restriction_type == database.RESTRICTION_NONE and device.protection_status != database.PROTECTION_RESTRICTED:
            raise ValueError("设备当前没有受限状态")
    elif request_type == database.APPROVAL_ISOLATION_RELEASE:
        record = _active_isolation(db, device.id)
        if not record or record.status != database.ISOLATION_ACTIVE:
            raise ValueError("设备当前没有生效中的隔离记录")

    existing = db.query(database.ApprovalRequest).filter(
        database.ApprovalRequest.home_id == home.id,
        database.ApprovalRequest.device_id == device.id,
        database.ApprovalRequest.request_type == request_type,
        database.ApprovalRequest.status == database.APPROVAL_STATUS_PENDING,
    ).first()
    if existing:
        raise ValueError("该设备已存在同类待审批申请")

    now = utcnow()
    minutes = APPROVAL_TIMEOUT_MINUTES if expires_minutes is None else int(expires_minutes)
    req = database.ApprovalRequest(
        home_id=home.id,
        device_id=device.id,
        applicant_id=applicant.id,
        request_type=request_type,
        status=database.APPROVAL_STATUS_PENDING,
        reason=reason.strip(),
        execution_status=database.EXECUTION_NOT_STARTED,
        expires_at=now + datetime.timedelta(minutes=max(0, minutes)),
        created_at=now,
        updated_at=now,
    )
    db.add(req)
    db.flush()
    audit(db, "approval_submitted", "approval", req.id, home.id, applicant.id, "user",
          f"{request_type}: {reason}")
    notify_home_admins(db, home.id, "新的待审批申请",
                       f"{applicant.username} 提交了 {request_type} 申请：{reason}",
                       "approval", "approval", req.id)
    return req


def _execute_approval(db, req, admin_user):
    device = db.get(database.Device, req.device_id)
    if not device:
        raise ValueError("Device not found")
    now = utcnow()
    if req.request_type == database.APPROVAL_RESTRICTED_ADD:
        device.binding_status = database.BINDING_BOUND
        device.owner_user_id = req.applicant_id
        device.protection_status = database.PROTECTION_PROTECTED
        device.restriction_type = database.RESTRICTION_NONE
        device.restriction_reason = None
        device.updated_at = now
    elif req.request_type == database.APPROVAL_RESTRICTED_REMOVE:
        device.restriction_type = database.RESTRICTION_NONE
        device.restriction_reason = None
        if device.binding_status == database.BINDING_BOUND:
            device.protection_status = database.PROTECTION_PROTECTED
        device.updated_at = now
    elif req.request_type == database.APPROVAL_ISOLATION_RELEASE:
        record = _active_isolation(db, device.id)
        if not record or record.status != database.ISOLATION_ACTIVE:
            raise ValueError("当前没有生效中的隔离记录")
        _finish_release(db, record, device, admin_user.id, req.reason or "管理员审批解除", "user")
    elif req.request_type == database.APPROVAL_ISOLATION_APPROVE:
        record = _active_isolation(db, device.id)
        if not record or record.status != database.ISOLATION_PENDING_COUNTDOWN:
            raise ValueError("当前没有待确认的隔离倒计时")
        _activate_record(db, record, device, now, approved_by=admin_user.id)
        audit(db, "medium_risk_admin_approved_isolate", "device", device.id, device.home_id,
              admin_user.id, "user", req.reason)
    else:
        raise ValueError("Unsupported request_type")


def approve_request(db, req, admin_user, decision_reason=None):
    if req.status != database.APPROVAL_STATUS_PENDING:
        raise ValueError("该申请已处理，不能重复审批")
    now = utcnow()
    if req.expires_at and now >= req.expires_at:
        req.status = database.APPROVAL_STATUS_EXPIRED
        req.decision_reason = "超时自动过期"
        req.decided_at = now
        req.updated_at = now
        notify(db, req.applicant_id, "申请已过期",
               f"您的申请（#{req.id}）已超时过期，设备保持原状态", "approval",
               req.home_id, "approval", req.id)
        audit(db, "approval_expired", "approval", req.id, req.home_id, None, "system", "超时自动过期")
        db.commit()
        raise ValueError("申请已超时过期")

    req.status = database.APPROVAL_STATUS_APPROVED
    req.decision_reason = decision_reason or "管理员通过"
    req.decided_by = admin_user.id
    req.decided_at = now
    req.updated_at = now
    try:
        _execute_approval(db, req, admin_user)
        req.execution_status = database.EXECUTION_SUCCESS
        req.execution_error = None
        notify(db, req.applicant_id, "申请已通过",
               f"您的申请（#{req.id}）已通过：{req.decision_reason}", "approval",
               req.home_id, "approval", req.id)
        audit(db, "approval_approved", "approval", req.id, req.home_id, admin_user.id, "user",
              f"{req.request_type}: {req.decision_reason}")
    except Exception as exc:
        req.execution_status = database.EXECUTION_FAILED
        req.execution_error = str(exc)
        notify(db, req.applicant_id, "申请执行失败",
               f"您的申请（#{req.id}）已通过但执行失败：{exc}", "approval",
               req.home_id, "approval", req.id)
        audit(db, "approval_execution_failed", "approval", req.id, req.home_id,
              admin_user.id, "user", str(exc))
    return req


def reject_request(db, req, admin_user, decision_reason=None):
    if req.status != database.APPROVAL_STATUS_PENDING:
        raise ValueError("该申请已处理，不能重复审批")
    now = utcnow()
    req.status = database.APPROVAL_STATUS_REJECTED
    req.decision_reason = decision_reason or "管理员驳回"
    req.decided_by = admin_user.id
    req.decided_at = now
    req.updated_at = now
    if req.request_type == database.APPROVAL_ISOLATION_APPROVE:
        device = db.get(database.Device, req.device_id)
        if device:
            record = _active_isolation(db, device.id)
            if record and record.status == database.ISOLATION_PENDING_COUNTDOWN:
                record.status = database.ISOLATION_CANCELLED
                record.ended_at = now
                record.updated_at = now
                device.protection_status = (database.PROTECTION_PROTECTED
                                            if device.binding_status == database.BINDING_BOUND
                                            else database.PROTECTION_UNPROTECTED)
                device.updated_at = now
    notify(db, req.applicant_id, "申请被驳回",
           f"您的申请（#{req.id}）被驳回：{req.decision_reason}", "approval",
           req.home_id, "approval", req.id)
    audit(db, "approval_rejected", "approval", req.id, req.home_id, admin_user.id, "user",
          f"{req.request_type}: {req.decision_reason}")
    return req


def withdraw_request(db, req, user):
    if req.applicant_id != user.id:
        raise PermissionError("只有申请人可以撤回申请")
    if req.status != database.APPROVAL_STATUS_PENDING:
        raise ValueError("该申请已处理，不能撤回")
    now = utcnow()
    req.status = database.APPROVAL_STATUS_WITHDRAWN
    req.decision_reason = "申请人撤回"
    req.decided_at = now
    req.updated_at = now
    if req.request_type == database.APPROVAL_ISOLATION_APPROVE:
        device = db.get(database.Device, req.device_id)
        if device:
            record = _active_isolation(db, device.id)
            if record and record.status == database.ISOLATION_PENDING_COUNTDOWN:
                record.status = database.ISOLATION_CANCELLED
                record.ended_at = now
                record.updated_at = now
                device.protection_status = (database.PROTECTION_PROTECTED
                                            if device.binding_status == database.BINDING_BOUND
                                            else database.PROTECTION_UNPROTECTED)
                device.updated_at = now
                audit(db, "isolation_countdown_cancelled_by_withdraw", "device",
                      device.id, device.home_id, user.id, "user", "中危隔离审批撤回，倒计时取消")
                notify_device_owner(db, device, "中危隔离倒计时已取消",
                                    f"{device.name} 的中危隔离审批已撤回，倒计时已取消",
                                    "isolation", "isolation", record.id)
    audit(db, "approval_withdrawn", "approval", req.id, req.home_id, user.id, "user",
          "申请人撤回")
    notify_home_admins(db, req.home_id, "申请已撤回",
                       f"用户 {user.username} 撤回了申请 #{req.id}", "approval",
                       "approval", req.id)
    return req


# ── 定时任务：倒计时隔离、审批超时 ──────────────────────────────
def process_due_tasks(db=None):
    """处理到期的倒计时隔离与超时审批，返回处理条数。"""
    own_session = db is None
    db = db or database.SessionLocal()
    processed = 0
    try:
        now = utcnow()
        due_records = db.query(database.IsolationRecord).filter(
            database.IsolationRecord.status == database.ISOLATION_PENDING_COUNTDOWN,
            database.IsolationRecord.countdown_until.isnot(None),
            database.IsolationRecord.countdown_until <= now,
        ).all()
        for record in due_records:
            device = db.get(database.Device, record.device_id)
            if not device:
                record.status = database.ISOLATION_EXPIRED
                record.ended_at = now
                record.updated_at = now
                processed += 1
                continue
            _activate_record(db, record, device, now)
            _close_pending_isolation_approvals(
                db, device.id, database.APPROVAL_STATUS_APPROVED,
                "倒计时到期，按兜底策略自动隔离", now)
            audit(db, "countdown_auto_isolate", "device", device.id, device.home_id,
                  None, "system", record.reason)
            notify_device_owner(db, device, "中危设备已自动隔离",
                                f"{device.name} 倒计时结束，已自动隔离", "isolation",
                                "isolation", record.id)
            notify_home_admins(db, device.home_id, "中危设备已自动隔离",
                               f"{device.name} 倒计时结束，已自动隔离", "isolation",
                               "isolation", record.id)
            processed += 1

        db.flush()
        due_approvals = db.query(database.ApprovalRequest).filter(
            database.ApprovalRequest.status == database.APPROVAL_STATUS_PENDING,
            database.ApprovalRequest.expires_at.isnot(None),
            database.ApprovalRequest.expires_at <= now,
        ).all()
        for req in due_approvals:
            req.status = database.APPROVAL_STATUS_EXPIRED
            req.decision_reason = "超时自动过期"
            req.decided_at = now
            req.updated_at = now
            notify(db, req.applicant_id, "申请已过期",
                   f"您的申请（#{req.id}）已超时过期，设备保持原状态", "approval",
                   req.home_id, "approval", req.id)
            audit(db, "approval_expired", "approval", req.id, req.home_id,
                  None, "system", "超时自动过期")
            processed += 1

        if processed:
            db.commit()
        return processed
    finally:
        if own_session:
            db.close()


_scheduler_thread = None
_scheduler_stop = threading.Event()
_last_archive_at = 0.0


def _scheduler_loop():
    global _last_archive_at
    while not _scheduler_stop.is_set():
        try:
            process_due_tasks()
            now_mono = time.monotonic()
            if now_mono - _last_archive_at >= TRAFFIC_ARCHIVE_INTERVAL_SECONDS:
                summary = database.archive_and_purge_traffic()
                if summary.get("archived_rows"):
                    logger.info("traffic_archive_completed", extra={
                        "event": "traffic_archive_completed", **summary,
                    })
                _last_archive_at = now_mono
        except Exception:
            traceback.print_exc()
        _scheduler_stop.wait(SCHEDULER_INTERVAL_SECONDS)


def start_scheduler():
    global _scheduler_thread
    if _scheduler_thread and _scheduler_thread.is_alive():
        return
    _scheduler_stop.clear()
    _scheduler_thread = threading.Thread(target=_scheduler_loop, name="sage-scheduler", daemon=True)
    _scheduler_thread.start()


def stop_scheduler():
    _scheduler_stop.set()
    if _scheduler_thread and _scheduler_thread.is_alive():
        _scheduler_thread.join(timeout=2)
