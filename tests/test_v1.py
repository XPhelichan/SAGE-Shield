import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="sage_v1_test_")
os.environ["SAGE_DATABASE_URL"] = "sqlite:///" + str(Path(_TMP) / "test.db")
os.environ["SAGE_RELEASE_COOLDOWN_SECONDS"] = "0"
os.environ["SAGE_MEDIUM_COUNTDOWN_SECONDS"] = "0"
os.environ["SAGE_SCHEDULER_INTERVAL_SECONDS"] = "3600"

from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
import database  # noqa: E402
import services  # noqa: E402


client = TestClient(app_module.app)


def _register(username, password="secret123", phone=None):
    payload = {"username": username, "password": password}
    if phone:
        payload["phone"] = phone
    r = client.post("/api/v1/auth/register", json=payload)
    assert r.status_code == 200, r.text
    data = r.json()
    return data["user"], {"Authorization": f"Bearer {data['access_token']}"}


def _create_home(headers, name, mode="personal"):
    r = client.post("/api/v1/homes", json={"name": name, "mode": mode}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def _create_gateway(headers, home_id):
    r = client.post("/api/v1/gateways", json={"home_id": home_id, "name": "Mock Gateway"}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_auth_refresh_demo_and_multi_home():
    user, headers = _register("alice", phone="13800000001")
    assert user["username"] == "alice"
    r = client.post("/api/v1/auth/login", json={"account": "13800000001", "password": "secret123"})
    assert r.status_code == 200
    refresh_token = r.json()["refresh_token"]
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert r.status_code == 200 and r.json()["access_token"]

    home1 = _create_home(headers, "Alice Personal")
    home2 = _create_home(headers, "Alice Second")
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert {h["id"] for h in me["homes"]} == {home1["id"], home2["id"]}
    assert all(h["role"] == "owner" for h in me["homes"])

    r = client.post("/api/v1/homes/%d/upgrade" % home1["id"], headers=headers)
    assert r.status_code == 200 and r.json()["mode"] == "managed"

    demo = client.post("/api/v1/auth/demo-login", json={"account": "member"})
    assert demo.status_code == 200
    demo2 = client.post("/api/v1/auth/demo-login", json={"account": "member"})
    assert demo2.json()["user"]["id"] == demo.json()["user"]["id"]


def test_personal_device_and_risk_state_machine():
    _user, headers = _register("bob")
    home = _create_home(headers, "Bob Home")
    home_id = home["id"]
    _create_gateway(headers, home_id)

    r = client.post("/api/v1/devices/discover", json={"home_id": home_id}, headers=headers)
    assert r.status_code == 200, r.text
    discovered = r.json()
    assert 2 <= len(discovered) <= 3
    device = discovered[0]
    device_id = device["device_id"]
    assert device["binding_status"] == "unclaimed"

    r = client.post(f"/api/v1/devices/{device_id}/claim", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["binding_status"] == "bound"
    assert r.json()["binding_source"] == "self_claim"
    assert r.json()["protection_status"] == "protected"

    # 低危：只提醒，不隔离
    r = client.post(f"/api/v1/devices/{device_id}/risk-events",
                    json={"risk_level": "low", "reason": "异常端口探测"}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "observe"
    assert r.json()["isolation"] is None
    assert client.get(f"/api/v1/devices/{device_id}", headers=headers).json()["protection_status"] == "protected"

    # 中危：倒计时 -> 用户确认 -> 生效 -> 解除
    r = client.post(f"/api/v1/devices/{device_id}/risk-events",
                    json={"risk_level": "medium", "reason": "可疑外联", "countdown_seconds": 0},
                    headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "countdown_started"
    assert r.json()["isolation"]["status"] == "pending_countdown"
    assert client.get(f"/api/v1/devices/{device_id}", headers=headers).json()["protection_status"] == "pending_isolation"

    r = client.post(f"/api/v1/devices/{device_id}/isolation/confirm", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "active"
    assert client.get(f"/api/v1/devices/{device_id}", headers=headers).json()["protection_status"] == "isolated"

    r = client.post(f"/api/v1/devices/{device_id}/isolation/release",
                    json={"reason": "误报", "confirm": False}, headers=headers)
    assert r.status_code == 400
    r = client.post(f"/api/v1/devices/{device_id}/isolation/release",
                    json={"reason": "误报", "confirm": True}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "released"
    assert client.get(f"/api/v1/devices/{device_id}", headers=headers).json()["protection_status"] == "protected"

    # 高危：自动隔离；高危解除必须显式确认
    r = client.post(f"/api/v1/devices/{device_id}/risk-events",
                    json={"risk_level": "high", "reason": "C2 通信"}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "auto_isolated"
    assert r.json()["isolation"]["trigger_type"] == "auto_high"
    assert client.get(f"/api/v1/devices/{device_id}", headers=headers).json()["protection_status"] == "isolated"

    r = client.post(f"/api/v1/devices/{device_id}/isolation/release",
                    json={"reason": "已清理", "confirm": True}, headers=headers)
    assert r.status_code == 400
    r = client.post(f"/api/v1/devices/{device_id}/isolation/release",
                    json={"reason": "已清理", "confirm": True, "confirm_high_risk": True}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "released"

    alerts = client.get(f"/api/v1/alerts?home_id={home_id}", headers=headers).json()
    assert len(alerts) >= 3
    alert_id = alerts[0]["id"]
    assert client.post(f"/api/v1/alerts/{alert_id}/ack", headers=headers).json()["status"] == "acknowledged"
    assert client.post(f"/api/v1/alerts/{alert_id}/resolve", headers=headers).json()["status"] == "resolved"

    notifications = client.get("/api/v1/notifications", headers=headers).json()
    assert len(notifications) > 0
    nid = notifications[0]["id"]
    assert client.post(f"/api/v1/notifications/{nid}/read", headers=headers).json()["read_at"] is not None
    assert client.post("/api/v1/notifications/read-all", headers=headers).status_code == 200


def test_managed_flow_approval_and_isolation():
    _admin, admin_h = _register("manager")
    _member, member_h = _register("member1")

    home = _create_home(admin_h, "Managed Home", mode="managed")
    home_id = home["id"]
    gw = _create_gateway(admin_h, home_id)

    # 邀请码加入
    inv = client.post("/api/v1/codes/invite", json={"home_id": home_id, "max_uses": 1}, headers=admin_h).json()
    r = client.post("/api/v1/homes/join", json={"code": inv["code"]}, headers=member_h)
    assert r.status_code == 200, r.text
    assert r.json()["membership"]["role"] == "member"
    # 邀请码已用完
    assert client.post("/api/v1/codes/redeem", json={"code": inv["code"]}, headers=member_h).status_code == 400

    # 管理员预置并分配设备给成员
    member_id = client.get("/api/v1/auth/me", headers=member_h).json()["user"]["id"]
    r = client.post("/api/v1/devices", json={
        "home_id": home_id, "name": "Camera", "device_type": "Smart Camera",
        "room": "门口", "binding_source": "admin_assign", "assign_to_user_id": member_id,
    }, headers=admin_h)
    assert r.status_code == 200, r.text
    device = r.json()
    device_id = device["device_id"]
    assert device["binding_status"] == "pending_confirm"
    assert device["owner_user_id"] == member_id

    # 成员确认加入
    r = client.post(f"/api/v1/devices/{device_id}/confirm", headers=member_h)
    assert r.status_code == 200, r.text
    assert r.json()["binding_status"] == "bound"
    assert r.json()["protection_status"] == "protected"

    # 普通成员不能创建网关/审批
    assert client.post("/api/v1/gateways", json={"home_id": home_id, "name": "x"}, headers=member_h).status_code == 403
    assert client.post("/api/v1/devices", json={"home_id": home_id, "name": "x"}, headers=member_h).status_code == 403

    # 管理员因风险限制设备 -> 成员申请解除 -> 管理员通过
    r = client.post(f"/api/v1/devices/{device_id}/restrict",
                    json={"reason": "风险限制", "restriction_type": "risk_limit"}, headers=admin_h)
    assert r.status_code == 200, r.text
    assert r.json()["protection_status"] == "restricted"
    assert r.json()["restriction_type"] == "risk_limit"

    r = client.post(f"/api/v1/devices/{device_id}/restriction-requests",
                    json={"request_type": "restricted_remove", "reason": "已排查误报"}, headers=member_h)
    assert r.status_code == 200, r.text
    approval_id = r.json()["id"]
    assert r.json()["status"] == "pending"
    # 待审批期间设备保持受限
    assert client.get(f"/api/v1/devices/{device_id}", headers=member_h).json()["protection_status"] == "restricted"
    # 成员不能审批
    assert client.post(f"/api/v1/approvals/{approval_id}/approve", json={}, headers=member_h).status_code == 403

    r = client.post(f"/api/v1/approvals/{approval_id}/approve", json={"reason": "同意"}, headers=admin_h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved"
    assert r.json()["execution_status"] == "success"
    dev = client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()
    assert dev["restriction_type"] == "none"
    assert dev["protection_status"] == "protected"

    # 高危自动隔离后，普通成员只能申请解除，管理员审批通过
    client.post(f"/api/v1/devices/{device_id}/risk-events",
                json={"risk_level": "high", "reason": "恶意扫描"}, headers=admin_h)
    r = client.post(f"/api/v1/devices/{device_id}/isolation/release-requests",
                    json={"reason": "设备已重置"}, headers=member_h)
    assert r.status_code == 200, r.text
    req_id = r.json()["id"]
    # 普通成员直接解除应被拒绝
    assert client.post(f"/api/v1/devices/{device_id}/isolation/release",
                       json={"reason": "直接解除", "confirm": True, "confirm_high_risk": True},
                       headers=member_h).status_code == 403
    r = client.post(f"/api/v1/approvals/{req_id}/approve", json={"reason": "同意解除"}, headers=admin_h)
    assert r.status_code == 200, r.text
    assert r.json()["execution_status"] == "success"
    assert client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()["protection_status"] == "protected"

    # 中危 + 集体模式要求管理员审批
    r = client.post(f"/api/v1/homes/{home_id}/policy",
                    json={"medium_risk_policy": "admin_approval"}, headers=admin_h)
    assert r.status_code == 200
    r = client.post(f"/api/v1/devices/{device_id}/risk-events",
                    json={"risk_level": "medium", "reason": "可疑流量", "countdown_seconds": 600},
                    headers=admin_h)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["action"] == "countdown_started"
    assert data["approval"] is not None and data["approval"]["request_type"] == "isolation_approve"
    approval_id = data["approval"]["id"]
    r = client.post(f"/api/v1/approvals/{approval_id}/approve", json={"reason": "确认隔离"}, headers=admin_h)
    assert r.status_code == 200 and r.json()["execution_status"] == "success"
    assert client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()["protection_status"] == "isolated"

    # 冷却期为 0，管理员直接解除
    r = client.post(f"/api/v1/devices/{device_id}/isolation/release",
                    json={"reason": "管理员解除", "confirm": True}, headers=admin_h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "released"

    # 跨家庭隔离：非成员不能访问
    _outsider, outsider_h = _register("outsider")
    assert client.get(f"/api/v1/devices/{device_id}", headers=outsider_h).status_code == 403
    assert client.get(f"/api/v1/alerts?home_id={home_id}", headers=outsider_h).status_code == 403


def test_approval_expiry_and_withdraw():
    _admin, admin_h = _register("expire_admin")
    _member, member_h = _register("expire_member")
    home = _create_home(admin_h, "Expire Home", mode="managed")
    home_id = home["id"]
    inv = client.post("/api/v1/codes/invite", json={"home_id": home_id}, headers=admin_h).json()
    client.post("/api/v1/codes/redeem", json={"code": inv["code"]}, headers=member_h)
    member_id = client.get("/api/v1/auth/me", headers=member_h).json()["user"]["id"]
    device = client.post("/api/v1/devices", json={
        "home_id": home_id, "name": "Lock", "binding_source": "admin_assign",
        "assign_to_user_id": member_id,
    }, headers=admin_h).json()
    device_id = device["device_id"]
    client.post(f"/api/v1/devices/{device_id}/confirm", headers=member_h)
    client.post(f"/api/v1/devices/{device_id}/restrict",
                json={"reason": "风险", "restriction_type": "risk_limit"}, headers=admin_h)

    # 创建一条申请并手动把过期时间改到过去，触发超时过期
    r = client.post(f"/api/v1/devices/{device_id}/restriction-requests",
                    json={"request_type": "restricted_remove", "reason": "测试过期"}, headers=member_h)
    assert r.status_code == 200, r.text
    req_id = r.json()["id"]
    # 先测撤回
    r = client.post(f"/api/v1/approvals/{req_id}/withdraw", headers=member_h)
    assert r.status_code == 200 and r.json()["status"] == "withdrawn"

    # 撤回后设备仍保持受限，重新提交并令其过期
    r = client.post(f"/api/v1/devices/{device_id}/restriction-requests",
                    json={"request_type": "restricted_remove", "reason": "测试过期"}, headers=member_h)
    req_id = r.json()["id"]
    db = database.SessionLocal()
    row = db.get(database.ApprovalRequest, req_id)
    row.expires_at = services.utcnow() - services.datetime.timedelta(minutes=1)
    db.commit()
    db.close()
    rows = client.get(f"/api/v1/approvals?home_id={home_id}", headers=admin_h).json()
    target = [x for x in rows if x["id"] == req_id][0]
    assert target["status"] == "expired"
    # 过期后设备保持受限
    assert client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()["protection_status"] == "restricted"


def test_claim_code_assign_and_countdown_auto_isolate():
    _admin, admin_h = _register("claim_admin")
    _member, member_h = _register("claim_member")
    home = _create_home(admin_h, "Claim Home", mode="managed")
    home_id = home["id"]
    inv = client.post("/api/v1/codes/invite", json={"home_id": home_id}, headers=admin_h).json()
    client.post("/api/v1/codes/redeem", json={"code": inv["code"]}, headers=member_h)
    member_id = client.get("/api/v1/auth/me", headers=member_h).json()["user"]["id"]

    # 预置未认领设备 -> 生成认领码 -> 成员扫码/输码认领
    device = client.post("/api/v1/devices", json={
        "home_id": home_id, "name": "Speaker", "device_type": "Smart Speaker",
    }, headers=admin_h).json()
    device_id = device["device_id"]
    assert device["binding_status"] == "unclaimed"
    unclaimed = client.get(f"/api/v1/devices?home_id={home_id}&binding_status=unclaimed",
                           headers=admin_h).json()
    assert any(d["device_id"] == device_id for d in unclaimed)

    claim_code = client.post("/api/v1/codes/claim", json={
        "home_id": home_id, "device_id": device_id,
    }, headers=admin_h).json()
    r = client.post("/api/v1/codes/redeem", json={"code": claim_code["code"]}, headers=member_h)
    assert r.status_code == 200, r.text
    assert r.json()["type"] == "claim"
    assert r.json()["device"]["binding_status"] == "bound"
    assert r.json()["device"]["owner_user_id"] == member_id
    assert r.json()["device"]["protection_status"] == "protected"
    # 一次性认领码不可重复使用
    assert client.post("/api/v1/codes/redeem", json={"code": claim_code["code"]},
                       headers=member_h).status_code == 400

    # 管理员重新分配设备给成员
    other = client.post("/api/v1/devices", json={
        "home_id": home_id, "name": "Sensor", "device_type": "Smoke Sensor",
    }, headers=admin_h).json()
    r = client.post(f"/api/v1/devices/{other['device_id']}/assign",
                    json={"user_id": member_id}, headers=admin_h)
    assert r.status_code == 200, r.text
    assert r.json()["owner_user_id"] == member_id
    assert r.json()["binding_status"] == "pending_confirm"

    # 中危倒计时到期：调度器自动隔离
    client.post(f"/api/v1/devices/{device_id}/risk-events",
                json={"risk_level": "medium", "reason": "可疑行为", "countdown_seconds": 0},
                headers=admin_h)
    assert client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()["protection_status"] == "pending_isolation"
    services.process_due_tasks()
    dev = client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()
    assert dev["protection_status"] == "isolated"
    records = client.get(f"/api/v1/devices/{device_id}/isolation-records", headers=admin_h).json()
    assert records[0]["status"] == "active"
    assert records[0]["trigger_type"] == "countdown"
    audit_logs = client.get(f"/api/v1/audit-logs?home_id={home_id}", headers=admin_h).json()
    assert any(x["action"] == "countdown_auto_isolate" for x in audit_logs)


def test_admin_demo_inject_multiple_homes():
    _admin, admin_h = _register("demo_admin")
    home1 = _create_home(admin_h, "Demo One", mode="managed")
    home2 = _create_home(admin_h, "Demo Two", mode="managed")
    for home in (home1, home2):
        r = client.post("/api/v1/admin/demo/inject", json={
            "scenario": "mirai", "home_id": home["id"],
        }, headers=admin_h)
        assert r.status_code == 200, r.text
        assert r.json()["demo_devices"] > 0
    devices1 = client.get(f"/api/v1/devices?home_id={home1['id']}", headers=admin_h).json()
    devices2 = client.get(f"/api/v1/devices?home_id={home2['id']}", headers=admin_h).json()
    assert len(devices1) > 0 and len(devices2) > 0
    assert all(d["binding_source"] == "demo" for d in devices1 + devices2)
    assert {d["device_id"] for d in devices1}.isdisjoint({d["device_id"] for d in devices2})


def test_withdraw_isolation_approval_cancels_countdown():
    _admin, admin_h = _register("withdraw_admin")
    _member, member_h = _register("withdraw_member")
    home = _create_home(admin_h, "Withdraw Home", mode="managed")
    home_id = home["id"]
    inv = client.post("/api/v1/codes/invite", json={"home_id": home_id}, headers=admin_h).json()
    client.post("/api/v1/codes/redeem", json={"code": inv["code"]}, headers=member_h)
    member_id = client.get("/api/v1/auth/me", headers=member_h).json()["user"]["id"]
    device = client.post("/api/v1/devices", json={
        "home_id": home_id, "name": "Camera", "binding_source": "admin_assign",
        "assign_to_user_id": member_id,
    }, headers=admin_h).json()
    device_id = device["device_id"]
    client.post(f"/api/v1/devices/{device_id}/confirm", headers=member_h)
    client.post(f"/api/v1/homes/{home_id}/policy",
                json={"medium_risk_policy": "admin_approval"}, headers=admin_h)
    r = client.post(f"/api/v1/devices/{device_id}/risk-events",
                    json={"risk_level": "medium", "reason": "可疑流量", "countdown_seconds": 600},
                    headers=admin_h)
    assert r.status_code == 200, r.text
    approval_id = r.json()["approval"]["id"]
    # 申请人（此处为 home.owner）撤回审批单后，倒计时隔离应一并取消
    r = client.post(f"/api/v1/approvals/{approval_id}/withdraw", headers=admin_h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "withdrawn"
    dev = client.get(f"/api/v1/devices/{device_id}", headers=admin_h).json()
    assert dev["protection_status"] == "protected"
    records = client.get(f"/api/v1/devices/{device_id}/isolation-records", headers=admin_h).json()
    assert records[0]["status"] == "cancelled"
    audit_logs = client.get(f"/api/v1/audit-logs?home_id={home_id}", headers=admin_h).json()
    assert any(x["action"] == "isolation_countdown_cancelled_by_withdraw" for x in audit_logs)
