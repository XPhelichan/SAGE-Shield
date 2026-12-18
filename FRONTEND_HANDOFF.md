# SAGE-Shield 前端交接文档（后端 API v1）

> 面向：Android 原生 App（手机端）+ 管理端网页  
> 后端分支：`feature/backend-model`  
> 接口前缀：`/api/v1`  
> 本地测试地址：`http://127.0.0.1:8001`  
> 在线接口文档（Swagger）：`http://127.0.0.1:8001/docs`

---

## 1. 交接范围与约定

### 1.1 基础约定

| 项目 | 约定 |
|------|------|
| 协议 | HTTP，JSON UTF-8 |
| 前缀 | `/api/v1` |
| 认证 | `Authorization: Bearer <access_token>` |
| 时间格式 | ISO 8601 字符串（UTC，如 `2026-12-17T08:30:00`） |
| 错误格式 | HTTP 状态码 + `{"detail": "错误说明"}` |
| 常见状态码 | `400` 参数/状态错误，`401` 未登录或 token 失效，`403` 无权限，`404` 不存在，`409` 冲突，`501` 真实网关未实现 |

> 手机端只消费业务字段（绑定状态、防护状态、风险等级等），**不要展示**数据集注入、训练、GraphSAGE、SQL、PCAP、攻击链技术阶段、Mock/CSV 等后端概念。

### 1.2 测试环境演示账号

测试环境默认开启演示登录（后端环境变量 `SAGE_DEMO_LOGIN=1`）：

```http
POST /api/v1/auth/demo-login
Content-Type: application/json

{"account": "admin"}     // 或 "member"
```

返回普通用户 `demo_admin` / `demo_member` 及 token。正式部署需设置 `SAGE_DEMO_LOGIN=0`。

### 1.3 当前家庭（多家庭）

一个用户可加入多个家庭/组织，每个家庭独立角色。后端不在服务端保存“当前家庭”，由 App 本地保存 `current_home_id`，后续接口通过 `home_id` 查询参数或请求体传入。

---

## 2. 核心枚举

前端请直接使用以下字符串值，不要自行改写。

### 2.1 家庭与角色

| 字段 | 可选值 | 含义 |
|------|--------|------|
| `home.mode` | `personal` | 个人模式 |
| | `managed` | 集体模式（家庭/组织） |
| `membership.role` | `owner` | 所有者（创建者） |
| | `admin` | 管理员 |
| | `member` | 普通成员 |
| `home.medium_risk_policy` | `auto_fallback` | 中危默认倒计时后自动隔离（默认） |
| | `admin_approval` | 中危先走管理员审批，倒计时到期仍按兜底自动隔离 |

### 2.2 设备状态

| 字段 | 可选值 | 含义 |
|------|--------|------|
| `binding_status` | `unclaimed` | 未认领 |
| | `pending_confirm` | 待确认加入 |
| | `bound` | 已绑定 |
| | `rejected` | 已拒绝 |
| `binding_source` | `self_claim` | 用户自行认领 |
| | `admin_assign` | 管理员分配 |
| | `demo` | 演示数据 |
| `protection_status` | `unprotected` | 未开启防护 |
| | `protected` | 防护中 |
| | `pending_isolation` | 中危倒计时中，待隔离 |
| | `isolated` | 已隔离 |
| | `restricted` | 受限（管理员限制/受限类型） |
| `risk_level` | `low` | 低危 |
| | `medium` | 中危 |
| | `high` | 高危 |
| `restriction_type` | `none` | 无限制 |
| | `type_limit` | 受限设备类型 |
| | `risk_limit` | 因风险限制 |

### 2.3 审批、告警、隔离

| 字段 | 可选值 |
|------|--------|
| `approval.request_type` | `restricted_add`（申请添加受限设备）、`restricted_remove`（申请解除限制）、`isolation_release`（申请解除隔离）、`isolation_approve`（中危隔离审批） |
| `approval.status` | `pending`、`approved`、`rejected`、`withdrawn`、`expired` |
| `approval.execution_status` | `not_started`、`success`、`failed` |
| `alert.status` | `open`、`acknowledged`、`resolved` |
| `alert.severity` | `low`、`medium`、`high` |
| `isolation.trigger_type` | `auto_high`、`countdown`、`manual`、`admin_approval` |
| `isolation.status` | `pending_countdown`、`active`、`released`、`cancelled`、`rejected`、`expired`、`failed` |

### 2.4 邀请码/认领码

| 字段 | 可选值 |
|------|--------|
| `code_type` | `invite`（邀请加入家庭）、`claim`（认领设备） |
| `status` | `active`、`used`、`expired`、`revoked` |

---

## 3. 核心数据对象

### 3.1 User

```json
{
  "id": 1,
  "username": "alice",
  "phone": "13800000001",
  "role": "user",
  "is_active": true,
  "created_at": "2026-12-17T08:00:00"
}
```

### 3.2 Home

```json
{
  "id": 10,
  "name": "我的家",
  "mode": "personal",
  "owner_id": 1,
  "medium_risk_policy": "auto_fallback",
  "role": "owner",
  "created_at": "2026-12-17T08:00:00",
  "updated_at": "2026-12-17T08:00:00"
}
```

### 3.3 Gateway

```json
{
  "id": 5,
  "home_id": 10,
  "name": "客厅网关",
  "gateway_uid": "gw-10-a1b2c3d4",
  "adapter_type": "mock",
  "status": "online",
  "last_seen": "2026-12-17T08:00:00",
  "created_at": "2026-12-17T08:00:00"
}
```

### 3.4 Device

```json
{
  "id": 21,
  "device_id": "mock-gw-10-a1b2c3d4-1",
  "home_id": 10,
  "gateway_id": 5,
  "name": "Smart Camera",
  "device_type": "Smart Camera",
  "room": "客厅",
  "ip_address": "192.168.10.100",
  "binding_status": "bound",
  "binding_source": "self_claim",
  "protection_status": "protected",
  "risk_level": "low",
  "restriction_type": "none",
  "restriction_reason": null,
  "owner_user_id": 1,
  "created_at": "2026-12-17T08:00:00",
  "updated_at": "2026-12-17T08:00:00"
}
```

> 前端请求路径里的 `{device_id}` 使用公开的 `device_id` 字符串，不是数据库主键 `id`。

### 3.5 AccessCode

```json
{
  "id": 3,
  "code": "INV-7K2M9QXA",
  "code_type": "invite",
  "home_id": 10,
  "device_id": null,
  "expires_at": "2026-12-18T08:00:00",
  "max_uses": 1,
  "used_count": 0,
  "status": "active",
  "created_at": "2026-12-17T08:00:00"
}
```

### 3.6 ApprovalRequest

```json
{
  "id": 8,
  "home_id": 10,
  "device_id": "dev-ab12cd34",
  "device_name": "Smart Lock",
  "applicant_id": 2,
  "applicant_username": "member1",
  "request_type": "restricted_remove",
  "status": "pending",
  "reason": "已排查误报",
  "decision_reason": null,
  "decided_by": null,
  "decided_at": null,
  "execution_status": "not_started",
  "execution_error": null,
  "expires_at": "2026-12-18T08:00:00",
  "created_at": "2026-12-17T08:00:00",
  "updated_at": "2026-12-17T08:00:00"
}
```

### 3.7 Alert

```json
{
  "id": 12,
  "home_id": 10,
  "device_id": "mock-gw-10-a1b2c3d4-1",
  "device_name": "Smart Camera",
  "alert_type": "Risk event (high)",
  "severity": "high",
  "confidence": 0.98,
  "description": "检测到 C2 通信",
  "status": "open",
  "created_at": "2026-12-17T08:00:00",
  "updated_at": "2026-12-17T08:00:00",
  "resolved_at": null
}
```

### 3.8 IsolationRecord

```json
{
  "id": 4,
  "home_id": 10,
  "device_id": "mock-gw-10-a1b2c3d4-1",
  "device_name": "Smart Camera",
  "trigger_type": "auto_high",
  "status": "active",
  "reason": "C2 通信",
  "requested_by": null,
  "approved_by": null,
  "countdown_until": null,
  "cooldown_until": "2026-12-17T08:01:00",
  "started_at": "2026-12-17T08:00:00",
  "ended_at": null,
  "created_at": "2026-12-17T08:00:00"
}
```

### 3.9 Notification

```json
{
  "id": 15,
  "user_id": 1,
  "home_id": 10,
  "title": "高危设备已自动隔离",
  "body": "Smart Camera 触发高危规则，系统已自动隔离：C2 通信",
  "notif_type": "isolation",
  "related_type": "isolation",
  "related_id": 4,
  "read_at": null,
  "created_at": "2026-12-17T08:00:00"
}
```

---

## 4. 核心业务流程

### 4.1 首次进入 / 我的页

1. 登录或注册后调用 `GET /api/v1/auth/me`，返回用户信息和已加入的家庭列表。
2. 提供两个入口：
   - **创建我的家（个人模式）**：`POST /api/v1/homes`，`mode` 默认 `personal`。
   - **加入家庭/组织（集体模式）**：`POST /api/v1/homes/join` 或 `POST /api/v1/codes/redeem`，提交邀请码或扫码得到的 code。
3. 用户可加入多个家庭；切换家庭时，App 更新本地 `current_home_id`。

### 4.2 个人模式流程

```text
创建个人家庭
  -> 管理员/所有者绑定网关 POST /api/v1/gateways
  -> 发现新设备 POST /api/v1/devices/discover
  -> 一键确认认领 POST /api/v1/devices/{device_id}/claim
  -> 设备变为 bound + protected
```

### 4.3 集体模式流程

```text
管理员创建 managed 家庭
  -> 生成邀请码 POST /api/v1/codes/invite
  -> 成员填写/扫码邀请码加入 POST /api/v1/homes/join
  -> 管理员绑定网关 POST /api/v1/gateways
  -> 管理员预置设备 POST /api/v1/devices
     - 指定 assign_to_user_id：设备为 pending_confirm，成员确认加入
     - 不指定：设备为 unclaimed，可生成认领码 POST /api/v1/codes/claim
  -> 成员查看管理员已分配设备 GET /api/v1/devices?home_id=
  -> 对待确认设备点“确认加入” POST /api/v1/devices/{device_id}/confirm
  -> 受限设备点“申请添加/申请解除”
     POST /api/v1/devices/{device_id}/restriction-requests
  -> 管理员审批 GET /api/v1/approvals?home_id=...
     POST /api/v1/approvals/{approval_id}/approve|reject
```

### 4.4 审批状态机

```text
成员提交申请
  -> pending（设备保持原状态）
  -> 管理员通过 / 管理员驳回 / 申请人撤回 / 超时自动过期
  -> 通过后系统执行动作，记录 execution_status = success | failed
  -> 成功：回写设备状态 + 通知申请人
  -> 失败 / 驳回 / 撤回 / 过期：设备保持原状态 + 通知原因
```

规则：

- 同一设备同一类型只允许存在一条 `pending` 申请，重复提交返回 `400`。
- `restricted_add` 通过：设备绑定到申请人并开启防护，清除限制。
- `restricted_remove` 通过：清除设备限制，若已绑定则恢复 `protected`。
- `isolation_release` 通过：解除当前生效隔离，恢复 `protected`。
- `isolation_approve` 通过：将中危倒计时隔离立即生效。
- 审批结果会写入 `notifications`，App 通过通知接口轮询。

### 4.5 风险分级与隔离策略

| 风险等级 | 后端行为 | 设备状态 |
|----------|----------|----------|
| `low` | 只生成告警和通知，不隔离 | `protection_status` 不变 |
| `medium` | 创建倒计时隔离单，到期自动隔离；用户可确认/取消；集体模式 `admin_approval` 策略会生成审批单，但倒计时到期仍按兜底自动隔离 | `pending_isolation` -> `isolated` / 取消后恢复 `protected` |
| `high` | 立即自动隔离，不等待用户或管理员；事后通知 + 写审计 | `isolated` |

解除隔离：

- 个人模式：必须 `confirm=true`、填写 `reason`，冷却期结束后才允许；高危解除还必须 `confirm_high_risk=true`。
- 集体模式：普通成员只能提交 `isolation_release` 申请，由管理员审批；管理员可直接解除（同样需要确认、原因、冷却期，高危需 `confirm_high_risk=true`）。
- 高危解除不应放在 App 快捷操作中，建议放在设备详情二级确认页。

### 4.6 个人模式升级为集体模式

`POST /api/v1/homes/{home_id}/upgrade`，仅家庭所有者（或平台管理员）可调用；升级后 `mode` 变为 `managed`，可生成邀请码、分配成员等。

---

## 5. API 清单

> 以下所有接口除 `/auth/register`、`/auth/login`、`/auth/demo-login`、`/auth/refresh` 外，均需 `Authorization: Bearer <access_token>`。

### 5.1 认证

| 方法 | 路径 | 说明 | 请求体 |
|------|------|------|--------|
| POST | `/api/v1/auth/register` | 注册 | `{username, password, phone?}` |
| POST | `/api/v1/auth/login` | 用户名/手机号 + 密码登录 | `{account, password}` |
| POST | `/api/v1/auth/refresh` | 刷新 token | `{refresh_token}` |
| POST | `/api/v1/auth/demo-login` | 测试环境演示登录 | `{account: "admin" \| "member"}` |
| GET | `/api/v1/auth/me` | 当前用户 + 已加入家庭 | - |

注册/登录/演示登录返回：

```json
{
  "user": { "...": "User 对象" },
  "access_token": "...",
  "refresh_token": "...",
  "token_type": "bearer"
}
```

`/auth/me` 返回：

```json
{
  "user": { "...": "User 对象" },
  "homes": [
    { "id": 10, "name": "我的家", "mode": "personal", "role": "owner", "...": "..." }
  ]
}
```

### 5.2 家庭 / 组织

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/homes` | 登录用户 | 创建家庭/组织 | `{name, mode?: "personal" \| "managed"}` |
| GET | `/api/v1/homes` | 登录用户 | 我的家庭列表（含角色） | - |
| POST | `/api/v1/homes/join` | 登录用户 | 邀请码/认领码加入 | `{code}` |
| POST | `/api/v1/homes/{home_id}/upgrade` | owner/平台管理员 | 个人模式升级为集体模式 | - |
| POST | `/api/v1/homes/{home_id}/policy` | owner/admin | 设置中危策略 | `{medium_risk_policy: "auto_fallback" \| "admin_approval"}` |
| GET | `/api/v1/homes/{home_id}/members` | 家庭成员 | 成员列表 | - |

`/homes/join` 与 `/codes/redeem` 返回：

- 邀请码：

```json
{
  "type": "invite",
  "home": { "...": "Home 对象" },
  "membership": { "home_id": 10, "role": "member" }
}
```

- 认领码：

```json
{
  "type": "claim",
  "device": { "...": "Device 对象" }
}
```

### 5.3 网关

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/gateways` | owner/admin | 绑定模拟/真实网关 | `{home_id, name, gateway_uid?, adapter_type?: "mock"}` |
| GET | `/api/v1/gateways?home_id=` | 家庭成员 | 网关列表 | - |
| POST | `/api/v1/gateways/{gateway_id}/heartbeat` | 家庭成员 | 模拟网关心跳 | - |

> 当前阶段 `adapter_type` 只实现 `mock`；传 `real` 后调用设备发现会返回 `501`。

### 5.4 设备

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/devices?home_id=&binding_status=` | 家庭成员 | 设备列表；管理员看全部，普通成员看自己/未分配设备 | - |
| POST | `/api/v1/devices/discover` | 家庭成员 | 通过模拟网关发现设备 | `{home_id, gateway_id?}` |
| POST | `/api/v1/devices` | owner/admin | 预置设备/分配给成员 | `{home_id, name, device_id?, device_type?, room?, ip_address?, binding_source?, assign_to_user_id?}` |
| GET | `/api/v1/devices/{device_id}` | 家庭成员 | 设备详情 | - |
| POST | `/api/v1/devices/{device_id}/assign` | owner/admin | 分配设备给成员 | `{user_id}` |
| POST | `/api/v1/devices/{device_id}/claim` | 家庭成员 | 个人模式一键认领 | - |
| POST | `/api/v1/devices/{device_id}/confirm` | 被分配成员/admin | 集体模式确认加入 | - |
| POST | `/api/v1/devices/{device_id}/restrict` | owner/admin | 管理员限制设备 | `{reason, restriction_type?: "risk_limit" \| "type_limit"}` |
| POST | `/api/v1/devices/{device_id}/restriction-requests` | 家庭成员 | 申请添加/解除受限设备 | `{request_type: "restricted_add" \| "restricted_remove", reason}` |

说明：

- 管理员预置设备时，如果传 `assign_to_user_id`，设备进入 `pending_confirm`，被分配成员调用 `/confirm` 后变为 `bound + protected`。
- 管理员预置设备不指定用户时，设备为 `unclaimed`，可生成认领码让成员认领。
- 普通成员列表只返回 `owner_user_id` 为自己或为空的设备；管理员返回家庭全部设备。
- `restricted_add` 申请：设备当前未正常绑定/未受防护时提交；通过后绑定申请人并开启防护。
- `restricted_remove` 申请：设备处于受限状态时提交；通过后清除限制并恢复防护。

### 5.5 风险事件与隔离

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/devices/{device_id}/risk-events` | owner/admin | 注入/上报风险事件，驱动分级隔离 | `{risk_level, reason, confidence?, alert_type?, countdown_seconds?}` |
| POST | `/api/v1/devices/{device_id}/isolation/confirm` | 家庭成员 | 确认中危倒计时隔离，立即生效 | - |
| POST | `/api/v1/devices/{device_id}/isolation/cancel` | 家庭成员/管理员（受策略限制） | 取消中危倒计时 | - |
| POST | `/api/v1/devices/{device_id}/isolation/release` | 个人模式成员/admin；集体模式仅管理员 | 直接解除隔离 | `{reason, confirm: true, confirm_high_risk?}` |
| POST | `/api/v1/devices/{device_id}/isolation/release-requests` | 家庭成员 | 提交解除隔离申请（集体模式普通成员用） | `{reason}` |
| GET | `/api/v1/devices/{device_id}/isolation-records` | 家庭成员 | 隔离历史记录 | - |

`risk-events` 返回：

```json
{
  "action": "countdown_started",
  "alert": { "...": "Alert 对象" },
  "isolation": { "...": "IsolationRecord 对象" },
  "approval": null,
  "countdown_until": "2026-12-17T08:01:00"
}
```

`action` 取值：`observe`（低危）、`countdown_started`（中危倒计时开始）、`auto_isolated`（高危自动隔离）、`already_isolated`（已处于隔离）、`countdown_already_running`（已有倒计时）。

### 5.6 邀请码 / 认领码

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/codes/invite` | owner/admin | 生成邀请码 | `{home_id, expires_minutes?, max_uses?}` |
| POST | `/api/v1/codes/claim` | owner/admin | 为设备生成认领码 | `{home_id, device_id, expires_minutes?, max_uses?}` |
| POST | `/api/v1/codes/redeem` | 登录用户 | 兑换邀请码/认领码 | `{code}` |
| GET | `/api/v1/codes?home_id=` | owner/admin | 查看家庭码列表 | - |

- 二维码由 App 端生成/扫描，后端只返回和校验 code 字符串。
- 认领码兑换要求用户已经是该家庭成员；未加入需先兑换邀请码。
- 码有 `expires_at`、`max_uses`、`used_count`、`status`，过期或次数用尽返回 `400`。

### 5.7 审批

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| GET | `/api/v1/approvals?home_id=&status=` | 家庭成员 | 管理员看家庭全部；普通成员只看自己的申请 | - |
| POST | `/api/v1/approvals/{approval_id}/approve` | owner/admin | 通过并执行 | `{reason?}` |
| POST | `/api/v1/approvals/{approval_id}/reject` | owner/admin | 驳回 | `{reason?}` |
| POST | `/api/v1/approvals/{approval_id}/withdraw` | 申请人 | 撤回自己的待审批申请 | - |

注意：

- 审批通过后需要检查 `status == "approved"` 且 `execution_status == "success"`；若 `execution_status == "failed"`，设备保持原状态，`execution_error` 给出原因。
- 审批被驳回/撤回/过期时设备保持原状态，`decision_reason` 给出原因。
- `GET /approvals` 会顺便触发一次超时过期处理。

### 5.8 告警

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/alerts?home_id=&status=&device_id=` | 家庭成员 | 告警列表 | - |
| POST | `/api/v1/alerts/{alert_id}/ack` | 家庭成员 | 确认告警 | - |
| POST | `/api/v1/alerts/{alert_id}/resolve` | 家庭成员 | 解决告警 | - |

告警状态：`open` -> `acknowledged` -> `resolved`；已解决告警再次 ack 返回 `400`。

### 5.9 通知

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/notifications?unread_only=false` | 登录用户 | 当前用户通知列表 | - |
| POST | `/api/v1/notifications/{notification_id}/read` | 通知所属用户 | 标记单条已读 | - |
| POST | `/api/v1/notifications/read-all` | 登录用户 | 全部标记已读 | 返回 `{updated: n}` |

Android 端建议定时轮询通知接口（或后续接 WebSocket），不要依赖 FCM/Google 服务。

### 5.10 管理端辅助接口

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| GET | `/api/v1/audit-logs?home_id=&limit=` | owner/admin | 审计日志 | - |
| POST | `/api/v1/admin/demo/inject` | owner/admin | 演示模式注入场景数据 | `{scenario: "mirai" \| "ransomware" \| "exfiltration" \| "darpa", home_id}` |

`admin/demo/inject` 会调用现有场景生成器并同步 `binding_source=demo` 的设备到指定家庭，返回：

```json
{
  "status": "success",
  "scenario": "mirai",
  "home_id": 10,
  "demo_devices": 12
}
```

> 该接口仅管理端使用；手机端不要展示这些场景名和演示注入入口。

---

## 6. 前端页面与接口映射建议

### 6.1 手机端（Android 原生）

| 页面 | 主要接口 |
|------|----------|
| 登录/注册 | `/auth/login`、`/auth/register`、`/auth/demo-login` |
| 首次进入/我的页 | `/auth/me`、`/homes`、`/homes` 创建、`/homes/join` |
| 个人模式添加设备 | `/gateways`、`/devices/discover`、`/devices/{id}/claim` |
| 集体模式设备页 | `/devices?home_id=`、`/devices/{id}/confirm` |
| 受限设备申请 | `/devices/{id}/restriction-requests`、`/approvals`、`/approvals/{id}/withdraw` |
| 设备详情 | `/devices/{id}`、`/devices/{id}/isolation-records`、`/alerts?home_id=&device_id=` |
| 告警中心 | `/alerts?home_id=`、`/alerts/{id}/ack`、`/alerts/{id}/resolve` |
| 通知中心 | `/notifications`、`/notifications/{id}/read`、`/notifications/read-all` |
| 隔离操作 | `/devices/{id}/isolation/confirm`、`/cancel`、`/release`、`/release-requests` |

### 6.2 管理端网页

| 功能 | 接口 |
|------|------|
| 创建家庭/组织 | `POST /homes` |
| 绑定网关 | `POST /gateways`、`GET /gateways?home_id=` |
| 预置/分配设备 | `POST /devices`、`POST /devices/{id}/assign` |
| 生成邀请码/认领码 | `POST /codes/invite`、`POST /codes/claim`、`GET /codes` |
| 审批受限设备/解除隔离 | `GET /approvals`、`POST /approvals/{id}/approve\|reject` |
| 查看未认领设备并标记风险 | `GET /devices?home_id=&binding_status=unclaimed`、`POST /devices/{id}/restrict`、`POST /devices/{id}/risk-events` |
| 中危策略 | `POST /homes/{id}/policy` |
| 演示模式注入 | `POST /admin/demo/inject` |
| 审计日志 | `GET /audit-logs?home_id=` |

---

## 7. 联调与测试建议

### 7.1 快速联调顺序

1. `POST /api/v1/auth/demo-login` 或注册两个账号（管理员 + 成员）。
2. 管理员创建 `managed` 家庭并绑定 mock 网关。
3. 管理员生成邀请码，成员兑换加入。
4. 管理员预置设备并分配，成员确认。
5. 管理员对设备调用 `/risk-events` 测试 `low / medium / high` 三种策略。
6. 成员提交受限/解除隔离申请，管理员在 `/approvals` 审批。
7. 查看 `/alerts`、`/notifications`、`/audit-logs` 验证闭环。

### 7.2 后端环境变量

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `SAGE_DATABASE_URL` | 本地 `sqlite:///.../iot_security.db` | 测试服务器可切 PostgreSQL |
| `SAGE_SECRET_KEY` | 开发默认值 | 正式部署必须替换 |
| `SAGE_DEMO_LOGIN` | `1` | 设为 `0` 关闭演示登录 |
| `SAGE_ACCESS_TOKEN_MINUTES` | `720` | access token 有效期 |
| `SAGE_REFRESH_TOKEN_DAYS` | `30` | refresh token 有效期 |
| `SAGE_APPROVAL_TIMEOUT_MINUTES` | `1440` | 审批自动过期时间 |
| `SAGE_MEDIUM_COUNTDOWN_SECONDS` | `60` | 中危倒计时秒数 |
| `SAGE_RELEASE_COOLDOWN_SECONDS` | `60` | 解除隔离冷却秒数 |

### 7.3 运行与回归

```bash
# 启动后端（项目根目录）
python run_server.py

# 原有大屏/模型回归
python verify_system.py

# v1 业务接口自动化测试
python -m pytest tests/test_v1.py -q
```

---

## 8. 当前边界与后续计划

1. **模拟网关**：当前 `adapter_type=mock` 可用，`real` 仅预留接口；真实网关接入时保持 `/devices/discover` 等接口不变。
2. **模型结果接入**：现有 GraphSAGE 扫描接口 `/api/run_analysis` 仍服务原管理大屏；后续可将模型输出映射到 `/devices/{id}/risk-events` 与 v1 告警表。
3. **实时推送**：当前 App 通过轮询通知/告警/设备接口获取状态，WebSocket 尚未接入。
4. **当前家庭**：服务端不保存 `current_home_id`，由 App 本地维护并在请求中传入 `home_id`。
5. **二维码**：后端只返回/校验 code 字符串，二维码渲染和扫码由 Android 端完成。
6. **演示注入**：会重置检测层（`DeviceNode / TrafficLog / ThreatAlert / AttackChain`）数据，仅管理端测试使用，不要暴露给手机端。

---

如有接口字段调整，以 `http://127.0.0.1:8001/docs` 的 OpenAPI 实时定义为准，并同步更新本文件。

---

## 9. 移动端补录（用户侧缺失接口）

> 仅补录 §5 尚未定义、手机端普通用户需要的最小接口与增量字段；已存在的接口不重复。
> 沿用 §1.1：除标明“公开”的接口外均需 Bearer；成功 `200`，错误 `{"detail": "错误说明"}`；路径前缀 `/api/v1`，时间为不带时区后缀的 UTC ISO 8601 字符串。  
> 本补录是契约补充，不表示后端已经实现；现有对象只列新增字段。

### 9.1 认证与账号

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/auth/logout` | 登录用户 | 退出登录并吊销当前会话 | `{refresh_token}` |
| POST | `/api/v1/auth/password-reset/request` | 公开 | 发送找回密码验证码 | `{account}` |
| POST | `/api/v1/auth/password-reset/confirm` | 公开 | 验证码重置密码 | `{account, code, new_password}` |

- `logout` 返回 `{"status": "success"}`；当前 access_token 与 refresh_token 均不可再用，重复调用仍返回成功。
- `password-reset/request` 返回 `{"status": "success", "expires_in": 300}`；无论账号是否存在均返回相同结果，不泄露账号信息。
- `new_password` 长度 6–72；验证码错误或过期返回 `400`。

### 9.2 家庭与成员

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/homes/{home_id}/members/{user_id}/role` | owner | 调整成员角色 | `{role: "admin" / "member"}` |
| POST | `/api/v1/homes/{home_id}/members/{user_id}/remove` | owner/admin | 移除成员 | - |
| POST | `/api/v1/homes/{home_id}/transfer-owner` | owner | 转让所有者 | `{new_owner_id}` |
| POST | `/api/v1/homes/{home_id}/leave` | 家庭成员 | 退出家庭 | - |

- 角色调整返回 `HomeMember`；不可把所有者改为 `admin/member`。
- `remove`：owner 可移除 `admin/member`，admin 仅可移除 `member`；不可移除 owner；返回 `{"status": "success"}`。
- `transfer-owner` 返回 `Home`，`owner_id` 更新，原 owner 变为 `admin`。
- `leave` 返回 `{"status": "success"}`；owner 需先转让，否则 `400`。

### 9.3 网关配对

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/gateways/pair` | owner/admin | 扫码/输入配对码添加网关 | `{home_id, pairing_code, name?}` |

- 二维码只承载 `pairing_code` 字符串；成功返回 `Gateway`（含 `is_demo`）。
- 配对码无效或过期 `400`，已绑定 `409`；当前阶段仅支持模拟网关。

### 9.4 设备状态与展示字段（现有对象增量）

以下字段追加到现有 `Device` 返回对象，原字段不变：

| 新增字段 | 类型 | 说明 |
|------|------|------|
| `online_status` | `"online" / "offline" / "unknown"` | 设备在线状态；无法确认时返回 `unknown` |
| `last_seen_at` | `string / null` | 最近在线时间 |
| `active_isolation` | `object / null` | 当前活跃或倒计时中的隔离摘要：`{id, status, trigger_type, countdown_until, cooldown_until}`；无则为 `null` |
| `allowed_actions` | `string[]` | 当前用户可执行操作：`claim`、`confirm`、`restricted_add`、`restricted_remove`、`isolation_confirm`、`isolation_cancel`、`isolation_manual`、`isolation_protect_request`、`isolation_release`、`isolation_release_request` |

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| GET | `/api/v1/meta/device-types` | 登录用户 | 设备类型中文名与图标字典 | - |

`/meta/device-types` 返回：

```json
[
  { "device_type": "Smart Camera", "display_name": "智能摄像头", "icon_key": "camera" }
]
```

### 9.5 告警详情、处理经过与误报反馈

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/alerts/{alert_id}` | 家庭成员 | 告警详情、处理经过与可执行操作 | - |
| POST | `/api/v1/alerts/{alert_id}/false-positive-feedback` | 家庭成员 | 提交误报反馈 | `{reason}` |

`Alert` 现有对象新增：`user_reason`（用户可读原因）、`is_demo`。

`GET /alerts/{alert_id}` 返回：

```json
{
  "alert": { "...Alert 现有字段", "user_reason": "发现异常联网行为，已自动隔离保护", "is_demo": false },
  "allowed_actions": ["ack", "false_positive_feedback", "isolation_release_request"],
  "isolation": { "...IsolationRecord 补充后对象" },
  "approval": { "...ApprovalRequest 补充后对象" },
  "timeline": [
    {
      "event": "detected",
      "title": "发现异常",
      "description": "发现异常联网行为",
      "occurred_at": "2026-12-17T08:00:00",
      "tone": "warning"
    }
  ],
  "false_positive_feedback": null
}
```

- `isolation`、`approval`、`false_positive_feedback` 无对应记录时为 `null`。
- `allowed_actions` 复用 §9.4 的隔离操作值，并增加 `ack`、`resolve`、`false_positive_feedback`；由服务端按角色、模式、当前状态计算。
- `timeline[].event` 取值：`detected`、`observe`、`countdown_started`、`isolated`、`released`、`resolved`、`approval_submitted`、`approval_approved`、`approval_rejected`、`approval_withdrawn`、`approval_expired`、`false_positive_submitted`、`false_positive_result`；`tone` 取值：`info`、`warning`、`success`、`danger`。
- 误报反馈返回 `FalsePositiveFeedback`；同一告警已有 `pending` 反馈时再次提交返回 `409`：

```json
{
  "id": 6,
  "alert_id": 12,
  "status": "pending",
  "reason": "家中门锁正常操作，疑似误报",
  "result_text": null,
  "created_at": "2026-12-17T08:05:00",
  "updated_at": "2026-12-17T08:05:00"
}
```

- `status`：`pending`、`accepted`、`rejected`；`result_text` 为管理员复核后的用户可读结果。

### 9.6 主动隔离保护与申请

| 方法 | 路径 | 权限 | 说明 | 请求体 |
|------|------|------|------|--------|
| POST | `/api/v1/devices/{device_id}/isolation/manual` | 个人模式家庭成员；集体模式 owner/admin | 立即开启隔离保护 | `{reason, confirm: true}` |
| POST | `/api/v1/devices/{device_id}/isolation/protect-requests` | 家庭成员 | 提交主动隔离保护申请（集体模式普通成员） | `{reason}` |

- 两者均要求设备当前没有活跃隔离或待确认倒计时，否则 `400`；`confirm: true` 必填且 `reason` 非空。
- `manual` 成功返回 `IsolationRecord`：`status=active`、`trigger_type=manual`；复用现有 `trigger_type.manual` 枚举。
- `protect-requests` 返回 `ApprovalRequest`，`request_type` 新增取值 `isolation_request`；审批通过后按 `manual` 生成活跃隔离记录，驳回/撤回/过期时设备保持原状态。审批动作沿用 §5.7。
- `ApprovalRequest` 现有对象新增：`user_reason`、`user_decision_reason`（均为用户可读文本，可为 `null`）、`is_demo`；`IsolationRecord` 现有对象新增：`user_reason`、`is_demo`。

### 9.7 首页总览与同步状态

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/homes/{home_id}/security-overview` | 家庭成员 | 首页安全总览与统计 | - |
| GET | `/api/v1/homes/{home_id}/sync-status` | 家庭成员 | 边缘防护与云端同步状态 | - |
| POST | `/api/v1/homes/{home_id}/sync-status/retry` | 家庭成员 | 重试同步 | - |

`GET /homes/{home_id}/security-overview` 返回：

```json
{
  "home_id": 10,
  "is_demo": false,
  "safety_status": "attention",
  "score": 82,
  "summary": "客厅摄像头发现异常，已自动隔离保护",
  "abnormal_device_count": 1,
  "isolated_device_count": 1,
  "pending_count": 1,
  "updated_at": "2026-12-17T08:00:00"
}
```

- `safety_status`：`safe`（安全）、`attention`（需关注）、`danger`（高风险）、`empty`（暂无设备）；`score` 为 `0–100` 整数或 `null`，`null` 时显示“待评估”。
- `pending_count` 为待确认的倒计时隔离数；`abnormal_device_count` 为当前异常设备数；`isolated_device_count` 为已隔离设备数。

`GET /homes/{home_id}/sync-status` 与 `POST /homes/{home_id}/sync-status/retry` 返回：

```json
{
  "home_id": 10,
  "edge_status": "online",
  "cloud_sync_status": "synced",
  "last_synced_at": "2026-12-17T08:00:00",
  "last_error": null,
  "retryable": false,
  "updated_at": "2026-12-17T08:00:00"
}
```

- `edge_status`：`online`、`offline`、`unknown`；`cloud_sync_status`：`synced`、`syncing`、`failed`。
- `last_error` 仅返回用户可读原因；`retryable` 表示当前失败是否允许重试。

### 9.8 消息中心

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/notifications/inbox?home_id=&category=&unread_only=false&cursor=&limit=20` | 登录用户 | 当前家庭消息分页列表与未读数 | - |
| POST | `/api/v1/notifications/inbox/read-all` | 登录用户 | 指定家庭全部标记已读 | `{home_id}` |

- `home_id` 必填；`category` 可选：`pending_confirm`、`auto_isolated`、`recovered`、`false_positive`、`system`；`limit` 默认 20、最大 50。
- `Notification` 现有对象新增：`category`、`device_id`（公开设备字符串，可为 `null`）、`user_title`、`user_body`（用户可读文本）、`is_demo`。
- 返回 `NotificationPage`；`read-all` 返回 `{"updated": 2, "home_id": 10}`。

```json
{
  "items": [
    { "...Notification 补充后对象" }
  ],
  "unread_count": 3,
  "next_cursor": null
}
```

### 9.9 演示数据隔离

- `Home` 现有对象新增只读字段 `is_demo: boolean`；`Device`、`Gateway`、`Alert`、`IsolationRecord`、`ApprovalRequest`、`Notification` 及本补录新增对象同样返回 `is_demo`。真实家庭始终为 `false`，演示家庭为 `true`，客户端不得写入。
- 现有家庭内列表/详情接口新增可选查询参数 `include_demo?: boolean`（默认 `false`）：真实家庭不返回演示数据；演示家庭仅返回自身演示数据。正式环境禁止创建演示家庭，手机端不展示演示注入入口。

### 9.10 手表摘要（预留，不要求真实同步）

| 方法 | 路径 | 权限 | 说明 | 请求体/参数 |
|------|------|------|------|-------------|
| GET | `/api/v1/watch/summary?home_id=` | 家庭成员 | 手表摘要预览（预留，仅字段定义，不实现真实同步） | - |

```json
{
  "home_id": 10,
  "safety_status": "safe",
  "abnormal_device_count": 0,
  "isolated_device_count": 0,
  "pending_count": 0,
  "last_synced_at": "2026-12-17T08:00:00",
  "is_demo": false
}
```

- `safety_status` 沿用 §9.7 枚举；`last_synced_at` 可为 `null`。本接口不新增手表绑定、写入或真实同步能力。
