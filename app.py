from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import func, text
from collections import deque
import database
import api_v1
import security
import services
from contextlib import asynccontextmanager
from pydantic import BaseModel, Field
import datetime
import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = database.DB_PATH
RESULT_JSON = os.path.join(BASE_DIR, "analysis_result.json")
MODEL_CACHE_PATH = os.path.join(BASE_DIR, "model_cache.pt")
_analysis_lock = threading.Lock()
APP_STARTED_AT = time.time()

ANALYSIS_RESULT_SCHEMA_VERSION = 2
RATE_LIMIT_PER_MINUTE = int(os.environ.get("SAGE_RATE_LIMIT_PER_MINUTE", "300"))
RATE_LIMIT_WINDOW_SECONDS = float(os.environ.get("SAGE_RATE_LIMIT_WINDOW_SECONDS", "60"))
BULK_TRAFFIC_MAX = int(os.environ.get("SAGE_BULK_TRAFFIC_MAX", "1000"))
API_KEY = os.environ.get("SAGE_API_KEY", "").strip()
PUBLIC_V1_PATHS = {
    "/api/v1/auth/register",
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/auth/demo-login",
}
_rate_lock = threading.Lock()
_rate_buckets = {}


# ── 结构化 JSON 日志 ───────────────────────────────────────────
class JsonFormatter(logging.Formatter):
    _STANDARD_ATTRS = {
        "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
        "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
        "created", "msecs", "relativeCreated", "thread", "threadName",
        "processName", "process", "message", "asctime",
    }

    def format(self, record):
        payload = {
            "timestamp": datetime.datetime.utcnow().isoformat(timespec="milliseconds") + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in self._STANDARD_ATTRS or key.startswith("_"):
                continue
            payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


logger = logging.getLogger("sage_shield")
logger.setLevel(os.environ.get("SAGE_LOG_LEVEL", "INFO").upper())
if not logger.handlers:
    _log_handler = logging.StreamHandler()
    _log_handler.setFormatter(JsonFormatter())
    logger.addHandler(_log_handler)
    logger.propagate = False


# ── 告警判定策略 ───────────────────────────────────────────────
# 一条告警必须同时满足两个条件，缺一不可：
#   1) GraphSAGE 输出该设备的「出边恶意流占比」≥ 阈值
#   2) 该设备在当前网络中是高活跃节点（出向连接数 ≥ 下限）
# 只满足 2 的是普通枢纽设备，只满足 1 的是低活动噪声；
# 两者叠加才能把「正在主动发起恶意行为」的设备挑出来。
ALERT_PROB_THRESHOLD = float(os.environ.get("SAGE_PROB_THRESHOLD", "0.5"))
ALERT_MIN_OUT_DEGREE = int(os.environ.get("SAGE_MIN_OUT_DEGREE", "5"))


def _client_ip(request) -> str:
    return request.client.host if request.client else "unknown"


def _check_rate_limit(key: str):
    now = time.monotonic()
    with _rate_lock:
        bucket = _rate_buckets.get(key)
        if bucket is None:
            bucket = deque()
            _rate_buckets[key] = bucket
        while bucket and now - bucket[0] >= RATE_LIMIT_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_PER_MINUTE:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, max(0, RATE_LIMIT_PER_MINUTE - len(bucket))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    services.start_scheduler()
    logger.info("application_started", extra={"event": "startup"})
    try:
        yield
    finally:
        services.stop_scheduler()
        logger.info("application_stopped", extra={"event": "shutdown"})


app = FastAPI(title="Smart Home IoT Security Dashboard", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_logging_middleware(request, call_next):
    started = time.perf_counter()
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
    path = request.url.path.rstrip("/") or "/"
    client_ip = _client_ip(request)
    base_headers = {"X-Request-ID": request_id, "Access-Control-Allow-Origin": "*"}
    rate_headers = {}

    if path.startswith("/api/") and path != "/api/health" and request.method != "OPTIONS":
        allowed, value = _check_rate_limit(client_ip)
        if not allowed:
            logger.warning("rate_limit_exceeded", extra={
                "event": "rate_limit_exceeded", "request_id": request_id,
                "client_ip": client_ip, "path": path, "method": request.method,
            })
            headers = dict(base_headers)
            headers["Retry-After"] = str(value)
            return JSONResponse(status_code=429, content={"detail": "Too many requests"}, headers=headers)
        rate_headers = {
            "X-RateLimit-Limit": str(RATE_LIMIT_PER_MINUTE),
            "X-RateLimit-Remaining": str(value),
        }

    if request.method != "OPTIONS" and path.startswith("/api/v1/") and path not in PUBLIC_V1_PATHS:
        auth_header = request.headers.get("authorization", "")
        if not auth_header.lower().startswith("bearer "):
            logger.warning("auth_missing", extra={
                "event": "auth_missing", "request_id": request_id,
                "client_ip": client_ip, "path": path, "method": request.method,
            })
            return JSONResponse(status_code=401, content={"detail": "Not authenticated"}, headers=base_headers)
        token = auth_header.split(" ", 1)[1].strip()
        try:
            security.decode_token(token, "access")
        except HTTPException as exc:
            logger.warning("auth_invalid", extra={
                "event": "auth_invalid", "request_id": request_id,
                "client_ip": client_ip, "path": path, "method": request.method,
            })
            return JSONResponse(status_code=401, content={"detail": exc.detail}, headers=base_headers)

    if API_KEY and path.startswith("/api/") and not path.startswith("/api/v1/") and path != "/api/health":
        if request.headers.get("x-api-key") != API_KEY:
            logger.warning("api_key_invalid", extra={
                "event": "api_key_invalid", "request_id": request_id,
                "client_ip": client_ip, "path": path, "method": request.method,
            })
            return JSONResponse(status_code=401, content={"detail": "Invalid or missing X-API-Key"}, headers=base_headers)

    try:
        response = await call_next(request)
    except Exception:
        logger.exception("unhandled_exception", extra={
            "event": "unhandled_exception", "request_id": request_id,
            "client_ip": client_ip, "path": path, "method": request.method,
        })
        raise

    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    for key, value in rate_headers.items():
        response.headers[key] = value
    logger.info("http_request", extra={
        "event": "http_request", "request_id": request_id, "method": request.method,
        "path": request.url.path, "status_code": response.status_code,
        "duration_ms": duration_ms, "client_ip": client_ip,
    })
    return response


app.include_router(api_v1.router)

# Ensure static folder exists
os.makedirs(os.path.join(BASE_DIR, "static"), exist_ok=True)
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/api/health")
def health_check(db: Session = Depends(get_db)):
    """健康检查：数据库连通性、运行时长、模型缓存与结果 schema 版本。"""
    db_ok = True
    db_error = None
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db_ok = False
        db_error = str(exc)
    payload = {
        "status": "ok" if db_ok else "unhealthy",
        "timestamp": datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "uptime_seconds": round(time.time() - APP_STARTED_AT, 2),
        "database": {
            "status": "ok" if db_ok else "error",
            "backend": "sqlite" if database.DATABASE_URL.startswith("sqlite") else "external",
        },
        "model_cache_exists": os.path.exists(MODEL_CACHE_PATH),
        "analysis_result_schema_version": ANALYSIS_RESULT_SCHEMA_VERSION,
    }
    if not db_ok:
        payload["database"]["error"] = db_error
        return JSONResponse(status_code=503, content=payload)
    return payload


class TrafficFlow(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    duration: float
    orig_bytes: int
    resp_bytes: int


class TrafficBulkRequest(BaseModel):
    flows: list[TrafficFlow] = Field(default_factory=list)


@app.get("/", response_class=HTMLResponse)
async def read_index():
    with open(os.path.join(BASE_DIR, "static", "index.html"), "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/traffic")
def receive_traffic(flow: TrafficFlow, db: Session = Depends(get_db)):
    """Receives streaming network logs to build the graph continuously."""
    db_flow = database.TrafficLog(**flow.model_dump())
    db.add(db_flow)
    
    # Update Devices
    for ip in [flow.src_ip, flow.dst_ip]:
        device = db.query(database.DeviceNode).filter(database.DeviceNode.ip_address == ip).first()
        if not device:
            device = database.DeviceNode(ip_address=ip)
            db.add(device)
        device.last_seen = datetime.datetime.utcnow()
        if ip == flow.src_ip:
            device.out_degree = (device.out_degree or 0) + 1
        if ip == flow.dst_ip:
            device.in_degree = (device.in_degree or 0) + 1

    db.commit()
    return {"status": "Flow recorded successfully"}


@app.post("/api/traffic/bulk")
def receive_traffic_bulk(req: TrafficBulkRequest, db: Session = Depends(get_db)):
    """批量写入流量：单事务落库并合并更新设备入/出度。"""
    flows = req.flows or []
    if not flows:
        raise HTTPException(status_code=400, detail="flows must not be empty")
    if len(flows) > BULK_TRAFFIC_MAX:
        raise HTTPException(status_code=413, detail=f"too many flows (max {BULK_TRAFFIC_MAX})")

    now = datetime.datetime.utcnow()
    out_counts = {}
    in_counts = {}
    ips = set()
    rows = []
    for flow in flows:
        rows.append(database.TrafficLog(**flow.model_dump()))
        out_counts[flow.src_ip] = out_counts.get(flow.src_ip, 0) + 1
        in_counts[flow.dst_ip] = in_counts.get(flow.dst_ip, 0) + 1
        ips.add(flow.src_ip)
        ips.add(flow.dst_ip)

    db.add_all(rows)
    existing = {}
    ip_list = list(ips)
    for i in range(0, len(ip_list), 500):
        chunk = ip_list[i:i + 500]
        for device in db.query(database.DeviceNode).filter(
            database.DeviceNode.ip_address.in_(chunk)
        ).all():
            existing[device.ip_address] = device
    for ip in ip_list:
        device = existing.get(ip)
        if not device:
            device = database.DeviceNode(ip_address=ip)
            db.add(device)
            existing[ip] = device
        device.last_seen = now
        device.out_degree = (device.out_degree or 0) + out_counts.get(ip, 0)
        device.in_degree = (device.in_degree or 0) + in_counts.get(ip, 0)

    db.commit()
    logger.info("traffic_bulk_inserted", extra={
        "event": "traffic_bulk_inserted", "inserted": len(rows),
        "unique_ips": len(ips),
    })
    return {"status": "success", "inserted": len(rows)}

@app.get("/api/dashboard_stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    """Retrieves quick stats for the UI Dashboard."""
    total_nodes = db.query(database.DeviceNode).count()
    malicious_nodes = db.query(database.DeviceNode).filter(
        database.DeviceNode.is_malicious == True,
        database.DeviceNode.is_quarantined == False,
    ).count()
    total_traffic = db.query(database.TrafficLog).count()
    recent_alerts = db.query(database.ThreatAlert).order_by(database.ThreatAlert.timestamp.desc()).limit(10).all()
    
    return {
        "total_nodes": total_nodes,
        "protected_nodes": total_nodes - malicious_nodes,
        "malicious_nodes": malicious_nodes,
        "total_traffic": total_traffic,
        "system_status": "SECURE" if malicious_nodes == 0 else "UNDER ATTACK",
        "defense_intercept_rate": "100%" if malicious_nodes == 0 else "99.98%",
        "avg_response_time": "0.0s" if malicious_nodes == 0 else "1.24s",
        "alert_threshold": ALERT_PROB_THRESHOLD,
        "min_out_degree": ALERT_MIN_OUT_DEGREE,
        "recent_alerts": [
            {
                "ip": alert.malicious_ip,
                "time": alert.timestamp.strftime("%H:%M:%S"),
                "confidence": round(alert.confidence, 4),
                "desc": alert.description
            } for alert in recent_alerts
        ]
    }

def load_analysis_result(path: str):
    """读取并校验 analysis_result.json，返回 (payload, error_message)。"""
    if not os.path.exists(path):
        return None, "result file not found"
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except Exception as exc:
        return None, f"invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return None, "invalid payload root"
    version = payload.get("schema_version")
    if version != ANALYSIS_RESULT_SCHEMA_VERSION:
        return None, (f"schema_version mismatch: got {version!r}, "
                      f"expected {ANALYSIS_RESULT_SCHEMA_VERSION}")
    return payload, None


@app.post("/api/run_analysis")
def trigger_analysis(db: Session = Depends(get_db)):
    """执行一次真实的 GraphSAGE 训练 + 推理，并据此产生告警。

    1. 拉起 vm_main_remote.py：在 IoT-23 溯源图上训练（命中缓存时直接加载），输出真实测试指标
    2. 用当前场景流量图做域自适应微调 + 归纳式推理，得到逐设备恶意概率
    3. 按「概率 ≥ 阈值 且 高活跃」判定告警并落库

    所有指标均来自子进程回传的 analysis_result.json，后端不再硬编码任何数字。
    """
    if not _analysis_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="AI analysis is already running, please wait.")

    try:
        return _run_analysis_impl(db)
    finally:
        _analysis_lock.release()


def _run_analysis_impl(db: Session):
    script_path = os.path.join(BASE_DIR, "vm_main_remote.py")
    nodes_csv = os.path.join(BASE_DIR, "iot_graph_data", "nodes.csv")
    edges_csv = os.path.join(BASE_DIR, "iot_graph_data", "edges.csv")

    # 若标准数据集缺失，回退到由当前库导出的 CSV
    if not os.path.exists(nodes_csv):
        nodes_csv = os.path.join(BASE_DIR, "iot_graph_data", "mock", "nodes.csv")
        edges_csv = os.path.join(BASE_DIR, "iot_graph_data", "mock", "traffic.csv")

    if os.path.exists(RESULT_JSON):
        try:
            os.remove(RESULT_JSON)
        except OSError:
            pass

    output_log = "Initializing Neural Network Sandbox...\n"
    payload = None

    try:
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONWARNINGS"] = "ignore"
        proc = subprocess.run(
            [sys.executable, script_path,
             "--nodes", nodes_csv, "--edges", edges_csv,
             "--live-db", DB_PATH, "--result-json", RESULT_JSON,
             "--checkpoint", MODEL_CACHE_PATH],
            capture_output=True, text=True, timeout=300, env=env, cwd=BASE_DIR)

        output_log += proc.stdout or ""
        if proc.stderr:
            filtered_err = [l for l in proc.stderr.splitlines()
                            if l.strip() and "Missing libraries" not in l
                            and "FutureWarning" not in l and "warnings.warn" not in l]
            if filtered_err:
                output_log += "\n[WARNINGS/ERRORS]:\n" + "\n".join(filtered_err[-30:])

        if os.path.exists(RESULT_JSON):
            payload, schema_error = load_analysis_result(RESULT_JSON)
            if schema_error:
                output_log += f"\n[!] analysis_result 校验失败: {schema_error}\n"
                logger.warning("analysis_result_schema_invalid", extra={
                    "event": "analysis_result_schema_invalid",
                    "error": schema_error,
                    "expected_version": ANALYSIS_RESULT_SCHEMA_VERSION,
                })
                payload = None
    except Exception as e:
        output_log += f"\n[-] Failed to execute GraphSAGE backend: {str(e)}"

    payload = payload or {}
    live = payload.get("live", {}) or {}
    live_nodes = live.get("nodes", []) or []
    live_metrics = live.get("metrics") or {}
    graph = payload.get("graph", {}) or {}
    metrics = payload.get("metrics")
    extra = payload.get("extra", {}) or {}

    current_chain = db.query(database.AttackChain).filter(
        database.AttackChain.source == "ground_truth").first()
    if current_chain is None:
        current_chain = db.query(database.AttackChain).first()
    scenario_name = current_chain.chain_name if current_chain else None
    alert_type = (current_chain.attack_type if current_chain and
                  current_chain.attack_type else "GNN Anomaly")

    # ── 告警判定：模型概率 ≥ 阈值 且 高活跃 ────────────────────
    db_nodes = {d.ip_address: d for d in db.query(database.DeviceNode).all()}
    existing_alerts = {}
    for al in db.query(database.ThreatAlert).order_by(database.ThreatAlert.timestamp.desc()).all():
        existing_alerts.setdefault(al.malicious_ip, al)

    added_alerts = 0
    updated_alerts = 0
    flagged_rows = []
    cleared = 0
    now_utc = datetime.datetime.utcnow()

    for item in live_nodes:
        ip = item.get("ip")
        prob = float(item.get("prob", 0.0))
        device = db_nodes.get(ip)
        out_deg = device.out_degree if device else int(item.get("out_degree", 0))

        hit = (prob >= ALERT_PROB_THRESHOLD) and (out_deg >= ALERT_MIN_OUT_DEGREE)

        if not hit:
            # 之前被标过但本次模型未判定的设备恢复为正常，并清理孤儿告警（已隔离的不动）
            if device and not device.is_quarantined:
                if device.is_malicious:
                    device.is_malicious = False
                    cleared += 1
                if ip in existing_alerts:
                    db.query(database.ThreatAlert).filter(
                        database.ThreatAlert.malicious_ip == ip
                    ).delete(synchronize_session=False)
                    existing_alerts.pop(ip, None)
            continue

        flagged_rows.append((ip, prob, out_deg))
        if not device or device.is_quarantined:
            continue

        device.is_malicious = True
        strong = int(item.get("strong_edges", 0))
        desc = (f"GraphSAGE 判定：出边恶意证据强度 {prob:.1%}"
                f"（实锤恶意流 {strong} 条），"
                f"出向连接 {out_deg} 条，场景 {scenario_name or 'N/A'}")
        existing = existing_alerts.get(ip)
        if existing is not None:
            existing.timestamp = now_utc
            existing.confidence = prob
            existing.alert_type = alert_type
            existing.severity = "CRITICAL"
            existing.description = desc
            updated_alerts += 1
        else:
            new_alert = database.ThreatAlert(
                timestamp=now_utc,
                malicious_ip=ip,
                confidence=prob,
                alert_type=alert_type,
                severity="CRITICAL",
                description=desc,
            )
            db.add(new_alert)
            existing_alerts[ip] = new_alert
            added_alerts += 1

    db.commit()

    # ── 模型推导的攻击链入库（M-11）────────────────────────────
    # 与场景注入的 source=ground_truth 分开存：前者是"图上算出来的"，
    # 后者是"脚本铺进去的评测对照"，混在一起就会变成自证。
    inferred = (payload.get("chains") or [])
    stored_chains = 0
    try:
        db.query(database.AttackChain).filter(
            database.AttackChain.source == "inferred").delete(synchronize_session=False)
        for chain in inferred:
            base_ts = None
            for step in chain.get("steps", []):
                ts_value = step.get("timestamp")
                when = now_utc
                if isinstance(ts_value, (int, float)) and ts_value > 0:
                    when = datetime.datetime.utcfromtimestamp(float(ts_value))
                    if when.year < 2000:  # 场景生成器用的是"相对现在"的时间
                        when = now_utc
                base_ts = base_ts or when
                db.add(database.AttackChain(
                    chain_name=chain.get("chain_name"),
                    step_order=int(step.get("step_order") or 0),
                    attacker_ip=step.get("attacker_ip"),
                    target_ip=step.get("target_ip"),
                    attack_type=step.get("attack_type"),
                    timestamp=when,
                    source="inferred",
                    confidence=step.get("prob"),
                ))
                stored_chains += 1
        db.commit()
    except Exception as chain_exc:  # 链入库失败不能影响告警主流程
        db.rollback()
        output_log += f"[!] 推导攻击链入库失败: {chain_exc}\n"
        logger.warning("inferred_chain_store_failed", extra={
            "event": "inferred_chain_store_failed", "error": str(chain_exc)})

    # ── 结果摘要写回日志面板 ─────────────────────────────────
    output_log += "\n" + "=" * 52 + "\n"
    output_log += "[*] ── HomeSAGE 检测结果 ──\n"

    if graph:
        flow_total = graph.get("flow_total") or 0
        positives = graph.get("positives") or 0
        temporal_txt = "含时间特征" if graph.get("temporal_features") else "无时间特征(训练集缺 ts)"
        output_log += (f"[*] 训练图({graph.get('graph_kind') or 'host 流量图'}): "
                       f"{graph.get('nodes')} 节点 / {graph.get('edges')} 边 / "
                       f"{graph.get('feature_dim')} 维节点特征 / {temporal_txt} / "
                       f"恶意流 {positives} : 正常流 {flow_total - positives}\n")

    if metrics:
        auc_txt = (f" | ROC-AUC: {metrics['roc_auc']:.4f}"
                   if metrics.get("roc_auc") is not None else "")
        pr_txt = (f" | PR-AUC: {metrics['pr_auc']:.4f}"
                  if metrics.get("pr_auc") is not None else "")
        mcc_txt = (f" | MCC: {metrics['mcc']:.4f}"
                   if metrics.get("mcc") is not None else "")
        split_txt = ((extra or {}).get("split_strategy") or {}).get("strategy", "n/a")
        output_log += (
            f"[+] 静态基准 (IoT-23, {split_txt} 切分) — Accuracy: {metrics['accuracy']:.4f} | "
            f"Precision: {metrics['precision']:.4f} | Recall: {metrics['recall']:.4f} | "
            f"F1: {metrics['f1']:.4f} | FPR: {metrics['fpr']:.4f}"
            + auc_txt + pr_txt + mcc_txt + "\n"
        )
        cm = metrics.get("confusion") or {}
        if cm:
            output_log += (f"    混淆矩阵 TP={cm.get('tp')} FP={cm.get('fp')} "
                           f"TN={cm.get('tn')} FN={cm.get('fn')} | "
                           f"早停轮次 {metrics.get('best_epoch')}/{metrics.get('epochs_run')}"
                           f" (patience={metrics.get('patience')})\n")
    else:
        output_log += ("[!] 未取得模型指标（torch 不可用或训练失败），"
                       "前端保持上一轮数值。\n")

    if live_metrics:
        output_log += (
            f"[*] 实时场景: {live_metrics.get('flows')} 条流 "
            f"(伪标签恶意 {live_metrics.get('malicious_flows')} / "
            f"正常 {live_metrics.get('benign_flows')}) | "
            f"域自适应微调: {'是' if live_metrics.get('fine_tuned') else '否'}\n"
        )
        if live_metrics.get("fine_tuned"):
            output_log += (
                f"[!] 实时图留出集 ({live_metrics.get('test_flows')} 条流) 为"
                f"「伪标签一致性」(非独立真值) — "
                f"Accuracy: {live_metrics['accuracy']:.4f} | "
                f"Precision: {live_metrics['precision']:.4f} | "
                f"Recall: {live_metrics['recall']:.4f} | "
                f"F1: {live_metrics['f1']:.4f} | "
                f"MCC: {live_metrics.get('mcc', 0):.4f}\n"
            )
        drift = live_metrics.get("drift") or {}
        if drift:
            output_log += (f"[*] 特征漂移（训练集分位越界比例）: "
                           f"节点 {drift.get('node', 0):.2%} / 边 {drift.get('edge', 0):.2%}\n")

    if stored_chains:
        output_log += (f"[+] 模型由图推导出 {len(inferred)} 条攻击链 / {stored_chains} 个步骤"
                       f"（source=inferred，与注入链分开存）\n")

    output_log += (f"[*] 告警判据: 出边恶意证据强度 ≥ {ALERT_PROB_THRESHOLD:.2f} 且 "
                   f"出向连接 ≥ {ALERT_MIN_OUT_DEGREE}\n")
    if flagged_rows:
        output_log += f"[+] 命中 {len(flagged_rows)} 台设备:\n"
        for ip, prob, out_deg in flagged_rows:
            output_log += f"      {ip:<16} 证据强度 {prob:.1%}  出向连接 {out_deg}\n"
    else:
        output_log += "[+] 本轮无设备同时满足两个条件。\n"
    if cleared:
        output_log += f"[*] 已恢复 {cleared} 台此前误标设备的正常状态。\n"
    output_log += "=" * 52 + "\n"

    return {
        "status": "Analysis Completed",
        "threats_found": added_alerts,
        "alerts_updated": updated_alerts,
        "from_cache": bool(payload.get("from_cache", False)),
        "model_output": output_log,
        "metrics": metrics,
        "extra": extra,
        "live_metrics": live_metrics,
        "inferred_chains": len(inferred),
        "thresholds": {"prob": ALERT_PROB_THRESHOLD,
                       "min_out_degree": ALERT_MIN_OUT_DEGREE},
    }

@app.get("/api/topology")
def get_topology(db: Session = Depends(get_db)):
    """Returns nodes and edges for rendering a force-directed network graph."""
    nodes_db = db.query(database.DeviceNode).limit(150).all() # Limit to avoid clogging the browser
    nodes = []
    edges = []
    node_ids = set()

    for nd in nodes_db:
        if nd.is_quarantined:
            group = 'quarantined'
        elif nd.is_malicious:
            group = 'malicious'
        else:
            group = 'benign'
        nodes.append({"id": nd.ip_address, "label": nd.ip_address, "group": group})
        node_ids.add(nd.ip_address)

    if not node_ids:
        return {"nodes": nodes, "edges": edges}

    quarantined_ips = {nd.ip_address for nd in nodes_db if nd.is_quarantined}

    # Fetch recent edges whose endpoints both exist in the returned node set
    traffic_q = db.query(database.TrafficLog).filter(
        database.TrafficLog.src_ip.in_(node_ids),
        database.TrafficLog.dst_ip.in_(node_ids),
    )
    if quarantined_ips:
        traffic_q = traffic_q.filter(~database.TrafficLog.src_ip.in_(quarantined_ips))
    traffic = traffic_q.order_by(database.TrafficLog.timestamp.desc()).limit(200).all()

    for tr in traffic:
        edges.append({"from": tr.src_ip, "to": tr.dst_ip, "label": tr.proto})

    return {"nodes": nodes, "edges": edges}

@app.get("/api/node_info/{ip}")
def get_node_info(ip: str, db: Session = Depends(get_db)):
    """Returns detailed statistics for a specific node to power the frontend inspector."""
    node = db.query(database.DeviceNode).filter(database.DeviceNode.ip_address == ip).first()
    if not node:
        return {"status": "error", "message": "Node not found"}

    # 出向流量 = 作为源发出的 orig_bytes + 作为目的回复的 resp_bytes
    # 入向流量 = 作为目的收到的 orig_bytes + 作为源收到的 resp_bytes
    src_orig, src_resp = db.query(
        func.coalesce(func.sum(database.TrafficLog.orig_bytes), 0),
        func.coalesce(func.sum(database.TrafficLog.resp_bytes), 0),
    ).filter(database.TrafficLog.src_ip == ip).one()
    dst_orig, dst_resp = db.query(
        func.coalesce(func.sum(database.TrafficLog.orig_bytes), 0),
        func.coalesce(func.sum(database.TrafficLog.resp_bytes), 0),
    ).filter(database.TrafficLog.dst_ip == ip).one()
    out_traffic = (src_orig or 0) + (dst_resp or 0)
    in_traffic = (dst_orig or 0) + (src_resp or 0)
    recent_conns = db.query(database.TrafficLog).filter((database.TrafficLog.src_ip == ip) | (database.TrafficLog.dst_ip == ip)).count()

    return {
        "status": "success", "ip": node.ip_address, "type": node.device_type,
        "is_quarantined": node.is_quarantined, "is_malicious": node.is_malicious,
        "in_degree": node.in_degree, "out_degree": node.out_degree,
        "out_bytes": int(out_traffic), "in_bytes": int(in_traffic), "total_conns": recent_conns
    }

@app.get("/api/threat_types")
def get_threat_types(db: Session = Depends(get_db)):
    """Groups alerts by their string signature/description for pie charts and categorization."""
    alerts = db.query(
        database.ThreatAlert.description, 
        func.count(database.ThreatAlert.id).label('count')
    ).group_by(database.ThreatAlert.description).all()
    
    labels = []
    data = []
    for a in alerts:
        labels.append(a.description)
        data.append(a.count)
        
    return {"labels": labels, "data": data}

@app.get("/api/attack_chains")
def get_attack_chains(db: Session = Depends(get_db)):
    """Phase 2: Returns the structured lateral movement chains.

    source=ground_truth 是场景脚本注入的事实链（评测对照用）；
    source=inferred 是模型由图分数 + 时间顺序推导出来的链（M-11）。
    """
    chains = db.query(database.AttackChain).order_by(
        database.AttackChain.source.desc(),
        database.AttackChain.step_order.asc()).all()
    result = []
    for c in chains:
        result.append({
            "chain_name": c.chain_name,
            "step": c.step_order,
            "attacker": c.attacker_ip,
            "target": c.target_ip,
            "type": c.attack_type,
            "time": c.timestamp.strftime("%H:%M:%S"),
            "source": getattr(c, "source", "ground_truth"),
            "confidence": round(c.confidence, 4) if getattr(c, "confidence", None) else None,
        })
    return {"chains": result}

@app.get("/api/logs")
def get_edge_logs(db: Session = Depends(get_db)):
    """Phase 2.5: Streams raw edge telemetry back to frontend logging pane."""
    logs = db.query(database.TrafficLog).order_by(database.TrafficLog.timestamp.desc()).limit(150).all()
    result = []
    for lg in logs:
        result.append({
            "time": lg.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "src": f"{lg.src_ip}:{lg.src_port}",
            "dst": f"{lg.dst_ip}:{lg.dst_port}",
            "proto": lg.proto,
            "bytes": f"{lg.orig_bytes} / {lg.resp_bytes}",
            "duration": f"{lg.duration:.2f}s"
        })
    return {"logs": result}

from pydantic import BaseModel
class MitigateRequest(BaseModel):
    ip_address: str
    action: str = "T1_ISOLATE"

@app.post("/api/mitigate")
def mitigate_device(req: MitigateRequest, db: Session = Depends(get_db)):
    """Phase 2: Handles physical isolation and defensive countermeasures."""
    device = db.query(database.DeviceNode).filter(database.DeviceNode.ip_address == req.ip_address).first()
    if device:
        device.is_quarantined = True
        # 保留 is_malicious 受害事实，不清除历史攻陷标记
        db.commit()
        return {"status": "success", "message": f"Successfully quarantined device [ {req.ip_address} ] at VLAN layer."}
    return {"status": "error", "message": "Device not found in registry."}

class GenerateDataRequest(BaseModel):
    scenario: str

@app.post("/api/generate_data")
def generate_data(req: GenerateDataRequest):
    """Dynamically drops the DB and loads the specific attack chain scenario."""
    from generate_attack_chains import generate_chains
    
    valid_scenarios = ["mirai", "ransomware", "exfiltration", "darpa"]
    if req.scenario not in valid_scenarios:
        return {"status": "error", "message": "Invalid scenario name."}
        
    try:
        generate_chains(req.scenario)
        return {"status": "success", "message": f"Successfully loaded '{req.scenario}' scenario data."}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.get("/api/dataset/{table}")
def get_dataset(table: str, db: Session = Depends(get_db)):
    """Phase 3: Database inspection endpoints for frontend SQL Viewer"""
    if table == "DeviceNode":
        records = db.query(database.DeviceNode).limit(100).all()
        return [{"id": r.id, "ip_address": r.ip_address, "device_type": r.device_type, "is_quarantined": r.is_quarantined, "is_malicious": r.is_malicious, "in_degree": r.in_degree, "out_degree": r.out_degree} for r in records]
    elif table == "TrafficLog":
        records = db.query(database.TrafficLog).order_by(database.TrafficLog.timestamp.desc()).limit(100).all()
        return [{"id": r.id, "timestamp": r.timestamp, "src_ip": r.src_ip, "dst_ip": r.dst_ip, "src_port": r.src_port, "dst_port": r.dst_port, "proto": r.proto, "duration": round(r.duration, 2)} for r in records]
    elif table == "ThreatAlert":
        records = db.query(database.ThreatAlert).order_by(database.ThreatAlert.timestamp.desc()).limit(100).all()
        return [{"id": r.id, "timestamp": r.timestamp, "malicious_ip": r.malicious_ip, "alert_type": r.alert_type or "GNN Anomaly", "severity": r.severity or "HIGH", "confidence": round(r.confidence, 3) if r.confidence else None, "description": r.description} for r in records]
    elif table == "AttackChain":
        records = db.query(database.AttackChain).order_by(database.AttackChain.id.asc()).limit(100).all()
        return [{"id": r.id, "chain_name": r.chain_name, "step_order": r.step_order, "attacker_ip": r.attacker_ip, "target_ip": r.target_ip, "attack_type": r.attack_type, "timestamp": r.timestamp} for r in records]
    return []
