"""B-14~B-22 后端运维能力回归测试。"""
import csv
import datetime
import gzip
import hashlib
import json
import logging
import re
from pathlib import Path

from fastapi.testclient import TestClient

import app as app_module
import database
import services
import vm_main_remote

ROOT = Path(__file__).resolve().parents[1]
client = TestClient(app_module.app)


def _clear_rate_buckets():
    with app_module._rate_lock:
        app_module._rate_buckets.clear()


def test_health_endpoint():
    r = client.get("/api/health")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["status"] == "ok"
    assert data["database"]["status"] == "ok"
    assert data["analysis_result_schema_version"] == app_module.ANALYSIS_RESULT_SCHEMA_VERSION
    assert "uptime_seconds" in data and "model_cache_exists" in data


def test_auth_middleware_v1_and_optional_api_key(monkeypatch):
    _clear_rate_buckets()
    # /api/v1 受保护接口缺少或携带无效 token 时由中间件直接返回 401
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get(
        "/api/v1/auth/me", headers={"Authorization": "Bearer not-a-valid-token"}
    ).status_code == 401
    # 公开接口不受影响
    demo = client.post("/api/v1/auth/demo-login", json={"account": "member"})
    assert demo.status_code == 200

    # 配置 SAGE_API_KEY 后，旧版 /api/* 需要 X-API-Key（health 豁免）
    monkeypatch.setattr(app_module, "API_KEY", "test-secret-key")
    flow = {
        "src_ip": "10.60.0.1", "dst_ip": "10.60.0.2",
        "src_port": 40000, "dst_port": 80, "proto": "TCP",
        "duration": 0.2, "orig_bytes": 100, "resp_bytes": 50,
    }
    assert client.post("/api/traffic", json=flow).status_code == 401
    ok = client.post("/api/traffic", json=flow, headers={"X-API-Key": "test-secret-key"})
    assert ok.status_code == 200, ok.text
    assert client.get("/api/health").status_code == 200
    _clear_rate_buckets()


def test_rate_limit_middleware(monkeypatch):
    _clear_rate_buckets()
    monkeypatch.setattr(app_module, "RATE_LIMIT_PER_MINUTE", 2)
    monkeypatch.setattr(app_module, "RATE_LIMIT_WINDOW_SECONDS", 60.0)
    try:
        codes = []
        for _ in range(3):
            r = client.post("/api/v1/auth/demo-login", json={"account": "member"})
            codes.append(r.status_code)
            if r.status_code == 429:
                assert "Retry-After" in r.headers
                assert r.json()["detail"] == "Too many requests"
        assert codes == [200, 200, 429]
    finally:
        _clear_rate_buckets()


def test_traffic_bulk_insert_and_degrees():
    _clear_rate_buckets()
    flows = [
        {
            "src_ip": "10.61.0.1", "dst_ip": "10.61.0.2",
            "src_port": 40001, "dst_port": 80, "proto": "TCP",
            "duration": 0.1, "orig_bytes": 100, "resp_bytes": 50,
        },
        {
            "src_ip": "10.61.0.1", "dst_ip": "10.61.0.3",
            "src_port": 40002, "dst_port": 443, "proto": "TCP",
            "duration": 0.2, "orig_bytes": 200, "resp_bytes": 80,
        },
        {
            "src_ip": "10.61.0.4", "dst_ip": "10.61.0.2",
            "src_port": 40003, "dst_port": 53, "proto": "UDP",
            "duration": 0.05, "orig_bytes": 60, "resp_bytes": 120,
        },
    ]
    r = client.post("/api/traffic/bulk", json={"flows": flows})
    assert r.status_code == 200, r.text
    assert r.json()["inserted"] == 3
    assert client.post("/api/traffic/bulk", json={"flows": []}).status_code == 400

    db = database.SessionLocal()
    try:
        assert db.query(database.TrafficLog).filter(
            database.TrafficLog.src_ip == "10.61.0.1"
        ).count() == 2
        node1 = db.query(database.DeviceNode).filter(
            database.DeviceNode.ip_address == "10.61.0.1").first()
        node2 = db.query(database.DeviceNode).filter(
            database.DeviceNode.ip_address == "10.61.0.2").first()
        assert node1.out_degree == 2
        assert node2.in_degree == 2
        assert node2.out_degree == 0
    finally:
        db.close()


def test_analysis_result_schema_version_validation(tmp_path):
    assert vm_main_remote.RESULT_SCHEMA_VERSION == app_module.ANALYSIS_RESULT_SCHEMA_VERSION

    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps({
        "schema_version": app_module.ANALYSIS_RESULT_SCHEMA_VERSION,
        "trained": True,
    }), encoding="utf-8")
    payload, error = app_module.load_analysis_result(str(valid))
    assert error is None and payload["trained"] is True

    missing = tmp_path / "missing.json"
    missing.write_text(json.dumps({"trained": True}), encoding="utf-8")
    payload, error = app_module.load_analysis_result(str(missing))
    assert payload is None and "schema_version" in error

    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"schema_version": 999}), encoding="utf-8")
    payload, error = app_module.load_analysis_result(str(wrong))
    assert payload is None and "schema_version mismatch" in error

    broken = tmp_path / "broken.json"
    broken.write_text("{not-json", encoding="utf-8")
    payload, error = app_module.load_analysis_result(str(broken))
    assert payload is None and "invalid JSON" in error


def test_traffic_retention_archive_and_purge(tmp_path):
    db = database.SessionLocal()
    try:
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        old_ts = now - datetime.timedelta(days=10)
        for i in range(2):
            db.add(database.TrafficLog(
                timestamp=old_ts,
                src_ip="10.70.0.1", dst_ip="10.70.0.2",
                src_port=40000 + i, dst_port=80, proto="TCP",
                duration=0.1, orig_bytes=100, resp_bytes=50,
            ))
        db.add(database.TrafficLog(
            timestamp=now,
            src_ip="10.70.0.1", dst_ip="10.70.0.3",
            src_port=40010, dst_port=443, proto="TCP",
            duration=0.2, orig_bytes=200, resp_bytes=80,
        ))
        node = database.DeviceNode(ip_address="10.70.0.1", out_degree=99, in_degree=0)
        db.add(node)
        db.commit()

        summary = database.archive_and_purge_traffic(
            db=db, retention_days=7, archive_dir=str(tmp_path), now=now)
        assert summary["archived_rows"] >= 2
        assert summary["deleted_rows"] >= 2
        archive_file = Path(summary["archive_file"])
        assert archive_file.exists() and archive_file.parent == tmp_path

        with gzip.open(archive_file, "rt", encoding="utf-8", newline="") as fh:
            rows = list(csv.reader(fh))
        assert rows[0][0] == "id"
        assert len(rows) >= 3  # header + 至少 2 条旧流量

        assert db.query(database.TrafficLog).filter(
            database.TrafficLog.src_ip == "10.70.0.1",
            database.TrafficLog.timestamp < now - datetime.timedelta(days=7),
        ).count() == 0
        assert db.query(database.TrafficLog).filter(
            database.TrafficLog.src_ip == "10.70.0.1",
            database.TrafficLog.timestamp >= now - datetime.timedelta(days=7),
        ).count() == 1
        db.refresh(node)
        assert node.out_degree == 1
    finally:
        db.close()


def test_structured_json_log_formatter():
    formatter = app_module.JsonFormatter()
    record = logging.LogRecord(
        "sage_shield", logging.INFO, __file__, 1, "http_request", (), None)
    record.event = "http_request"
    record.status_code = 200
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["message"] == "http_request"
    assert parsed["event"] == "http_request"
    assert parsed["status_code"] == 200
    assert parsed["timestamp"].endswith("Z")


def test_static_assets_use_contenthash_versions():
    index = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    refs = re.findall(r'(?:href|src)="/static/([^"?]+)(?:\?v=([0-9a-f]+))?"', index)
    assert refs, "index.html 中未找到静态资源引用"
    checked = 0
    for rel_path, version in refs:
        if rel_path.endswith("/") or not (ROOT / "static" / rel_path).is_file():
            continue
        expected = hashlib.sha256((ROOT / "static" / rel_path).read_bytes()).hexdigest()[:10]
        assert version == expected, f"{rel_path} 版本号应为 {expected}，实际 {version!r}"
        checked += 1
    assert checked >= 8
