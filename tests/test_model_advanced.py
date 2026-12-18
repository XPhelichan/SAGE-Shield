"""M-12 ~ M-23 模型与算法进阶能力回归测试。"""
import datetime
import os
import sys

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vm_main_remote as vmr  # noqa: E402
import parse_iot23_to_graph as parser  # noqa: E402
import hetero_graph  # noqa: E402
import app as app_module  # noqa: E402
import database  # noqa: E402


# ── 测试数据工厂 ────────────────────────────────────────────────
def _small_edges(n=300, seed=7):
    rng = np.random.default_rng(seed)
    attackers = {"10.0.0.50", "10.0.0.51"}
    nodes = [f"10.0.0.{i}" for i in range(1, 31)]
    rows = []
    for _ in range(n):
        dst = rng.choice(nodes)
        if rng.random() < 0.45:
            s = rng.choice(sorted(attackers))
            port = int(rng.choice([23, 445, 8080]))
            label = "Malicious"
        else:
            others = [x for x in nodes if x not in attackers]
            s = rng.choice(others)
            if dst in attackers:
                dst = rng.choice(others)
            port = int(rng.choice([53, 443]))
            label = "Benign"
        rows.append({
            "src_ip": s, "dst_ip": dst, "src_port": 40000,
            "dst_port": port, "proto": "tcp",
            "duration": float(rng.uniform(0, 2)),
            "orig_bytes": int(rng.integers(1, 500)),
            "resp_bytes": int(rng.integers(1, 500)),
            "label": label,
        })
    return pd.DataFrame(rows)


def _tiny_norm_stats(temporal=False):
    node_dim = len(vmr.FEATURE_NAMES)
    edge_names = (vmr.EDGE_FEATURE_NAMES_TEMPORAL if temporal
                  else vmr.EDGE_FEATURE_NAMES)
    edge_dim = len(edge_names)

    def _stats(dim):
        return {
            "median": np.zeros(dim, dtype=np.float64),
            "iqr": np.ones(dim, dtype=np.float64),
            "lo": -10.0 * np.ones(dim, dtype=np.float64),
            "hi": 10.0 * np.ones(dim, dtype=np.float64),
        }

    return {
        "node": _stats(node_dim),
        "edge": _stats(edge_dim),
        "temporal": temporal,
        "feature_names": list(vmr.FEATURE_NAMES),
        "edge_feature_names": list(edge_names),
        "temperature": 1.0,
    }


def _conn_log_text():
    header = (
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
        "duration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\t"
        "missed_bytes\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\t"
        "tunnel_parents\tlabel\n"
    )
    rows = [
        "100.000000\tC1\t192.168.1.101\t51000\t192.168.1.1\t23\ttcp\t-\t"
        "0.2\t40\t0\tS0\t-\t-\t0\t1\t40\t0\t0\t(empty)\t   Malicious   PartOfAHorizontalPortScan\n",
        "101.500000\tC2\t192.168.1.102\t52000\t192.168.1.5\t443\ttcp\thttps\t"
        "1.2\t800\t4000\tSF\t-\t-\t0\t8\t800\t6\t4000\t(empty)\t   Benign   -\n",
        "102.000000\tC3\t192.168.1.103\t53000\t192.168.1.6\t445\ttcp\tsmb\t"
        "0.3\t120\t20\tS0\t-\t-\t0\t2\t120\t1\t20\t(empty)\t   Malicious   PartOfAHorizontalPortScan\n",
    ]
    return header + "".join(rows)


# ── M-12：异构溯源图（进程 / 文件 / 套接字节点）──────────────────
def test_m12_hetero_graph_projection(tmp_path):
    log = tmp_path / "conn.log.labeled"
    log.write_text(_conn_log_text(), encoding="utf-8")

    records = list(parser.parse_conn_log(str(log)))
    summary = hetero_graph.build_hetero_graph(records, str(tmp_path))

    assert summary["node_types"]["host"] >= 3
    assert summary["node_types"]["process"] >= 2
    assert summary["node_types"]["socket"] >= 2
    assert summary["node_types"]["file"] >= 1          # https / smb 服务投影出文件节点
    assert summary["edge_types"]["SPAWNS"] >= 1
    assert summary["edge_types"]["CONNECTS_TO"] >= 1
    assert summary["edge_types"]["ACCEPTED_BY"] >= 1
    assert summary["edge_types"]["ACCESSES"] >= 1
    assert summary["inferred_node_types"] == ["process", "file"]

    loaded = hetero_graph.load_hetero_summary(str(tmp_path))
    assert loaded["nodes"] == summary["nodes"]
    assert loaded["edges"] == summary["edges"]
    assert loaded["inferred_nodes"] > 0

    # parser 集成：--emit-hetero 把投影摘要写进 graph_meta.json
    meta = parser.build_dataset(records, str(tmp_path / "out"), emit_hetero=True)
    assert "hetero" in meta
    assert meta["hetero"]["node_types"]["socket"] >= 2
    assert os.path.exists(tmp_path / "out" / "hetero_nodes.csv")
    assert os.path.exists(tmp_path / "out" / "hetero_edges.csv")


# ── M-13：跨主机归纳式评测切分 ───────────────────────────────────
def test_m13_cross_host_inductive_split_and_eval():
    pytest.importorskip("torch")
    edges = _small_edges(300)
    node_ips = sorted(set(edges["src_ip"]) | set(edges["dst_ip"]))
    graph = vmr.build_graph(node_ips, edges)
    y = vmr.parse_flow_label(edges["label"])

    parts, info = vmr.cross_host_split(graph["src"], graph["dst"], y)
    assert info["available"] is True
    assert info["strategy"] == "cross_host_inductive"
    assert info["disjoint_hosts"] is True
    unseen = set(info["unseen_host_indices"])
    assert unseen
    train_hosts = (set(graph["src"][parts["train"]].tolist())
                   | set(graph["dst"][parts["train"]].tolist()))
    assert not (unseen & train_hosts), "未见主机不应出现在训练子图中"
    test_hosts = (set(graph["src"][parts["test"]].tolist())
                  | set(graph["dst"][parts["test"]].tolist()))
    assert unseen <= test_hosts

    result = vmr.evaluate_cross_host(graph, y, node_names=node_ips)
    assert result["available"] is True
    assert result["metrics"]["f1"] is not None
    assert result["metrics"]["pr_auc"] is not None
    assert result["split"]["unseen_host_count"] >= 1


# ── M-14：无监督与开集分支（AE、OC-SVM）───────────────────────────
def test_m14_unsupervised_open_set_branch():
    pytest.importorskip("torch")
    edges = _small_edges(300)
    node_ips = sorted(set(edges["src_ip"]) | set(edges["dst_ip"]))
    graph = vmr.build_graph(node_ips, edges)
    y = vmr.parse_flow_label(edges["label"])
    parts, _ = vmr.split_flows(graph["src"], y, dst=graph["dst"])
    node_norm = vmr.fit_robust_norm(graph["x"], np.arange(len(node_ips)))
    edge_norm = vmr.fit_robust_norm(graph["e_feat"], parts["train"])

    result = vmr.train_unsupervised_branch(
        graph, y, parts["train"], parts["test"],
        norm_stats={"node": node_norm, "edge": edge_norm})
    assert result["available"] is True
    assert result["open_set"] is True
    assert result["train_on"] == "benign_only"
    for name in ("ae", "oc_svm"):
        branch = result[name]
        assert branch.get("f1") is not None, f"{name} 缺少 f1"
        assert branch.get("pr_auc") is not None, f"{name} 缺少 pr_auc"
        assert 0.0 <= branch["pr_auc"] <= 1.0


# ── M-15：基线对照（GBDT、纯 MLP、去边特征）────────────────────────
def test_m15_baselines():
    pytest.importorskip("torch")
    edges = _small_edges(300)
    node_ips = sorted(set(edges["src_ip"]) | set(edges["dst_ip"]))
    graph = vmr.build_graph(node_ips, edges)
    y = vmr.parse_flow_label(edges["label"])
    parts, _ = vmr.split_flows(graph["src"], y, dst=graph["dst"])
    node_norm = vmr.fit_robust_norm(graph["x"], np.arange(len(node_ips)))
    edge_norm = vmr.fit_robust_norm(graph["e_feat"], parts["train"])
    norm_stats = {"node": node_norm, "edge": edge_norm}

    baselines = vmr.run_baselines(graph, y, {"train": parts["train"], "test": parts["test"]},
                                  norm_stats)
    assert baselines["available"] is True
    assert baselines["feature_dim"] > 0
    for name in ("gbdt", "mlp", "gnn_no_edge_features"):
        branch = baselines[name]
        assert branch.get("f1") is not None, f"基线 {name} 缺少 f1"
        assert branch.get("pr_auc") is not None, f"基线 {name} 缺少 pr_auc"
    assert "GBDT" in baselines["gbdt"]["backend"] or "LightGBM" in baselines["gbdt"]["backend"]
    assert "不使用任何流量级边特征" in baselines["gnn_no_edge_features"]["note"]


# ── M-16：滑窗时间特征（速率、突发度、周期性）─────────────────────
def test_m16_sliding_window_temporal_features():
    rows = [{
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000 + i,
        "dst_port": 23, "proto": "tcp", "duration": 0.1,
        "orig_bytes": 10, "resp_bytes": 0, "ts": float(i * 5),
    } for i in range(6)]
    edges = pd.DataFrame(rows)
    graph = vmr.build_graph(["10.0.0.1", "10.0.0.2"], edges)
    names = graph["stats"]["edge_feature_names"]
    for required in vmr.WINDOW_FEATURE_NAMES:
        assert required in names

    last = len(rows) - 1
    rate_idx = names.index("log1p_src_rate_60s")
    burst_idx = names.index("burst_ratio")
    period_idx = names.index("pair_periodicity")
    # 6 条流都在 60 秒窗口内
    assert graph["e_feat"][last, rate_idx] == pytest.approx(np.log1p(6.0))
    # 最后一条 t=25：10s 窗口 [15,25] 含 3 条，60s 窗口含 6 条 → burst_ratio=0.5
    assert graph["e_feat"][last, burst_idx] == pytest.approx(3.0 / 6.0, abs=1e-6)
    # 等间隔到达 → 变异系数 0 → 周期性 1.0
    assert graph["e_feat"][last, period_idx] == pytest.approx(1.0, abs=1e-6)


# ── M-17：端口语义特征（分段 one-hot、端口熵）──────────────────────
def test_m17_port_range_and_entropy_features():
    ports = [23, 443, 3306, 50000]
    rows = [{
        "src_ip": "10.0.0.1", "dst_ip": f"10.0.0.{10 + i}", "src_port": 40000 + i,
        "dst_port": port, "proto": "tcp", "duration": 0.1,
        "orig_bytes": 10, "resp_bytes": 0,
    } for i, port in enumerate(ports)]
    edges = pd.DataFrame(rows)
    live_ips = ["10.0.0.1"] + [f"10.0.0.{10 + i}" for i in range(len(ports))]
    graph = vmr.build_graph(live_ips, edges)
    names = graph["stats"]["edge_feature_names"]

    wk = names.index("port_wellknown")
    reg = names.index("port_registered")
    eph = names.index("port_ephemeral")
    rarity = names.index("port_rarity")
    assert graph["e_feat"][0, wk] == 1.0          # 23
    assert graph["e_feat"][1, wk] == 1.0          # 443
    assert graph["e_feat"][2, reg] == 1.0         # 3306
    assert graph["e_feat"][3, eph] == 1.0         # 50000
    # 4 个端口各出现一次 → 稀有度 = -log(1/4)
    assert graph["e_feat"][0, rarity] == pytest.approx(np.log(4.0), abs=1e-5)

    entropy_idx = vmr.FEATURE_NAMES.index("dst_port_entropy")
    # 源主机访问了 4 个等概率的不同端口 → 熵 = log2(4) = 2
    assert graph["x"][0, entropy_idx] == pytest.approx(2.0, abs=1e-6)
    assert vmr.FEATURE_NAMES[entropy_idx] == "dst_port_entropy"
    assert vmr.FEATURE_NAMES[entropy_idx + 1] == "src_port_entropy"


# ── M-18：模型 checkpoint 与版本管理 ─────────────────────────────
def test_m18_model_registry_versioning(tmp_path):
    pytest.importorskip("torch")
    registry = tmp_path / "registry"
    norm_stats = _tiny_norm_stats()
    model = vmr.HomeSAGEEdge(node_in=len(vmr.FEATURE_NAMES),
                             edge_in=len(vmr.EDGE_FEATURE_NAMES))
    data_sig = {"nodes": {"size": 1}, "edges": {"size": 2}, "pipeline": 3}
    metrics = {"accuracy": 0.9, "precision": 0.9, "recall": 0.9, "f1": 0.9,
               "pr_auc": 0.9, "mcc": 0.8, "roc_auc": 0.95}
    extra = {"split_strategy": {"strategy": "group_by_src_ip"}, "graph_kind": "x"}

    info = vmr.save_model_version(str(registry), model, data_sig, metrics,
                                  norm_stats, extra, keep=2)
    assert info["version"].startswith("v")
    manifest = vmr.load_manifest(str(registry))
    assert manifest["latest"] == info["version"]
    assert manifest["versions"][0]["metrics"]["f1"] == 0.9

    bundle, path = vmr.load_model_version(str(registry))
    assert bundle["version"] == info["version"]
    assert bundle["node_in"] == len(vmr.FEATURE_NAMES)
    assert bundle["edge_in"] == len(vmr.EDGE_FEATURE_NAMES)
    assert os.path.exists(path)

    found, _ = vmr.load_latest_for_sig(str(registry), data_sig)
    assert found is not None and found["version"] == info["version"]
    missing, _ = vmr.load_latest_for_sig(str(registry), {"pipeline": 999})
    assert missing is None

    # keep=2：连续保存 3 个不同签名版本后只保留最近 2 个
    for i in range(3):
        vmr.save_model_version(str(registry), model, dict(data_sig, extra=i),
                               metrics, norm_stats, extra, keep=2)
    versions = vmr.list_model_versions(str(registry))
    assert len(versions) == 2
    assert len(list(registry.glob("model_*.pt"))) == 2


# ── M-19：/api/predict 在线推理接口 ───────────────────────────────
def test_m19_predict_endpoint(tmp_path, monkeypatch):
    pytest.importorskip("torch")
    registry = tmp_path / "registry"
    model = vmr.HomeSAGEEdge(node_in=len(vmr.FEATURE_NAMES),
                             edge_in=len(vmr.EDGE_FEATURE_NAMES))
    norm_stats = _tiny_norm_stats()
    data_sig = {"pipeline": 3, "test": "predict"}
    vmr.save_model_version(str(registry), model, data_sig,
                           {"accuracy": 0.9}, norm_stats, {})
    latest = vmr.load_manifest(str(registry))["latest"]

    monkeypatch.setattr(app_module, "MODEL_REGISTRY_DIR", str(registry))
    app_module._inference_cache.clear()
    client = TestClient(app_module.app)
    try:
        resp = client.post("/api/predict", json={
            "src_ip": "10.9.0.1", "dst_ip": "10.9.0.2",
            "src_port": 40000, "dst_port": 23, "proto": "tcp",
            "duration": 0.2, "orig_bytes": 50, "resp_bytes": 10,
        })
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["model_version"] == latest
        assert 0.0 <= data["prob"] <= 1.0
        assert 0.0 <= data["calibrated_prob"] <= 1.0
        assert data["prediction"] in {"malicious", "benign"}
        assert data["risk_level"] in {"low", "medium", "high"}
        assert data["explanation"]["top_features"]
        assert data["threshold"] == app_module.ALERT_PROB_THRESHOLD
    finally:
        app_module._inference_cache.clear()


# ── M-20：边级可解释性（关键流与关键邻居）────────────────────────
def test_m20_edge_level_explainability():
    pytest.importorskip("torch")
    edges = _small_edges(200)
    node_ips = sorted(set(edges["src_ip"]) | set(edges["dst_ip"]))
    graph = vmr.build_graph(node_ips, edges)
    norm_stats = _tiny_norm_stats()
    model = vmr.HomeSAGEEdge(node_in=len(vmr.FEATURE_NAMES),
                             edge_in=len(vmr.EDGE_FEATURE_NAMES))
    model.eval()
    probs = np.linspace(0.9, 0.1, len(graph["src"]))
    results = vmr.aggregate_node_scores(len(node_ips), graph["out_deg"], graph["in_deg"],
                                        probs, graph["src"], node_ips, set())
    results[0] = dict(results[0], pred=1)

    explanations = vmr.explain_flagged_edges(model, norm_stats, graph, probs,
                                             results, node_ips)
    assert explanations
    exp = explanations[0]
    assert exp["node_ip"] == results[0]["ip"]
    assert exp["key_flow"]["top_features"]
    assert exp["key_flow"]["dst_ip"] in node_ips
    assert exp["key_neighbors"]
    assert {"ip", "direction", "contribution"} <= set(exp["key_neighbors"][0].keys())


# ── M-21：置信度校准（温度缩放、ECE）──────────────────────────────
def test_m21_temperature_scaling_and_ece():
    logits = np.array([[4.0, -4.0], [-4.0, 4.0], [4.0, -4.0], [-4.0, 4.0]])
    y = np.array([0, 1, 1, 0])  # 50% 判错但模型极度自信
    probs = vmr._softmax_np(logits)[:, 1]

    temperature = vmr.fit_temperature(logits, y)
    assert 1.0 < temperature <= 10.0
    calibrated = vmr.apply_temperature(probs, temperature)
    assert np.all(np.abs(calibrated - 0.5) <= np.abs(probs - 0.5) + 1e-9)

    ece_before = vmr.expected_calibration_error(y, probs)
    ece_after = vmr.expected_calibration_error(y, calibrated)
    assert ece_after < ece_before
    assert vmr.expected_calibration_error(np.array([0, 1]), np.array([0.0, 1.0])) == \
        pytest.approx(0.0, abs=1e-6)


# ── M-22：攻击链重建算法（app.py）─────────────────────────────────
def test_m22_attack_chain_reconstruction():
    db = database.SessionLocal()
    test_ips = ["10.1.0.9", "10.1.0.10", "10.1.0.11", "203.0.113.9",
                "10.1.0.20", "10.1.0.21"]
    base = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) \
        - datetime.timedelta(minutes=10)
    try:
        db.query(database.TrafficLog).filter(
            database.TrafficLog.src_ip.in_(test_ips)).delete(synchronize_session=False)
        rows = [
            ("10.1.0.9", "10.1.0.10", 23, "tcp", 0.1, 30, 0),
            ("10.1.0.9", "10.1.0.10", 22, "tcp", 0.2, 20, 0),
            ("10.1.0.10", "10.1.0.11", 445, "tcp", 0.3, 100, 20),
            ("10.1.0.11", "203.0.113.9", 443, "tcp", 1.0, 800, 300),
            ("10.1.0.20", "10.1.0.21", 443, "tcp", 2.0, 900, 4000),
        ]
        for i, (s, d, port, proto, dur, ob, rb) in enumerate(rows):
            db.add(database.TrafficLog(
                timestamp=base + datetime.timedelta(seconds=i),
                src_ip=s, dst_ip=d, src_port=40000 + i, dst_port=port,
                proto=proto, duration=dur, orig_bytes=ob, resp_bytes=rb))
        db.commit()

        chains = app_module.reconstruct_attack_chains(db, seed_ips=["10.1.0.9"])
        assert chains
        longest = max(chains, key=lambda c: len(c["steps"]))
        assert len(longest["steps"]) == 3
        assert longest["steps"][0]["attacker_ip"] == "10.1.0.9"
        assert longest["steps"][0]["target_ip"] == "10.1.0.10"
        assert longest["steps"][1]["target_ip"] == "10.1.0.11"
        assert longest["steps"][2]["target_ip"] == "203.0.113.9"
        assert longest["source"] == "inferred"
        assert longest["derived_from"] == "app.attack_chain_reconstruction"
        assert 0.0 < longest["confidence"] <= 1.0

        stored = app_module.store_inferred_chains(db, chains)
        assert stored >= 3
        saved = db.query(database.AttackChain).filter(
            database.AttackChain.source == "inferred").all()
        assert len(saved) == stored

        # 按需重建接口
        client = TestClient(app_module.app)
        resp = client.post("/api/attack_chains/reconstruct",
                           json={"seed_ips": ["10.1.0.9"]})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["status"] == "success"
        assert body["chains"]
    finally:
        db.query(database.AttackChain).filter(
            database.AttackChain.source == "inferred").delete(synchronize_session=False)
        db.query(database.TrafficLog).filter(
            database.TrafficLog.src_ip.in_(test_ips)).delete(synchronize_session=False)
        db.commit()
        db.close()


# ── M-23：多 capture 训练集（≥50 万条边）──────────────────────────
def test_m23_multi_capture_dataset(tmp_path):
    cap1 = tmp_path / "capture_a"
    cap2 = tmp_path / "capture_b"
    cap1.mkdir()
    cap2.mkdir()
    (cap1 / "conn.log.labeled").write_text(_conn_log_text(), encoding="utf-8")
    (cap2 / "conn.log.labeled").write_text(_conn_log_text(), encoding="utf-8")

    paths = parser.collect_capture_paths([str(cap1), str(cap2)])
    assert len(paths) == 2

    out = tmp_path / "multi"
    meta = parser.build_multi_capture_dataset(
        [str(cap1), str(cap2)], str(out),
        min_edges=30, allow_synthetic=True, seed=1)
    assert meta["multi_capture"] is True
    assert meta["counts"]["real_edges"] == 6
    assert meta["counts"]["synthetic_edges"] == 24
    assert meta["counts"]["edges"] == 30
    assert meta["meets_min_edges"] is True
    assert meta["synthetic_augmented"] is True

    edges = pd.read_csv(out / "edges.csv")
    assert len(edges) == 30
    assert "synthetic" in edges.columns
    assert int(edges["synthetic"].sum()) == 24
    assert (out / "nodes.csv").exists()

    # 不允许合成时如实报告未达标
    out_real = tmp_path / "multi_real"
    meta_real = parser.build_multi_capture_dataset(
        [str(cap1), str(cap2)], str(out_real),
        min_edges=100, allow_synthetic=False)
    assert meta_real["counts"]["real_edges"] == 6
    assert meta_real["counts"]["synthetic_edges"] == 0
    assert meta_real["meets_min_edges"] is False
