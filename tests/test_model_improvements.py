"""模型与算法改进（M-01 ~ M-11）的断言式回归测试。"""
import os
import sys

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vm_main_remote as vmr  # noqa: E402
import parse_iot23_to_graph as parser  # noqa: E402


def _edges(rows):
    """rows: [(src, dst, dst_port, orig, resp, dur, proto)]"""
    return pd.DataFrame([{
        "src_ip": s, "dst_ip": d, "src_port": 40000 + i, "dst_port": p,
        "proto": proto, "duration": dur, "orig_bytes": ob, "resp_bytes": rb,
    } for i, (s, d, p, ob, rb, dur, proto) in enumerate(rows)])


# ── M-01 / M-10：解析器保留 ts 与图语义元数据 ──────────────────────
def test_parser_keeps_ts_and_meta(tmp_path):
    log = tmp_path / "conn.log.labeled"
    log.write_text(
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
        "duration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\t"
        "missed_bytes\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\t"
        "tunnel_parents\tlabel\n"
        "1540710000.000000\tC1\t192.168.100.103\t51524\t65.127.233.163\t23\ttcp\t-\t"
        "2.9\t0\t0\tS0\t-\t-\t0\t1\t40\t0\t0\t(empty)\t   Malicious   PartOfAHorizontalPortScan\n"
        "1540710001.500000\tC2\t192.168.100.1\t33000\t192.168.100.5\t53\tudp\tdns\t"
        "0.1\t120\t80\tSF\t-\t-\t0\t2\t120\t1\t80\t(empty)\t   -\n",
        encoding="utf-8")

    records = list(parser.parse_conn_log(str(log)))
    assert len(records) == 2
    assert records[0]["ts"] == pytest.approx(1540710000.0)
    assert records[0]["label"] == "Malicious"
    assert records[0]["dst_port"] == 23
    assert records[1]["label"] == "-"
    assert records[1]["service"] == "dns"

    meta = parser.build_dataset(records, str(tmp_path / "out"))
    assert meta["graph_kind"] == parser.GRAPH_KIND
    assert meta["temporal"] is True
    assert "ts" in meta["edge_columns"]

    edges_csv = pd.read_csv(tmp_path / "out" / "edges.csv")
    assert "ts" in edges_csv.columns
    assert edges_csv["ts"].iloc[0] == pytest.approx(1540710000.0)
    nodes_csv = pd.read_csv(tmp_path / "out" / "nodes.csv")
    assert {"ip", "is_malicious", "node_role"} <= set(nodes_csv.columns)


# ── M-06：端口按服务语义分桶，不再当连续值 ─────────────────────────
def test_port_is_categorical_not_continuous():
    edges = _edges([
        ("10.0.0.1", "10.0.0.9", 23, 100, 50, 0.2, "tcp"),
        ("10.0.0.1", "10.0.0.9", 3306, 100, 50, 0.2, "tcp"),
    ])
    graph = vmr.build_graph(["10.0.0.1", "10.0.0.9"], edges)
    telnet = graph["stats"]["port_bucket_names"].index("telnet")
    database = graph["stats"]["port_bucket_names"].index("database")
    offset = len(vmr.EDGE_BASE_FEATURE_NAMES)
    feat = graph["e_feat"]
    assert feat[0, offset + telnet] == 1.0
    assert feat[0, offset + database] == 0.0
    assert feat[1, offset + database] == 1.0
    assert feat[1, offset + telnet] == 0.0
    # 端口不再以 log1p 连续值出现
    assert "log1p_dst_port" not in graph["stats"]["edge_feature_names"]
    assert graph["e_feat"].shape[1] == len(vmr.EDGE_FEATURE_NAMES)


# ── M-10：有 ts 时启用时间特征（到达间隔 / 突发）───────────────────
def test_temporal_features_enabled_with_ts():
    edges = _edges([("10.0.0.1", "10.0.0.2", 23, 10, 0, 0.1, "tcp") for _ in range(5)])
    edges["ts"] = [100.0, 100.2, 100.4, 100.6, 100.8]
    graph = vmr.build_graph(["10.0.0.1", "10.0.0.2"], edges)
    assert graph["stats"]["temporal_features"] is True
    assert graph["e_feat"].shape[1] == len(vmr.EDGE_FEATURE_NAMES_TEMPORAL)
    burst_col = len(vmr.EDGE_FEATURE_NAMES) + 1
    # 第 5 条流在 10 秒窗口内已有 5 条同源同宿流
    assert graph["e_feat"][4, burst_col] == pytest.approx(np.log1p(5.0))

    no_ts = vmr.build_graph(["10.0.0.1", "10.0.0.2"], edges.drop(columns=["ts"]))
    assert no_ts["stats"]["temporal_features"] is False
    assert no_ts["e_feat"].shape[1] == len(vmr.EDGE_FEATURE_NAMES)


# ── M-02：训练/测试不共享源主机 ───────────────────────────────────
def test_group_split_has_no_shared_source_hosts():
    rng = np.random.default_rng(0)
    src = np.repeat(np.arange(20), 10)
    y = (np.isin(src, [0, 1, 2, 3])).astype(int)
    y[src == 4] = 1  # 保证每个分片都能分到正负样本
    parts, info = vmr.split_flows(src, y)
    assert info["strategy"] == "group_by_src_ip"
    train_src = set(src[parts["train"]].tolist())
    test_src = set(src[parts["test"]].tolist())
    val_src = set(src[parts["val"]].tolist())
    assert not (train_src & test_src)
    assert not (train_src & val_src)
    assert info["disjoint_src"] is True
    assert rng is not None


def test_temporal_split_uses_time_order():
    src = np.array([1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4])
    y = np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1])
    ts = np.arange(len(y), dtype=float)
    parts, info = vmr.split_flows(src, y, ts=ts)
    assert info["strategy"] == "temporal"
    assert parts["train"].max() < parts["val"].min() < parts["test"].min()


# ── M-05：归一化只用训练集拟合，漂移可见 ──────────────────────────
def test_normalization_fitted_on_train_and_drift_reported():
    train = np.array([[0.0], [1.0], [2.0], [3.0]])
    stats = vmr.fit_robust_norm(train, np.arange(len(train)))
    normalized, drift = vmr.apply_norm(train, stats)
    assert drift == pytest.approx(0.0, abs=1e-9)
    assert np.all(np.abs(normalized) <= 10)

    shifted = np.array([[100.0], [-100.0]])
    _, drift_shifted = vmr.apply_norm(shifted, stats)
    assert drift_shifted == pytest.approx(1.0)


# ── M-07：边方向参与消息传递 ─────────────────────────────────────
def test_directed_encoder_uses_direction():
    torch = pytest.importorskip("torch")
    model = vmr.GraphSAGEEncoder(in_channels=3, hidden_channels=4, emb_channels=4)
    model.eval()
    x = torch.tensor([[1.0, 0.0, 0.0], [0.0, 2.0, 0.0], [0.0, 0.0, 3.0]])
    fwd = model(x, torch.tensor([0, 1]), torch.tensor([1, 2]), 3)
    rev = model(x, torch.tensor([1, 2]), torch.tensor([0, 1]), 3)
    assert fwd.shape == (3, 4)
    assert not torch.allclose(fwd, rev)


# ── M-09：指标齐全 ────────────────────────────────────────────────
def test_metrics_include_pr_auc_mcc_and_confusion():
    y_true = np.array([0, 0, 1, 1, 0, 1])
    y_pred = np.array([0, 1, 1, 1, 0, 0])
    y_prob = np.array([0.1, 0.6, 0.8, 0.9, 0.2, 0.3])
    metrics = vmr.compute_metrics(y_true, y_pred, y_prob)
    assert metrics["pr_auc"] is not None and 0.0 <= metrics["pr_auc"] <= 1.0
    assert metrics["mcc"] is not None
    assert "balanced_accuracy" in metrics
    assert metrics["confusion"] == {"tp": 2, "fp": 1, "tn": 2, "fn": 1}


# ── M-04：top-k 证据强度不被出度稀释 ──────────────────────────────
def test_topk_evidence_not_diluted_by_degree():
    probs = np.array([0.9, 0.85, 0.8] + [0.01] * 97)
    src = np.zeros(len(probs), dtype=np.int64)
    out_deg = np.array([len(probs)])
    in_deg = np.array([0])
    results = vmr.aggregate_node_scores(1, out_deg, in_deg, probs, src,
                                        ["10.0.0.1"], set())
    node = results[0]
    assert node["prob"] > 0.8           # 证据强度不被 97 条良性流稀释
    assert node["mean_prob"] < 0.05     # 旧口径（均值）在这里会漏报
    assert node["strong_edges"] == 3
    assert node["coverage"] == pytest.approx(0.03)


# ── M-11：攻击链可由图分数推导 ───────────────────────────────────
def test_infer_attack_chains_from_graph_scores():
    edges = _edges([
        ("185.11.23.4", "192.168.1.101", 23, 100, 10, 0.2, "tcp"),
        ("192.168.1.101", "192.168.1.105", 5555, 200, 20, 0.3, "tcp"),
        ("192.168.1.105", "203.0.113.50", 443, 300, 30, 0.5, "tcp"),
    ])
    edges["ts"] = [100.0, 110.0, 120.0]
    live_ips = ["185.11.23.4", "192.168.1.101", "192.168.1.105", "203.0.113.50"]
    graph = vmr.build_graph(live_ips, edges)
    results = [{"ip": "185.11.23.4", "prob": 0.95, "pred": 1, "out_degree": 1,
                "strong_edges": 1, "in_degree": 0, "degree": 1},
               {"ip": "192.168.1.101", "prob": 0.9, "pred": 1, "out_degree": 1,
                "strong_edges": 1, "in_degree": 1, "degree": 2},
               {"ip": "192.168.1.105", "prob": 0.2, "pred": 0, "out_degree": 1,
                "strong_edges": 0, "in_degree": 1, "degree": 2},
               {"ip": "203.0.113.50", "prob": 0.0, "pred": 0, "out_degree": 0,
                "strong_edges": 0, "in_degree": 1, "degree": 1}]
    probs = np.array([0.95, 0.9, 0.2])

    chains = vmr.infer_attack_chains(edges, results, probs, graph["src"], graph["dst"],
                                     live_ips)
    assert chains, "应至少推导出一条链"
    chain = chains[0]
    assert chain["source"] == "inferred"
    assert chain["derived_from"] == "graph_scores"
    assert chain["steps"][0]["attacker_ip"] == "185.11.23.4"
    assert chain["steps"][0]["target_ip"] == "192.168.1.101"
    assert chain["steps"][1]["target_ip"] == "192.168.1.105"
    assert 0.0 <= chain["confidence"] <= 1.0


# ── M-02 / M-08 / M-09：端到端小图训练 ───────────────────────────
def test_train_and_evaluate_small_graph_end_to_end(monkeypatch):
    pytest.importorskip("torch")
    rng = np.random.default_rng(7)
    attacker = {"10.0.0.50", "10.0.0.51"}
    nodes = [f"10.0.0.{i}" for i in range(1, 41)]
    rows = []
    for _ in range(300):
        dst = rng.choice(nodes)
        if rng.random() < 0.5:
            s = rng.choice(sorted(attacker))
            dst_port = int(rng.choice([23, 445, 8080]))
            label = "Malicious"
        else:
            others = [n for n in nodes if n not in attacker]
            s = rng.choice(others)
            if dst in attacker:
                dst = rng.choice(others)
            dst_port = int(rng.choice([53, 443]))
            label = "Benign"
        rows.append({"src_ip": s, "dst_ip": dst, "src_port": 40000,
                     "dst_port": dst_port, "proto": "tcp",
                     "duration": float(rng.uniform(0, 2)),
                     "orig_bytes": int(rng.integers(0, 500)),
                     "resp_bytes": int(rng.integers(0, 500)),
                     "label": label})
    edges = pd.DataFrame(rows)

    monkeypatch.setattr(vmr, "EPOCHS", 8)
    node_ips = sorted(set(edges["src_ip"]) | set(edges["dst_ip"]))
    graph = vmr.build_graph(node_ips, edges)
    y = vmr.parse_flow_label(edges["label"])

    model, metrics, norm_stats, extra = vmr.train_and_evaluate(graph, y)

    assert metrics["pr_auc"] is not None
    assert metrics["mcc"] is not None
    assert "tp" in metrics["confusion"]
    strategy = extra["split_strategy"]["strategy"]
    assert strategy in {"group_by_src_ip", "group_by_dst_ip"}
    if strategy == "group_by_src_ip":
        assert extra["split_strategy"]["disjoint_src"] is True
    else:
        assert extra["split_strategy"]["disjoint_dst"] is True
    assert "best_epoch" in metrics and metrics["patience"] == vmr.PATIENCE
    assert norm_stats["temporal"] is False
    assert norm_stats["node"]["median"].shape[0] == len(vmr.FEATURE_NAMES)
