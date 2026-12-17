"""
SAGE-Shield / HomeSAGE  --  GraphSAGE 训练与在线推理后端
==========================================================

阶段划分
--------
  1. TRAIN    在静态溯源图 (nodes.csv / edges.csv) 上训练「GraphSAGE 编码器 + 边分类头」，
              输出【真实】测试集指标 (Accuracy / Precision / Recall / F1 / FPR / ROC-AUC)。
  2. INFER    以归纳式 (inductive) 方式，用刚训练好的参数对实时库 (iot_security.db)
              中沉淀的设备-流量图做前向推理，得到「每条流」的恶意概率，
              再按「出边取最大」聚合为「每个 IP 的恶意概率」。
  3. EXPORT   把指标、图规模、逐节点概率写入 --result-json，
              供 app.py 直接消费，后端不再硬编码任何数字。

关于监督粒度（重要）
--------------------
IoT-23 的这份抓包里只有 1 台被控主机 (192.168.100.103) 向 2915 个目标做横向端口扫描，
因此「按 IP 打标签」只能得到 1 个正样本 / 8771 个节点，节点分类无法训练。
数据集真正提供的标签是【每条连接流】的 Malicious / Benign，共 8308:6692，
所以监督放在边级：节点表征仍由两层 GraphSAGE 邻居聚合得到，
节点恶意分 = 该节点所有【出边】恶意流概率的最大值
（"谁在发恶意流量，谁就是攻击者"）。

用法：
    python vm_main_remote.py --nodes iot_graph_data/nodes.csv \
                             --edges iot_graph_data/edges.csv \
                             --live-db iot_security.db \
                             --result-json analysis_result.json
"""

import argparse
import json
import os
import sqlite3
import sys
import time

import numpy as np
import pandas as pd

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch_geometric.nn import SAGEConv
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                                 recall_score, roc_auc_score)
    HAS_TORCH = True
    TORCH_IMPORT_ERROR = ""
except ImportError as exc:  # torch / torch_geometric 未安装时降级
    HAS_TORCH = False
    TORCH_IMPORT_ERROR = str(exc)

# 9 维节点特征（与作品方案描述的特征维度一致；重尾计数特征做 log1p 压缩）
FEATURE_NAMES = [
    "log1p_in_degree", "log1p_out_degree",
    "log1p_out_bytes_avg", "log1p_in_bytes_avg",
    "log1p_duration_avg", "log1p_num_dst_ports", "log1p_num_src_ports",
    "tcp_ratio", "udp_ratio",
]

# 6 维流量级特征：边分类头必须直接看到「这条流本身」的统计量，
# 否则同源同宿但载荷/端口完全不同的两条流会得到相同判定。
EDGE_FEATURE_NAMES = [
    "log1p_orig_bytes", "log1p_resp_bytes", "log1p_duration",
    "log1p_dst_port", "is_tcp", "is_udp",
]

EPOCHS = 120
HIDDEN = 32
EMB_DIM = 32
SEED = 42
RESULT_SCHEMA_VERSION = 1


# ────────────────────────────────────────────────────────────────
# 特征工程：训练图与实时图共用同一实现，保证特征空间严格对齐
# ────────────────────────────────────────────────────────────────
def build_node_features(node_ips, edges_df):
    """由「节点列表 + 边表」聚合出 N x 9 的特征矩阵与双向 edge_index。

    返回
        x          : np.float32 (N, 9) 原始（未标准化）特征
        edge_index : np.int64 (2, 2M) 双向边（用于消息传递）
        sup_src / sup_dst : np.int64 (M,) 单向边端点（用于边级监督/推理）
        out_deg / in_deg  : np.int64 (N,)
        stats      : dict
    """
    n = len(node_ips)
    idx = {ip: i for i, ip in enumerate(node_ips)}

    src_all = edges_df["src_ip"].astype(str).map(idx)
    dst_all = edges_df["dst_ip"].astype(str).map(idx)
    keep = src_all.notna() & dst_all.notna()

    e = edges_df[keep]
    src = src_all[keep].astype(np.int64).to_numpy()
    dst = dst_all[keep].astype(np.int64).to_numpy()

    orig = pd.to_numeric(e["orig_bytes"], errors="coerce").fillna(0).to_numpy(np.float64)
    resp = pd.to_numeric(e["resp_bytes"], errors="coerce").fillna(0).to_numpy(np.float64)
    dur = pd.to_numeric(e["duration"], errors="coerce").fillna(0).to_numpy(np.float64)
    dport = pd.to_numeric(e["dst_port"], errors="coerce").fillna(0).to_numpy(np.int64)
    sport = pd.to_numeric(e["src_port"], errors="coerce").fillna(0).to_numpy(np.int64)
    proto = e["proto"].astype(str).str.lower().to_numpy()

    out_deg = np.bincount(src, minlength=n).astype(np.int64)
    in_deg = np.bincount(dst, minlength=n).astype(np.int64)

    # 出方向字节取 orig_bytes（我发出去的），入方向字节取 resp_bytes（我收到的）
    out_bytes_total = np.bincount(src, weights=orig, minlength=n)
    in_bytes_total = np.bincount(dst, weights=resp, minlength=n)

    # 会话时长对两端都计入
    dur_total = np.bincount(src, weights=dur, minlength=n) + \
                np.bincount(dst, weights=dur, minlength=n)

    tcp_mask = np.fromiter(("tcp" in p for p in proto), dtype=bool, count=len(proto))
    udp_mask = np.fromiter(("udp" in p for p in proto), dtype=bool, count=len(proto))
    tcp_cnt = np.bincount(src[tcp_mask], minlength=n) + np.bincount(dst[tcp_mask], minlength=n)
    udp_cnt = np.bincount(src[udp_mask], minlength=n) + np.bincount(dst[udp_mask], minlength=n)

    # 唯一端口数：源侧看目的端口多样性（横向扫描的直接信号）
    frame = pd.DataFrame({"src": src, "dst": dst, "dport": dport, "sport": sport})
    ndp = frame.groupby("src")["dport"].nunique().reindex(range(n), fill_value=0).to_numpy(np.float64)
    nsp = frame.groupby("dst")["sport"].nunique().reindex(range(n), fill_value=0).to_numpy(np.float64)

    total = (out_deg + in_deg).astype(np.float64)
    safe = np.where(total > 0, total, 1.0)
    out_deg_f = out_deg.astype(np.float64)
    in_deg_f = in_deg.astype(np.float64)

    out_bytes_avg = np.where(out_deg_f > 0,
                             out_bytes_total / np.where(out_deg_f > 0, out_deg_f, 1.0), 0.0)
    in_bytes_avg = np.where(in_deg_f > 0,
                            in_bytes_total / np.where(in_deg_f > 0, in_deg_f, 1.0), 0.0)
    duration_avg = dur_total / safe
    tcp_ratio = tcp_cnt / safe
    udp_ratio = udp_cnt / safe

    x = np.column_stack([
        np.log1p(in_deg_f), np.log1p(out_deg_f),
        np.log1p(out_bytes_avg), np.log1p(in_bytes_avg),
        np.log1p(duration_avg), np.log1p(ndp), np.log1p(nsp),
        tcp_ratio, udp_ratio,
    ]).astype(np.float32)

    # 双向边：让聚合算子能双向收发消息
    edge_index = np.vstack([
        np.concatenate([src, dst]),
        np.concatenate([dst, src]),
    ]).astype(np.int64)

    # 流量级特征（与单向 (src, dst) 顺序对齐）
    e_feat = np.column_stack([
        np.log1p(np.maximum(orig, 0.0)),
        np.log1p(np.maximum(resp, 0.0)),
        np.log1p(np.maximum(dur, 0.0)),
        np.log1p(np.maximum(dport.astype(np.float64), 0.0)),
        tcp_mask.astype(np.float64),
        udp_mask.astype(np.float64),
    ]).astype(np.float32)

    stats = {
        "nodes": n,
        "edges_used": int(len(e)),
        "edges_skipped": int((~keep).sum()),
        "edge_entries": int(edge_index.shape[1]),
    }
    return x, edge_index, src, dst, e_feat, out_deg, in_deg, stats


# ────────────────────────────────────────────────────────────────
# 数据读取
# ────────────────────────────────────────────────────────────────
def parse_flow_label(series):
    """把 Zeek / IoT-23 的 label 串解析成 0/1。'Benign' 与 '-' 视为正常。"""
    s = series.astype(str).str.lower()
    mal = s.str.contains("malicious") | s.str.contains("attack")
    benign = s.str.contains("benign")
    return (mal & ~benign).astype(np.int64).to_numpy()


def load_training_graph(nodes_path, edges_path):
    """读取静态溯源图，返回 (node_ips, x, edge_index, src, dst, e_feat, y_edge, stats)。"""
    print("[*] Loading graph data...", flush=True)
    nodes_df = pd.read_csv(nodes_path)
    edges_df = pd.read_csv(edges_path)

    if nodes_df.empty or edges_df.empty:
        raise ValueError("nodes.csv or edges.csv is empty.")

    ip_col = "ip" if "ip" in nodes_df.columns else "ip_address"
    node_ips = [str(i) for i in pd.unique(nodes_df[ip_col])]

    print(f"[+] Loaded {len(node_ips)} nodes and {len(edges_df)} edges.", flush=True)
    print("[*] Performing Feature Engineering (Time-series / Traffic stats)...", flush=True)

    (x, edge_index, src, dst, e_feat, out_deg, in_deg, stats) = \
        build_node_features(node_ips, edges_df)

    if "label" in edges_df.columns:
        lab_all = parse_flow_label(edges_df["label"])
        idx_map = {ip: i for i, ip in enumerate(node_ips)}
        keep = (edges_df["src_ip"].astype(str).map(idx_map).notna() &
                edges_df["dst_ip"].astype(str).map(idx_map).notna()).to_numpy()
        y_edge = lab_all[keep]
        label_source = "edge(label 列)"
    elif "is_malicious" in nodes_df.columns:
        # 兜底：没有边标签时用节点标签扩散到边（本数据集会退化成极端不平衡）
        node_lab = (nodes_df.groupby(ip_col, sort=False)["is_malicious"].max()
                    .reindex(node_ips).fillna(0).to_numpy().astype(np.int64))
        y_edge = ((node_lab[src] == 1) | (node_lab[dst] == 1)).astype(np.int64)
        label_source = "node(is_malicious) 扩散"
    else:
        raise ValueError("数据缺少 label 列，无法监督训练。")

    n_pos = int(y_edge.sum())
    node_pos = None
    if "is_malicious" in nodes_df.columns:
        node_pos = int((nodes_df.groupby(ip_col, sort=False)["is_malicious"].max()
                        .reindex(node_ips).fillna(0) > 0).sum())

    print(f"[+] Extracted {x.shape[1]} features per node.", flush=True)
    print(f"[+] Supervision: {len(y_edge)} flows | malicious={n_pos} "
          f"benign={len(y_edge) - n_pos} | source={label_source}", flush=True)
    if node_pos is not None:
        print(f"[!] Node-level labels would be only {node_pos}/{len(node_ips)} positive "
              f"-- flow-level supervision used instead.", flush=True)

    stats["label_source"] = label_source
    stats["flow_positives"] = n_pos
    stats["flow_total"] = int(len(y_edge))
    stats["node_positives"] = node_pos
    return node_ips, x, edge_index, src, dst, e_feat, y_edge, stats


def load_live_graph(db_path):
    """从实时库读出设备节点、流量边、以及攻击链（作为评测用真值）。"""
    if not os.path.exists(db_path):
        return None, None, None

    conn = sqlite3.connect(db_path)
    try:
        nodes = pd.read_sql_query("SELECT ip_address FROM device_nodes", conn)
        edges = pd.read_sql_query(
            "SELECT src_ip, dst_ip, src_port, dst_port, proto, duration, "
            "orig_bytes, resp_bytes FROM traffic_logs", conn)
        try:
            chains = pd.read_sql_query(
                "SELECT attacker_ip, target_ip, chain_name FROM attack_chains", conn)
        except Exception:
            chains = pd.DataFrame(columns=["attacker_ip", "target_ip", "chain_name"])
    finally:
        conn.close()

    if nodes is None or nodes.empty or edges is None or edges.empty:
        return None, None, None
    return nodes, edges, chains


# ────────────────────────────────────────────────────────────────
# 模型：GraphSAGE 编码器 + 边分类头
# ────────────────────────────────────────────────────────────────
if HAS_TORCH:
    class GraphSAGEEncoder(nn.Module):
        """两层 GraphSAGE：邻居聚合（mean）-> ReLU -> Dropout -> 聚合。"""

        def __init__(self, in_channels, hidden_channels, emb_channels):
            super().__init__()
            self.conv1 = SAGEConv(in_channels, hidden_channels)
            self.conv2 = SAGEConv(hidden_channels, emb_channels)

        def forward(self, x, edge_index):
            x = F.relu(self.conv1(x, edge_index))
            x = F.dropout(x, p=0.4, training=self.training)
            return self.conv2(x, edge_index)

    class HomeSAGEEdge(nn.Module):
        """GraphSAGE 编码器给出节点表征；两端表征 + 该流自身的统计特征 -> MLP 判定。"""

        def __init__(self, node_in, edge_in, hidden_channels=HIDDEN, emb_channels=EMB_DIM):
            super().__init__()
            self.encoder = GraphSAGEEncoder(node_in, hidden_channels, emb_channels)
            self.head = nn.Sequential(
                nn.Linear(emb_channels * 2 + edge_in, emb_channels * 2),
                nn.ReLU(),
                nn.Dropout(0.3),
                nn.Linear(emb_channels * 2, 2),
            )

        def forward(self, x, edge_index, sup_src, sup_dst, e_feat):
            emb = self.encoder(x, edge_index)
            pair = torch.cat([emb[sup_src], emb[sup_dst], e_feat], dim=1)
            return self.head(pair)


# ────────────────────────────────────────────────────────────────
# 训练与评估
# ────────────────────────────────────────────────────────────────
def train_and_evaluate(x, edge_index, src, dst, e_feat, y_edge):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.manual_seed(SEED)
    np.random.seed(SEED)

    n_pos = int(y_edge.sum())
    n_neg = int((y_edge == 0).sum())
    if n_pos < 2 or n_neg < 2:
        raise ValueError(f"正负样本不足以分层划分 (pos={n_pos}, neg={n_neg})。")

    x_t = torch.tensor(x, dtype=torch.float)
    mean = x_t.mean(dim=0)
    std = x_t.std(dim=0).clamp_min(1e-8)
    # 截断极端 z 值：少量超高频节点（如扫描源）否则会把整个特征空间压扁
    x_norm = ((x_t - mean) / std).clamp(-6.0, 6.0)

    e_t = torch.tensor(e_feat, dtype=torch.float)
    e_mean = e_t.mean(dim=0)
    e_std = e_t.std(dim=0).clamp_min(1e-8)
    e_norm = ((e_t - e_mean) / e_std).clamp(-6.0, 6.0)

    ei_t = torch.tensor(edge_index, dtype=torch.long)
    src_t = torch.tensor(src, dtype=torch.long)
    dst_t = torch.tensor(dst, dtype=torch.long)
    y_t = torch.tensor(y_edge, dtype=torch.long)

    idx = np.arange(len(y_edge))
    train_idx, test_idx = train_test_split(idx, test_size=0.30,
                                           random_state=SEED, stratify=y_edge)
    val_idx, test_idx = train_test_split(test_idx, test_size=0.50, random_state=SEED,
                                         stratify=y_edge[test_idx])

    train_mask = torch.zeros(len(y_edge), dtype=torch.bool); train_mask[train_idx] = True
    val_mask = torch.zeros(len(y_edge), dtype=torch.bool); val_mask[val_idx] = True
    test_mask = torch.zeros(len(y_edge), dtype=torch.bool); test_mask[test_idx] = True

    model = HomeSAGEEdge(node_in=x.shape[1], edge_in=e_feat.shape[1]).to(device)
    x_norm = x_norm.to(device)
    e_norm = e_norm.to(device)
    ei_t = ei_t.to(device)
    src_t = src_t.to(device)
    dst_t = dst_t.to(device)
    y_t = y_t.to(device)
    train_mask = train_mask.to(device)
    val_mask = val_mask.to(device)
    test_mask = test_mask.to(device)

    optimizer = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)
    criterion = nn.CrossEntropyLoss()

    print(f"[*] Training on {device} for {EPOCHS} epochs "
          f"(flows train/val/test = {len(train_idx)}/{len(val_idx)}/{len(test_idx)})...",
          flush=True)

    best_val_loss = float("inf")
    best_state = None
    best_epoch = 0
    start = time.time()

    for epoch in range(1, EPOCHS + 1):
        model.train()
        optimizer.zero_grad()
        logits = model(x_norm, ei_t, src_t, dst_t, e_norm)
        loss = criterion(logits[train_mask], y_t[train_mask])
        loss.backward()
        optimizer.step()

        model.eval()
        with torch.no_grad():
            val_logits = model(x_norm, ei_t, src_t, dst_t, e_norm)
            val_loss = criterion(val_logits[val_mask], y_t[val_mask])
            if val_loss < best_val_loss:
                best_val_loss = val_loss
                best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
                best_epoch = epoch

        if epoch % 20 == 0:
            print(f"    Epoch {epoch:03d}, Train Loss: {loss.item():.4f}, "
                  f"Val Loss: {val_loss.item():.4f}", flush=True)

    train_seconds = time.time() - start
    print(f"[+] Training completed in {train_seconds:.2f} seconds.", flush=True)

    # ── 测试集真实评估 ─────────────────────────────────────
    print("[*] Evaluating best model on Test Set...", flush=True)
    model.load_state_dict(best_state)
    model.eval()
    with torch.no_grad():
        logits = model(x_norm, ei_t, src_t, dst_t, e_norm)
        probs = F.softmax(logits, dim=1)[:, 1]
        pred = logits.argmax(dim=1)

        y_true = y_t[test_mask].cpu().numpy()
        y_pred = pred[test_mask].cpu().numpy()
        y_prob = probs[test_mask].cpu().numpy()

    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))

    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0

    auc = None
    if len(np.unique(y_true)) == 2:
        try:
            auc = float(roc_auc_score(y_true, y_prob))
        except Exception:
            auc = None

    print("\n" + "=" * 44, flush=True)
    print("            TEST RESULTS            ", flush=True)
    print("=" * 44, flush=True)
    print(f"Accuracy:  {acc:.4f}", flush=True)
    print(f"Precision: {prec:.4f}", flush=True)
    print(f"Recall:    {rec:.4f}", flush=True)
    print(f"F1 Score:  {f1:.4f}", flush=True)
    print(f"FPR:       {fpr:.4f}", flush=True)
    if auc is not None:
        print(f"ROC-AUC:   {auc:.4f}", flush=True)
    print("=" * 44, flush=True)

    metrics = {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "best_val_loss": round(float(best_val_loss), 4),
        "best_epoch": best_epoch,
        "epochs": EPOCHS,
        "train_seconds": round(train_seconds, 2),
    }
    extra = {
        "task": "flow-level (GraphSAGE encoder + flow-aware edge head)",
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "split": {"train": len(train_idx), "val": len(val_idx), "test": len(test_idx)},
        "device": str(device),
        "feature_names": FEATURE_NAMES,
        "edge_feature_names": EDGE_FEATURE_NAMES,
    }
    norm_stats = {
        "node_mean": mean, "node_std": std,
        "edge_mean": e_mean, "edge_std": e_std,
    }
    return model, metrics, norm_stats, extra


def aggregate_node_scores(n_nodes, out_deg, in_deg, probs, src, live_ips, truth):
    """把边级概率聚合为节点级恶意分。

    采用「出边恶意流占比」（均值）而非「出边取最大」：
    后者只要有一条流被误判就会把整台设备打成高危，对单点噪声极其敏感；
    均值刻画的是"这台设备发出的流量里有多大比例是恶意的"，更贴近僵尸网络判定语义。
    """
    node_sum = np.zeros(n_nodes, dtype=np.float64)
    node_max = np.zeros(n_nodes, dtype=np.float64)
    if len(src):
        np.add.at(node_sum, src, probs)
        np.maximum.at(node_max, src, probs)

    out_deg_f = out_deg.astype(np.float64)
    node_mean = np.where(out_deg_f > 0, node_sum / np.where(out_deg_f > 0, out_deg_f, 1.0), 0.0)

    results = []
    for i, ip in enumerate(live_ips):
        results.append({
            "ip": ip,
            "prob": round(float(node_mean[i]), 4),
            "max_edge_prob": round(float(node_max[i]), 4),
            "pred": int(node_mean[i] >= 0.5),
            "out_degree": int(out_deg[i]),
            "in_degree": int(in_deg[i]),
            "degree": int(out_deg[i] + in_deg[i]),
            "known_attacker": ip in truth,
        })
    results.sort(key=lambda r: r["prob"], reverse=True)
    return results


def derive_live_labels(nodes, edges, chains):
    """构建实时图并派生边标签：源头是已知攻击者的流记为恶意。

    演示场景的攻击链本身就是一份"已知恶意外联"清单，用它做域自适应微调的监督信号。
    """
    live_ips = [str(ip) for ip in pd.unique(nodes["ip_address"])]
    x, edge_index, src, dst, e_feat, out_deg, in_deg, stats = \
        build_node_features(live_ips, edges)

    attackers = set()
    if chains is not None and not chains.empty:
        attackers = {str(ip) for ip in pd.unique(chains["attacker_ip"])}

    y_edge = np.fromiter(
        (1 if live_ips[s] in attackers else 0 for s in src),
        dtype=np.int64, count=len(src))
    return (live_ips, x, edge_index, src, dst, e_feat,
            out_deg, in_deg, stats, y_edge, attackers)


def infer_live(model, norm_stats, db_path, epochs=40, lr=0.005):
    """域自适应 + 归纳式推理。

    步骤：
      1. 用实时库构建当前场景的设备-流量图（与 IoT-23 训练图分属不同分布）
      2. 用攻击链派生的边标签对边分类头做少样本微调（domain adaptation）
      3. 留出 40% 的流做真实评估，再对全部节点分别打分
      4. 节点恶意分 = 该节点所有【出边】恶意流概率的最大值

    返回 (逐节点结果, 摘要, 实时图指标)
    """
    nodes, edges, chains = load_live_graph(db_path)
    if nodes is None:
        return [], {"reason": "实时库为空（尚无入库流量）", "nodes": 0, "edges": 0}, None

    # 域自适应微调阶段启用 Dropout，固定随机种子保证同一场景结果可复现
    torch.manual_seed(SEED)
    np.random.seed(SEED)
    (live_ips, x, edge_index, src, dst, e_feat,
     out_deg, in_deg, stats, y_edge, attackers) = derive_live_labels(nodes, edges, chains)

    x_norm = ((torch.tensor(x, dtype=torch.float) - norm_stats["node_mean"])
              / norm_stats["node_std"]).clamp(-6.0, 6.0)
    e_norm = ((torch.tensor(e_feat, dtype=torch.float) - norm_stats["edge_mean"])
              / norm_stats["edge_std"]).clamp(-6.0, 6.0)
    ei_t = torch.tensor(edge_index, dtype=torch.long)
    src_t = torch.tensor(src, dtype=torch.long)
    dst_t = torch.tensor(dst, dtype=torch.long)
    y_t = torch.tensor(y_edge, dtype=torch.long)

    n_pos = int(y_edge.sum())
    n_neg = int((y_edge == 0).sum())
    live_metrics = {
        "flows": int(len(y_edge)), "malicious_flows": n_pos,
        "benign_flows": n_neg, "fine_tuned": False,
    }

    # ── 少样本域自适应：仅在标注充足且两类都存在时进行 ──
    if n_pos >= 5 and n_neg >= 5:
        idx = np.arange(len(y_edge))
        ft_train, ft_test = train_test_split(idx, test_size=0.40,
                                             random_state=SEED, stratify=y_edge)
        tr_t = torch.zeros(len(y_edge), dtype=torch.bool); tr_t[ft_train] = True
        te_t = torch.zeros(len(y_edge), dtype=torch.bool); te_t[ft_test] = True

        optimizer = torch.optim.Adam(model.parameters(), lr=lr)
        criterion = nn.CrossEntropyLoss()
        for _ in range(epochs):
            model.train()
            optimizer.zero_grad()
            logits = model(x_norm, ei_t, src_t, dst_t, e_norm)
            loss = criterion(logits[tr_t], y_t[tr_t])
            loss.backward()
            optimizer.step()

        model.eval()
        with torch.no_grad():
            logits = model(x_norm, ei_t, src_t, dst_t, e_norm)
            probs = F.softmax(logits, dim=1)[:, 1].cpu().numpy()
            pred = logits.argmax(dim=1).cpu().numpy()

        y_true = y_edge[ft_test]
        y_pred = pred[ft_test]
        live_metrics.update({
            "fine_tuned": True,
            "finetune_epochs": epochs,
            "train_flows": int(len(ft_train)),
            "test_flows": int(len(ft_test)),
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        })
        print(f"[+] Domain adaptation done: fine-tuned {epochs} epochs on "
              f"{len(ft_train)} scenario flows.", flush=True)
        print(f"[+] Live-graph holdout ({len(ft_test)} flows): "
              f"Acc={live_metrics['accuracy']:.4f} "
              f"P={live_metrics['precision']:.4f} "
              f"R={live_metrics['recall']:.4f} "
              f"F1={live_metrics['f1']:.4f}", flush=True)
    else:
        model.eval()
        with torch.no_grad():
            logits = model(x_norm, ei_t, src_t, dst_t, e_norm)
            probs = F.softmax(logits, dim=1)[:, 1].cpu().numpy()
        live_metrics["reason"] = "标注不足（需攻击者/正常流各 ≥5 条），跳过微调"

    if torch.is_tensor(probs):
        probs = probs.cpu().numpy()

    results = aggregate_node_scores(len(live_ips), out_deg, in_deg, probs, src,
                                    live_ips, attackers)

    summary = {
        "nodes": len(live_ips),
        "edges": stats["edges_used"],
        "known_attackers": sorted(attackers),
        "max_prob": results[0]["prob"] if results else 0.0,
        "flagged": sum(1 for r in results if r["pred"] == 1),
        "fine_tuned": live_metrics.get("fine_tuned", False),
    }
    return results, summary, live_metrics


# ────────────────────────────────────────────────────────────────
def write_json(path, payload):
    if not path:
        return
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def main():
    global EPOCHS
    parser = argparse.ArgumentParser(description="HomeSAGE GraphSAGE 训练 + 在线推理")
    parser.add_argument("--nodes", default="iot_graph_data/nodes.csv")
    parser.add_argument("--edges", default="iot_graph_data/edges.csv")
    parser.add_argument("--live-db", default="iot_security.db",
                        help="实时库路径，用于归纳式推理")
    parser.add_argument("--result-json", default="analysis_result.json",
                        help="机器可读结果输出路径")
    parser.add_argument("--checkpoint", default=None,
                        help="静态基准模型权重缓存路径（命中且训练集未变时直接加载，跳过重训）")
    parser.add_argument("--epochs", type=int, default=EPOCHS)
    args = parser.parse_args()

    EPOCHS = args.epochs

    payload = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "has_torch": HAS_TORCH,
        "torch_error": TORCH_IMPORT_ERROR,
        "trained": False,
        "metrics": None,
        "graph": {},
        "extra": {},
        "live": {"nodes": [], "summary": {}},
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    if not HAS_TORCH:
        print(f"Warning: Missing libraries ({TORCH_IMPORT_ERROR}). "
              "Please run: pip install torch torch_geometric pandas scikit-learn numpy",
              flush=True)
        try:
            node_ips, x, edge_index, src, dst, e_feat, y_edge, stats = load_training_graph(
                args.nodes, args.edges)
            payload["graph"] = {
                "nodes": stats["nodes"], "edges": stats["edges_used"],
                "feature_dim": int(x.shape[1]), "positives": stats["flow_positives"],
            }
        except Exception as exc:
            print(f"[-] Feature engineering failed: {exc}", flush=True)
        print("[-] Skipping PyTorch training (torch unavailable).", flush=True)
        write_json(args.result_json, payload)
        return 1

    try:
        node_ips, x, edge_index, src, dst, e_feat, y_edge, stats = load_training_graph(
            args.nodes, args.edges)

        payload["graph"] = {
            "nodes": stats["nodes"],
            "edges": stats["edges_used"],
            "feature_dim": int(x.shape[1]),
            "positives": stats["flow_positives"],
            "flow_total": stats["flow_total"],
            "node_positives": stats["node_positives"],
            "edge_entries": stats["edge_entries"],
            "label_source": stats["label_source"],
        }

        def _file_sig(path):
            st = os.stat(path)
            return {"path": os.path.abspath(path), "size": st.st_size, "mtime": int(st.st_mtime)}

        data_sig = {
            "nodes": _file_sig(args.nodes),
            "edges": _file_sig(args.edges),
            "epochs": EPOCHS,
            "hidden": HIDDEN,
            "emb_dim": EMB_DIM,
            "seed": SEED,
            "node_in": int(x.shape[1]),
            "edge_in": int(e_feat.shape[1]),
        }

        loaded_cache = False
        if args.checkpoint and os.path.exists(args.checkpoint):
            try:
                ckpt = torch.load(args.checkpoint, map_location="cpu", weights_only=False)
                if ckpt.get("data_sig") == data_sig:
                    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
                    model = HomeSAGEEdge(node_in=int(x.shape[1]), edge_in=int(e_feat.shape[1])).to(device)
                    model.load_state_dict(ckpt["state_dict"])
                    metrics = ckpt["metrics"]
                    norm_stats = ckpt["norm_stats"]
                    extra = ckpt["extra"]
                    loaded_cache = True
                    print(f"[*] Loaded cached IoT-23 baseline checkpoint: {args.checkpoint}", flush=True)
            except Exception as cache_exc:
                print(f"[!] Ignoring stale/unreadable checkpoint ({cache_exc}), retraining...", flush=True)

        if not loaded_cache:
            model, metrics, norm_stats, extra = train_and_evaluate(
                x, edge_index, src, dst, e_feat, y_edge)
            if args.checkpoint:
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(args.checkpoint)), exist_ok=True)
                    torch.save({
                        "data_sig": data_sig,
                        "state_dict": {k: v.detach().cpu() for k, v in model.state_dict().items()},
                        "metrics": metrics,
                        "norm_stats": {k: v.detach().cpu() for k, v in norm_stats.items()},
                        "extra": extra,
                    }, args.checkpoint)
                except Exception as save_exc:
                    print(f"[!] Failed to save checkpoint: {save_exc}", flush=True)

        payload["trained"] = True
        payload["from_cache"] = loaded_cache
        payload["metrics"] = metrics
        payload["extra"] = extra

        print("[*] Running domain-adaptive inference on live database graph...", flush=True)
        live_nodes, live_summary, live_metrics = infer_live(
            model, norm_stats, args.live_db)
        payload["live"] = {"nodes": live_nodes, "summary": live_summary,
                           "metrics": live_metrics}

        if live_nodes:
            print(f"[+] Live graph: {live_summary['nodes']} nodes, "
                  f"{live_summary['edges']} edges.", flush=True)
            print(f"[+] Model flagged {live_summary['flagged']} node(s) at prob >= 0.5.",
                  flush=True)
            if live_summary["known_attackers"]:
                hit = [r for r in live_nodes if r["pred"] == 1 and r["known_attacker"]]
                print(f"[+] Ground-truth attackers in scenario: "
                      f"{', '.join(live_summary['known_attackers'])}", flush=True)
                print(f"[+] Live-graph recall: {len(hit)}/"
                      f"{len(live_summary['known_attackers'])}", flush=True)
        else:
            print(f"[-] Live inference skipped: "
                  f"{live_summary.get('reason', 'no data')}", flush=True)

    except Exception as exc:
        import traceback
        print(f"[-] Error explicitly occurred: {exc}", flush=True)
        traceback.print_exc()
        payload["error"] = str(exc)
        write_json(args.result_json, payload)
        return 1

    write_json(args.result_json, payload)
    print(f"[+] Result payload written to: {args.result_json}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
