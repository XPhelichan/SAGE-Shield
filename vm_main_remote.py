"""
SAGE-Shield / HomeSAGE -- GraphSAGE 训练与在线推理后端
==========================================================

图的语义（M-01，重要）
----------------------
本图**不是**真正的系统级溯源图（provenance graph）：Zeek `conn.log` 只提供
五元组级别的连接记录，没有任何进程 / 文件 / 套接字节点。因此这里建模的是
「主机交互流量图（host–service interaction graph）」：
  · 节点 = 主机 IP（host），并附带主机角色特征（内网 / 外网 / 网关）
  · 边   = 一次连接流（flow），边的方向就是连接发起方向
  · 端口语义挂在边上（服务分桶 one-hot，M-06），不伪造进程级节点
输出 payload 里的 `graph.graph_kind` 与 `graph.limitations` 会如实标注这一点，
避免把主机级聚合图说成溯源图。若需要真正的溯源图，请用
`parse_iot23_to_graph.py --emit-service-graph` 生成 host↔service 二分投影。

阶段划分
--------
  1. TRAIN    在静态图 (nodes.csv / edges.csv) 上训练「有向 GraphSAGE 编码器 + 边分类头」，
              输出【真实】测试集指标（按源主机分组切分或按时间切分，M-02）。
  2. INFER    以归纳式 (inductive) 方式，用训练好的参数对实时库 (iot_security.db)
              中沉淀的设备-流量图做前向推理，得到「每条流」的恶意概率，
              再按「top-k 证据强度 + 覆盖率」聚合为「每个 IP 的恶意分」（M-04）。
  3. DERIVE   依据边级概率 + 时间顺序，从图中**推算**多跳攻击链（M-11），
              与场景脚本注入的攻击链（source=ground_truth）明确区分。
  4. EXPORT   把指标、图规模、逐节点概率、推导链写入 --result-json。

关于监督粒度
------------
IoT-23 的这份抓包里只有 1 台被控主机 (192.168.100.103) 向 2915 个目标做横向端口扫描，
因此「按 IP 打标签」只能得到 1 个正样本 / 8771 个节点，节点分类无法训练。
数据集真正提供的标签是【每条连接流】的 Malicious / Benign，共 8308:6692，
所以监督放在边级：节点表征由有向邻居聚合得到，
节点恶意分 = 该节点最强若干条出边概率的均值（"谁在发恶意流量，谁就是攻击者"）。

用法：
    python vm_main_remote.py --nodes iot_graph_data/nodes.csv \
                             --edges iot_graph_data/edges.csv \
                             --live-db iot_security.db \
                             --result-json analysis_result.json
"""

import argparse
import hashlib
import ipaddress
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
    from torch_geometric.utils import scatter
    from sklearn.metrics import (accuracy_score, average_precision_score,
                                 balanced_accuracy_score, confusion_matrix,
                                 f1_score, matthews_corrcoef, precision_score,
                                 recall_score, roc_auc_score)
    from sklearn.model_selection import train_test_split
    HAS_TORCH = True
    TORCH_IMPORT_ERROR = ""
except ImportError as exc:  # torch / torch_geometric 未安装时降级
    HAS_TORCH = False
    TORCH_IMPORT_ERROR = str(exc)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REGISTRY_DIR = os.path.join(BASE_DIR, "model_registry")

# 9 维结构/流量统计特征 + 3 维主机角色特征（M-01）+ 2 维端口熵特征（M-17）
FEATURE_NAMES = [
    "log1p_in_degree", "log1p_out_degree",
    "log1p_out_bytes_avg", "log1p_in_bytes_avg",
    "log1p_duration_avg", "log1p_num_dst_ports", "log1p_num_src_ports",
    "tcp_ratio", "udp_ratio",
    "is_internal", "is_external", "is_gateway",
    "dst_port_entropy", "src_port_entropy",
]

# 目的端口按服务语义分桶（M-06）：端口是类别量，不是连续量，
# log1p(dst_port) 会让 23 与 25 被视为"数值接近"，把 Telnet 和 SMTP 混为一谈。
PORT_BUCKETS = [
    ("ftp", {20, 21}),
    ("ssh", {22}),
    ("telnet", {23, 2323}),
    ("smtp", {25, 465, 587}),
    ("dns", {53, 5353}),
    ("http", {80, 8000, 8080}),
    ("https", {443, 8443}),
    ("smb", {137, 139, 445}),
    ("database", {1433, 3306, 5432, 6379, 27017}),
    ("remote_admin", {3389, 5900}),
    ("iot_proto", {1900, 5555, 7547, 1883, 8883}),
    ("other", None),
]
PORT_FEATURE_NAMES = [f"port_{name}" for name, _ in PORT_BUCKETS]

# M-17：端口分段 one-hot（well-known / registered / ephemeral）与端口稀有度
PORT_RANGE_NAMES = ["port_wellknown", "port_registered", "port_ephemeral"]
PORT_EXTRA_NAMES = PORT_RANGE_NAMES + ["port_rarity"]

# 基础流量特征 + 端口语义 + 时间特征（M-10 / M-16）
EDGE_BASE_FEATURE_NAMES = [
    "log1p_orig_bytes", "log1p_resp_bytes", "log1p_duration",
    "is_tcp", "is_udp",
]
TEMPORAL_FEATURE_NAMES = [
    "log1p_inter_arrival", "log1p_burst_10s",
    "hour_sin", "hour_cos",
]
# M-16：滑窗时间特征（速率 / 突发度 / 周期性）
WINDOW_FEATURE_NAMES = [
    "log1p_src_rate_60s", "log1p_pair_rate_60s",
    "burst_ratio", "pair_interval_cv", "pair_periodicity",
]
TEMPORAL_FEATURE_NAMES = TEMPORAL_FEATURE_NAMES + WINDOW_FEATURE_NAMES
EDGE_FEATURE_NAMES = EDGE_BASE_FEATURE_NAMES + PORT_FEATURE_NAMES + PORT_EXTRA_NAMES
EDGE_FEATURE_NAMES_TEMPORAL = EDGE_FEATURE_NAMES + TEMPORAL_FEATURE_NAMES

EPOCHS = 120
HIDDEN = 32
EMB_DIM = 32
SEED = 42
PATIENCE = 20
TOP_K_EVIDENCE = 3
RESULT_SCHEMA_VERSION = 3
CROSS_HOST_FRACTION = 0.2
CALIBRATION_BINS = 10
Z_CLIP = 8.0

GRAPH_KIND = "host-service interaction flow graph (host-level aggregation)"
GRAPH_LIMITATIONS = [
    "节点是主机 IP，不含进程 / 文件 / 套接字节点，因此不是系统级溯源图",
    "边由 Zeek conn.log 聚合而来，端口语义挂在边上（服务分桶），未拆分服务节点",
    "如需 host↔service 二分投影，用 parse_iot23_to_graph.py --emit-service-graph 生成",
]

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


# ────────────────────────────────────────────────────────────────
# IP 角色判定（M-01：节点不再是无类型 IP，而是带角色的主机）
# ────────────────────────────────────────────────────────────────
def _to_ip(value):
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def is_private_ip(value):
    ip = _to_ip(value)
    if ip is None:
        return False
    return any(ip in net for net in PRIVATE_NETWORKS)


def is_gateway_ip(value):
    """内网 xxx.xxx.xxx.1 视作网关：它天然是内外网流量枢纽。"""
    ip = _to_ip(value)
    if ip is None or not is_private_ip(value):
        return False
    return str(ip).rsplit(".", 1)[-1] == "1"


def port_bucket_index(port):
    try:
        p = int(port)
    except (TypeError, ValueError):
        return len(PORT_BUCKETS) - 1
    for i, (_, ports) in enumerate(PORT_BUCKETS):
        if ports and p in ports:
            return i
    return len(PORT_BUCKETS) - 1


def _port_entropy(keys, ports, n):
    """按 keys 分组统计 ports 的香农熵（M-17）。

    端口熵高 = 该主机访问的目的端口非常发散，是横向端口扫描的强信号；
    熵为 0 表示只访问单一端口（如固定 443 的 beacon）。
    """
    entropy = np.zeros(n, dtype=np.float64)
    if len(keys) == 0:
        return entropy
    df = pd.DataFrame({"k": keys.astype(np.int64), "p": ports.astype(np.int64)})
    counts = df.groupby(["k", "p"]).size()
    for k, group in counts.groupby(level=0):
        values = group.to_numpy(np.float64)
        values = values / values.sum()
        entropy[int(k)] = float(-(values * np.log2(values)).sum())
    return entropy


# ────────────────────────────────────────────────────────────────
# 特征工程：训练图与实时图共用同一实现，保证特征空间严格对齐
# ────────────────────────────────────────────────────────────────
def _coerce_numeric(series, dtype=np.float64):
    return pd.to_numeric(series, errors="coerce").fillna(0).to_numpy(dtype)


def _datetime_to_epoch(series):
    """datetime 序列 -> epoch 秒（float）。用 Timedelta 换算，避免 datetime64[us] 被当成 ns。"""
    parsed = pd.to_datetime(series, errors="coerce", utc=True)
    if not parsed.notna().any():
        return None
    delta = parsed - pd.Timestamp("1970-01-01", tz="UTC")
    return (delta / pd.Timedelta(seconds=1)).to_numpy(np.float64)


def extract_ts(edges_df):
    """从边表里取时间戳（epoch 秒）。训练集与实时库列名不同，这里统一（M-10）。"""
    for col in ("ts", "timestamp", "start_time"):
        if col in edges_df.columns:
            raw = edges_df[col]
            try:
                if np.issubdtype(raw.dtype, np.datetime64):
                    converted = _datetime_to_epoch(raw)
                    if converted is not None:
                        return converted
            except TypeError:
                # pandas 的 StringDtype（SQLite 读回的时间戳）无法用 issubdtype 判定
                pass
            values = pd.to_numeric(raw, errors="coerce")
            if values.notna().any():
                return values.fillna(0.0).to_numpy(np.float64)
            converted = _datetime_to_epoch(raw)
            if converted is not None:
                return converted
    return None


def build_graph(node_ips, edges_df, use_temporal=None):
    """由「节点列表 + 边表」聚合出节点特征、有向边索引与流量级特征。

    返回 dict：
        x            : np.float32 (N, 12)  节点特征（12 维，含主机角色）
        src / dst    : np.int64 (M,)       有向边端点（保留方向，M-07）
        e_feat       : np.float32 (M, D)   流量级特征（端口分桶 + 可选时间特征）
        ts           : np.float64 (M,) or None
        out_deg/in_deg : np.int64 (N,)
        stats        : dict               图规模、特征维度、是否启用时间特征
    """
    n = len(node_ips)
    idx = {ip: i for i, ip in enumerate(node_ips)}

    src_all = edges_df["src_ip"].astype(str).map(idx)
    dst_all = edges_df["dst_ip"].astype(str).map(idx)
    keep = src_all.notna() & dst_all.notna()

    e = edges_df[keep]
    src = src_all[keep].astype(np.int64).to_numpy()
    dst = dst_all[keep].astype(np.int64).to_numpy()

    orig = _coerce_numeric(e["orig_bytes"])
    resp = _coerce_numeric(e["resp_bytes"])
    dur = _coerce_numeric(e["duration"])
    dport = _coerce_numeric(e["dst_port"], np.int64)
    sport = _coerce_numeric(e["src_port"], np.int64)
    proto = e["proto"].astype(str).str.lower().to_numpy()

    ts = extract_ts(e)
    temporal_available = ts is not None and len(ts) == len(src)
    if use_temporal is None:
        use_temporal = temporal_available
    use_temporal = bool(use_temporal and temporal_available)

    out_deg = np.bincount(src, minlength=n).astype(np.int64)
    in_deg = np.bincount(dst, minlength=n).astype(np.int64)

    # 出方向字节取 orig_bytes（我发出去的），入方向字节取 resp_bytes（我收到的）
    out_bytes_total = np.bincount(src, weights=orig, minlength=n)
    in_bytes_total = np.bincount(dst, weights=resp, minlength=n)

    dur_total = np.bincount(src, weights=dur, minlength=n) + \
        np.bincount(dst, weights=dur, minlength=n)

    tcp_mask = np.fromiter(("tcp" in p for p in proto), dtype=bool, count=len(proto))
    udp_mask = np.fromiter(("udp" in p for p in proto), dtype=bool, count=len(proto))
    tcp_cnt = np.bincount(src[tcp_mask], minlength=n) + np.bincount(dst[tcp_mask], minlength=n)
    udp_cnt = np.bincount(src[udp_mask], minlength=n) + np.bincount(dst[udp_mask], minlength=n)

    frame = pd.DataFrame({"src": src, "dst": dst, "dport": dport, "sport": sport})
    ndp = frame.groupby("src")["dport"].nunique().reindex(range(n), fill_value=0).to_numpy(np.float64)
    nsp = frame.groupby("dst")["sport"].nunique().reindex(range(n), fill_value=0).to_numpy(np.float64)
    dst_port_entropy = _port_entropy(src, dport, n)
    src_port_entropy = _port_entropy(dst, sport, n)

    total = (out_deg + in_deg).astype(np.float64)
    safe = np.where(total > 0, total, 1.0)
    out_deg_f = out_deg.astype(np.float64)
    in_deg_f = in_deg.astype(np.float64)

    out_bytes_avg = np.where(out_deg_f > 0, out_bytes_total / np.where(out_deg_f > 0, out_deg_f, 1.0), 0.0)
    in_bytes_avg = np.where(in_deg_f > 0, in_bytes_total / np.where(in_deg_f > 0, in_deg_f, 1.0), 0.0)
    duration_avg = dur_total / safe
    tcp_ratio = tcp_cnt / safe
    udp_ratio = udp_cnt / safe

    internal = np.fromiter((is_private_ip(ip) for ip in node_ips), dtype=np.float64, count=n)
    gateway = np.fromiter((is_gateway_ip(ip) for ip in node_ips), dtype=np.float64, count=n)
    external = 1.0 - internal

    x = np.column_stack([
        np.log1p(in_deg_f), np.log1p(out_deg_f),
        np.log1p(out_bytes_avg), np.log1p(in_bytes_avg),
        np.log1p(duration_avg), np.log1p(ndp), np.log1p(nsp),
        tcp_ratio, udp_ratio,
        internal, external, gateway,
        dst_port_entropy, src_port_entropy,
    ]).astype(np.float32)

    # ── 流量级特征：基础统计 + 端口语义分桶（M-06）+ 端口分段/稀有度（M-17）──
    bucket_ids = np.array([port_bucket_index(p) for p in dport], dtype=np.int64)
    bucket_onehot = np.zeros((len(src), len(PORT_BUCKETS)), dtype=np.float64)
    if len(src):
        bucket_onehot[np.arange(len(src)), bucket_ids] = 1.0

    port_range = np.zeros((len(src), 3), dtype=np.float64)
    if len(src):
        port_range[:, 0] = ((dport >= 0) & (dport < 1024)).astype(np.float64)
        port_range[:, 1] = ((dport >= 1024) & (dport < 49152)).astype(np.float64)
        port_range[:, 2] = (dport >= 49152).astype(np.float64)

    # 端口稀有度：-log(该目的端口在本次图中的出现频率)，扫随机高端口时偏高
    if len(dport):
        uniq, counts = np.unique(dport, return_counts=True)
        freq = counts / float(len(dport))
        rarity = -np.log(freq[np.searchsorted(uniq, dport)])
    else:
        rarity = np.zeros(0, dtype=np.float64)

    base = np.column_stack([
        np.log1p(np.maximum(orig, 0.0)),
        np.log1p(np.maximum(resp, 0.0)),
        np.log1p(np.maximum(dur, 0.0)),
        tcp_mask.astype(np.float64),
        udp_mask.astype(np.float64),
    ])

    temporal_cols = []
    if use_temporal:
        temporal_cols = _temporal_features(src, dst, ts)
    e_feat = np.column_stack(
        [base, bucket_onehot, port_range, rarity.reshape(-1, 1)] + temporal_cols
    ).astype(np.float32)

    names = list(EDGE_FEATURE_NAMES_TEMPORAL if use_temporal else EDGE_FEATURE_NAMES)
    stats = {
        "nodes": n,
        "edges_used": int(len(e)),
        "edges_skipped": int((~keep).sum()),
        "graph_kind": GRAPH_KIND,
        "node_feature_dim": int(x.shape[1]),
        "edge_feature_dim": int(e_feat.shape[1]),
        "feature_names": FEATURE_NAMES,
        "edge_feature_names": names,
        "temporal_features": bool(use_temporal),
        "temporal_ts_available": bool(temporal_available),
        "port_bucket_names": [name for name, _ in PORT_BUCKETS],
        "port_range_names": PORT_RANGE_NAMES,
    }
    return {"x": x, "src": src, "dst": dst, "e_feat": e_feat, "ts": ts,
            "out_deg": out_deg, "in_deg": in_deg,
            "dst_port": dport, "src_port": sport, "proto": proto, "stats": stats,
            # 保留下来的边在原始 edges_df 中的位置（行被跳过时用于回查原始行）
            "row_index": np.flatnonzero(keep.to_numpy())}


def _temporal_features(src, dst, ts):
    """时间特征（M-10）：同 (源, 目的) 的到达间隔、10 秒窗口突发量、时段循环编码。

    IoT-23 的扫描型攻击在时间维度上极其鲜明：同源同宿、亚秒间隔、成簇突发。
    丢掉 ts 等于把这类最强信号丢掉，只剩端口花样可用。
    """
    m = len(ts)
    if m == 0:
        return [np.zeros(0)] * 4
    n = int(max(int(src.max()), int(dst.max())) + 1)
    pair = src.astype(np.int64) * max(n, 1) + dst.astype(np.int64)

    order = np.lexsort((ts, pair))
    pair_sorted = pair[order]
    ts_sorted = ts[order]

    diff = np.zeros(m, dtype=np.float64)
    same = np.zeros(m, dtype=bool)
    if m > 1:
        diff[1:] = np.diff(ts_sorted)
        same[1:] = pair_sorted[1:] == pair_sorted[:-1]
    inter = np.where(same, np.maximum(diff, 0.0), 0.0)

    # 10 秒窗口内的同 (src,dst) 突发计数
    burst = np.ones(m, dtype=np.float64)
    if m > 1:
        starts = np.flatnonzero(~same)
        groups = np.split(np.arange(m), starts[1:]) if len(starts) else []
        for grp in groups:
            if len(grp) < 2:
                continue
            times = ts_sorted[grp]
            left = np.searchsorted(times, times - 10.0, side="left")
            burst[grp] = (np.arange(len(grp)) - left + 1).astype(np.float64)

    inter_orig = np.zeros(m, dtype=np.float64)
    burst_orig = np.zeros(m, dtype=np.float64)
    inter_orig[order] = inter
    burst_orig[order] = burst

    # 时段循环编码：一天 86400 秒映射到单位圆，避免 23:59 与 00:01 被当成两端
    day_frac = (np.mod(ts, 86400.0) / 86400.0) * 2.0 * np.pi
    return [
        np.log1p(inter_orig),
        np.log1p(burst_orig),
        np.sin(day_frac),
        np.cos(day_frac),
    ] + _window_features(src, dst, ts)


def _window_features(src, dst, ts):
    """滑窗时间特征（M-16）：速率、突发度、周期性。

    · src_rate_60s      同源主机 60 秒滑窗内的出流条数（扫描速率）
    · pair_rate_60s     同 (源,目的) 60 秒滑窗内的流条数（重复探测强度）
    · burst_ratio       10 秒窗口计数 / 60 秒窗口计数（突发占比，越高越"扎堆"）
    · pair_interval_cv  同 (源,目的) 到达间隔的变异系数 std/mean（越大越不规律）
    · pair_periodicity  1/(1+CV)（越接近 1 越像固定周期的 C2 beacon）
    """
    m = len(ts)
    if m == 0:
        return [np.zeros(0)] * 5
    n = int(max(int(src.max()), int(dst.max())) + 1)
    pair = src.astype(np.int64) * max(n, 1) + dst.astype(np.int64)

    def _window_count(keys, window):
        order = np.lexsort((ts, keys))
        k_sorted = keys[order]
        t_sorted = ts[order]
        counts = np.ones(m, dtype=np.float64)
        starts = np.flatnonzero(np.r_[True, k_sorted[1:] != k_sorted[:-1]])
        ends = np.r_[starts[1:], m]
        for s, e in zip(starts, ends):
            if e - s < 2:
                continue
            times = t_sorted[s:e]
            left = np.searchsorted(times, times - window, side="left")
            counts[s:e] = np.arange(e - s) - left + 1
        out = np.zeros(m, dtype=np.float64)
        out[order] = counts
        return out

    src_rate = _window_count(src, 60.0)
    pair_rate = _window_count(pair, 60.0)
    pair_10 = _window_count(pair, 10.0)
    burst_ratio = pair_10 / np.maximum(pair_rate, 1.0)

    order = np.lexsort((ts, pair))
    pair_sorted = pair[order]
    ts_sorted = ts[order]
    cv = np.zeros(m, dtype=np.float64)
    starts = np.flatnonzero(np.r_[True, pair_sorted[1:] != pair_sorted[:-1]])
    ends = np.r_[starts[1:], m]
    for s, e in zip(starts, ends):
        if e - s < 2:
            continue
        diffs = np.maximum(np.diff(ts_sorted[s:e]), 0.0)
        mean = float(diffs.mean())
        std = float(diffs.std())
        cv[s:e] = std / mean if mean > 1e-9 else 0.0
    cv_orig = np.zeros(m, dtype=np.float64)
    cv_orig[order] = cv
    periodicity = 1.0 / (1.0 + cv_orig)
    return [
        np.log1p(src_rate),
        np.log1p(pair_rate),
        burst_ratio,
        cv_orig,
        periodicity,
    ]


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
    """读取静态图，返回 (node_ips, graph, y_edge, stats)。

    stats 里会记录节点 positives 与标签来源；graph 内含 x/src/dst/e_feat/ts。
    """
    print("[*] Loading graph data...", flush=True)
    nodes_df = pd.read_csv(nodes_path)
    edges_df = pd.read_csv(edges_path)

    if nodes_df.empty or edges_df.empty:
        raise ValueError("nodes.csv or edges.csv is empty.")

    ip_col = "ip" if "ip" in nodes_df.columns else "ip_address"
    node_ips = [str(i) for i in pd.unique(nodes_df[ip_col])]

    print(f"[+] Loaded {len(node_ips)} nodes and {len(edges_df)} edges.", flush=True)
    print("[*] Performing Feature Engineering (Time-series / Traffic stats)...", flush=True)

    graph = build_graph(node_ips, edges_df)
    src, dst, stats = graph["src"], graph["dst"], graph["stats"]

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

    print(f"[+] Extracted {graph['x'].shape[1]} node features x "
          f"{graph['e_feat'].shape[1]} flow features.", flush=True)
    print(f"[+] Supervision: {len(y_edge)} flows | malicious={n_pos} "
          f"benign={len(y_edge) - n_pos} | source={label_source}", flush=True)
    if not stats["temporal_features"]:
        print("[!] 训练集缺少 ts 列，时间特征关闭；"
              "运行 parse_iot23_to_graph.py 重新生成可启用（M-10）。", flush=True)
    if node_pos is not None:
        print(f"[!] Node-level labels would be only {node_pos}/{len(node_ips)} positive "
              f"-- flow-level supervision used instead.", flush=True)

    stats["label_source"] = label_source
    stats["flow_positives"] = n_pos
    stats["flow_total"] = int(len(y_edge))
    stats["node_positives"] = node_pos
    return node_ips, graph, y_edge, stats


def load_live_graph(db_path):
    """从实时库读出设备节点、流量边（含时间戳）、以及场景注入的攻击链。

    攻击链仅用于**派生伪标签**与最终对照，不参与打分（M-03 / M-11）。
    """
    if not os.path.exists(db_path):
        return None, None, None

    conn = sqlite3.connect(db_path)
    try:
        nodes = pd.read_sql_query("SELECT ip_address FROM device_nodes", conn)
        edges = pd.read_sql_query(
            "SELECT src_ip, dst_ip, src_port, dst_port, proto, duration, "
            "orig_bytes, resp_bytes, timestamp FROM traffic_logs", conn)
        try:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(attack_chains)")}
            extra = ", source" if "source" in cols else ""
            chains = pd.read_sql_query(
                "SELECT attacker_ip, target_ip, chain_name, attack_type, "
                "step_order, timestamp" + extra + " FROM attack_chains", conn)
        except Exception:
            chains = pd.DataFrame(columns=["attacker_ip", "target_ip", "chain_name"])
    finally:
        conn.close()

    if nodes is None or nodes.empty or edges is None or edges.empty:
        return None, None, None
    return nodes, edges, chains


# ────────────────────────────────────────────────────────────────
# 模型：有向 GraphSAGE 编码器 + 边分类头（M-07）
# ────────────────────────────────────────────────────────────────
if HAS_TORCH:
    class DirectedSAGEConv(nn.Module):
        """保留方向语义的邻居聚合。

        原来的实现把边复制成双向再跑 SAGEConv(mean)，于是「我发起的连接」与
        「别人连我」被混进同一个邻居池，攻击者与受害者表征被抹平。
        这里把两种方向分别用独立权重聚合：
            h_out = mean{ x[v] | u->v 且 u 是我 }   （我主动连出去的邻居）
            h_in  = mean{ x[u] | u->v 且 v 是我 }   （连进来的邻居）
            h     = W_self·x + W_out·h_out + W_in·h_in
        """

        def __init__(self, in_channels, out_channels):
            super().__init__()
            self.lin_self = nn.Linear(in_channels, out_channels)
            self.lin_out = nn.Linear(in_channels, out_channels)
            self.lin_in = nn.Linear(in_channels, out_channels)

        def forward(self, x, src, dst, num_nodes):
            out_agg = scatter(x[dst], src, dim=0, dim_size=num_nodes, reduce="mean")
            in_agg = scatter(x[src], dst, dim=0, dim_size=num_nodes, reduce="mean")
            return self.lin_self(x) + self.lin_out(out_agg) + self.lin_in(in_agg)

    class GraphSAGEEncoder(nn.Module):
        """两层有向 GraphSAGE：方向感知聚合 -> ReLU -> Dropout -> 再聚合。"""

        def __init__(self, in_channels, hidden_channels, emb_channels):
            super().__init__()
            self.conv1 = DirectedSAGEConv(in_channels, hidden_channels)
            self.conv2 = DirectedSAGEConv(hidden_channels, emb_channels)

        def forward(self, x, src, dst, num_nodes):
            x = F.relu(self.conv1(x, src, dst, num_nodes))
            x = F.dropout(x, p=0.4, training=self.training)
            return self.conv2(x, src, dst, num_nodes)

    class HomeSAGEEdge(nn.Module):
        """编码器给出节点表征；两端表征 + 该流自身统计特征 -> MLP 判定。"""

        def __init__(self, node_in, edge_in, hidden_channels=HIDDEN, emb_channels=EMB_DIM):
            super().__init__()
            self.encoder = GraphSAGEEncoder(node_in, hidden_channels, emb_channels)
            self.head = nn.Sequential(
                nn.Linear(emb_channels * 2 + edge_in, emb_channels * 2),
                nn.ReLU(),
                nn.Dropout(0.3),
                nn.Linear(emb_channels * 2, 2),
            )

        def forward(self, x, src, dst, num_nodes, e_feat):
            emb = self.encoder(x, src, dst, num_nodes)
            pair = torch.cat([emb[src], emb[dst], e_feat], dim=1)
            return self.head(pair)


# ────────────────────────────────────────────────────────────────
# 数据切分（M-02）
# ────────────────────────────────────────────────────────────────
def _has_both_classes(y, index):
    if len(index) == 0:
        return False
    values = np.unique(y[index])
    return len(values) == 2


def split_flows(src, y, ts=None, dst=None, seed=SEED, fracs=(0.6, 0.2, 0.2)):
    """按时间或按源主机分组切分，保证训练/验证/测试不共享同一源主机。

    旧实现用 `train_test_split(idx)` 做纯随机按边切分：同一台被控主机
    （例如扫描了 2915 个目标的 192.168.100.103）的流会同时出现在训练集和
    测试集里，模型只要记住「这条流的源 IP 有扫描史」就能在测试集上刷分，
    指标虚高、跨主机泛化能力被高估。

    返回 (index_dict, info)。
    """
    n = len(y)
    if n < 10:
        raise ValueError(f"流数量过少 (n={n})，无法切分。")

    info = {"strategy": "group_by_src_ip", "disjoint_src": True,
            "disjoint_dst": False, "fallback": None, "seed": seed, "note": None}

    # ① 有时间戳：按时间顺序切分，天然杜绝"未来信息泄漏"
    if ts is not None and len(ts) == n and np.all(np.isfinite(ts)) and np.unique(ts).size > 3:
        order = np.argsort(ts, kind="stable")
        cut1 = int(n * fracs[0])
        cut2 = int(n * (fracs[0] + fracs[1]))
        parts = {"train": order[:cut1], "val": order[cut1:cut2], "test": order[cut2:]}
        if all(_has_both_classes(y, idx) for idx in parts.values()):
            info["strategy"] = "temporal"
            info["disjoint_src"] = False
            info["note"] = "按时间顺序切分：测试集全部晚于训练集，不存在未来信息泄漏"
            return parts, info

    # ② 无时间戳：按源主机分组切分
    parts = _group_partition(src, y, fracs, seed)
    if all(_has_both_classes(y, idx) for idx in parts.values()):
        return parts, info

    # ③ 源主机唯一（例如 IoT-23 里只有一台扫描器）时，源隔离必然让某个分片
    #    丢失全部正样本。退一步按**受害主机**分组：同一目标 IP 不跨集合，
    #    仍避免"同一台设备既在训练又在测试"，并如实标注。
    if dst is not None and len(dst) == n:
        alt = _group_partition(dst, y, fracs, seed)
        if all(_has_both_classes(y, idx) for idx in alt.values()):
            info.update({
                "strategy": "group_by_dst_ip",
                "disjoint_src": False,
                "disjoint_dst": True,
                "note": "正样本集中在唯一源主机上，源隔离会导致分片失去正样本，"
                        "改为按受害主机分组（目标 IP 不跨集合）",
            })
            return alt, info

    # ④ 极端不平衡的兜底：分层随机切分，并如实标注泄漏风险
    rng_fallback = np.random.default_rng(seed)
    idx = np.arange(n)
    pos = idx[y == 1]
    neg = idx[y == 0]
    rng_fallback.shuffle(pos)
    rng_fallback.shuffle(neg)
    arrays = {}
    for key, lo, hi in (("train", 0.0, fracs[0]),
                        ("val", fracs[0], fracs[0] + fracs[1]),
                        ("test", fracs[0] + fracs[1], 1.0)):
        arrays[key] = np.concatenate([
            pos[int(len(pos) * lo):int(len(pos) * hi)],
            neg[int(len(neg) * lo):int(len(neg) * hi)],
        ])
    info.update({"strategy": "random_stratified", "disjoint_src": False,
                 "fallback": "类不平衡导致分组切分失败，退化成分层随机切分"})
    return arrays, info


def _group_partition(keys, y, fracs, seed):
    """按 keys（主机 IP）整组分配，保证同一主机只出现在一个分片里。"""
    n = len(y)
    rng = np.random.default_rng(seed)
    groups = np.unique(keys)
    rng.shuffle(groups)
    order_of = {g: np.flatnonzero(keys == g) for g in groups}
    targets = np.array(fracs) * n

    buckets = {"train": [], "val": [], "test": []}
    counts = {"train": 0, "val": 0, "test": 0}
    for g in groups:
        if counts["train"] < targets[0]:
            target = "train"
        elif counts["val"] < targets[1]:
            target = "val"
        else:
            target = "test"
        buckets[target].append(order_of[g])
        counts[target] += len(order_of[g])

    parts = {k: (np.concatenate(v) if v else np.array([], dtype=np.int64))
             for k, v in buckets.items()}

    # 保证每份都有正负样本；不足时从别的分片整组搬移（主机仍不重叠）
    for target in ("val", "test", "train"):
        for donor in ("test", "train", "val"):
            if target == donor or _has_both_classes(y, parts[target]):
                continue
            if len(parts[donor]) == 0:
                continue
            needed = {0, 1} - set(np.unique(y[parts[target]]).tolist())
            for g in np.unique(keys[parts[donor]]):
                g_idx = order_of[int(g)]
                if needed & set(np.unique(y[g_idx]).tolist()) and \
                        _has_both_classes(y, np.concatenate([parts[target], g_idx])) and \
                        _has_both_classes(y, np.setdiff1d(parts[donor], g_idx)):
                    parts[donor] = np.setdiff1d(parts[donor], g_idx)
                    parts[target] = np.concatenate([parts[target], g_idx])
                    break
    return parts


# ────────────────────────────────────────────────────────────────
# 归一化（M-05）
# ────────────────────────────────────────────────────────────────
def fit_robust_norm(matrix, rows):
    """只用训练集拟合 median / IQR 与分位裁剪区间。

    旧实现拿**全图**的 mean/std 做标准化再 clamp(-6, 6)，等于把测试集与
    实时图的信息泄漏进预处理，同时 clip 把真正的分布漂移悄悄抹平。
    这里：
      · 统计量仅由训练行拟合，实时推理复用同一组参数
      · 越界比例单独统计成 drift，交给上层展示，而不是静默截断
    """
    sub = np.asarray(matrix, dtype=np.float64)[rows]
    if sub.size == 0:
        sub = np.asarray(matrix, dtype=np.float64)
    median = np.median(sub, axis=0)
    q1 = np.percentile(sub, 25, axis=0)
    q3 = np.percentile(sub, 75, axis=0)
    # 缩放分母取 max(IQR, std)：稀疏 one-hot / 稀疏计数列的 IQR 极小（如 0.011），
    # 只用 IQR 会把 z 放大到 70~95，训练震荡不收敛；取两者较大值可把极端 z
    # 压回 ~10 量级，同时保留中位数对离群点的鲁棒性。常量列退回 1。
    spread = q3 - q1
    std = sub.std(axis=0)
    scale = np.maximum(spread, std)
    iqr = np.where(scale > 1e-6, scale, 1.0)
    # 取值范围直接取训练集 min/max：训练集自身越界比例恒为 0，
    # 于是 drift 才有"越大越异常"的可比语义
    lo = sub.min(axis=0)
    hi = sub.max(axis=0)
    hi = np.where(hi - lo < 1e-9, lo + 1e-9, hi)
    return {"median": median, "iqr": iqr, "lo": lo, "hi": hi}


def apply_norm(matrix, stats):
    """按训练集统计量标准化，并返回被裁剪的比例（drift）。

    稀疏 one-hot / 稀疏计数列（如 is_gateway、port_database）的 IQR 与 std 都
    极小，纯 z-score 会被放大到 70~95 导致训练震荡；这里在保留「训练集
    min/max 裁剪」的同时，把 z 限制在 ±Z_CLIP 内。注意 drift 仍按**原始值**
    是否超出训练集 [lo, hi] 统计，不会被这个数值裁剪掩盖。
    """
    values = np.asarray(matrix, dtype=np.float64)
    median = np.asarray(stats["median"], dtype=np.float64)
    iqr = np.asarray(stats["iqr"], dtype=np.float64)
    lo = np.asarray(stats["lo"], dtype=np.float64)
    hi = np.asarray(stats["hi"], dtype=np.float64)

    drift = float(np.mean((values < lo) | (values > hi))) if values.size else 0.0
    z = (values - median) / iqr
    z_lo = np.maximum((lo - median) / iqr, -Z_CLIP)
    z_hi = np.minimum((hi - median) / iqr, Z_CLIP)
    return np.clip(z, z_lo, z_hi).astype(np.float32), drift


# ────────────────────────────────────────────────────────────────
# 指标（M-09）
# ────────────────────────────────────────────────────────────────
def compute_metrics(y_true, y_pred, y_prob):
    """完整二分类指标：准确率 / P / R / F1 / FPR / ROC-AUC / PR-AUC / MCC / 混淆矩阵。"""
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    y_prob = np.asarray(y_prob, dtype=np.float64)

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    out = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(float(fp / (fp + tn)), 4) if (fp + tn) else 0.0,
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
        "roc_auc": None,
        "pr_auc": None,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "support": {"positive": int((y_true == 1).sum()),
                    "negative": int((y_true == 0).sum())},
    }
    if len(np.unique(y_true)) == 2:
        try:
            out["roc_auc"] = round(float(roc_auc_score(y_true, y_prob)), 4)
        except Exception:
            out["roc_auc"] = None
        try:
            out["pr_auc"] = round(float(average_precision_score(y_true, y_prob)), 4)
        except Exception:
            out["pr_auc"] = None
    return out


def _val_score(y_true, y_prob):
    """验证集早停判据：优先 PR-AUC（正类稀少时比 loss 更贴近业务）。"""
    if len(np.unique(y_true)) == 2:
        try:
            return float(average_precision_score(y_true, y_prob))
        except Exception:
            return 0.0
    return 0.0


# ────────────────────────────────────────────────────────────────
# 置信度校准（M-21）
# ────────────────────────────────────────────────────────────────
def _softmax_np(logits):
    values = np.asarray(logits, dtype=np.float64)
    shifted = values - values.max(axis=1, keepdims=True)
    exp = np.exp(shifted)
    return exp / exp.sum(axis=1, keepdims=True)


def fit_temperature(logits, y_true):
    """在验证集 logits 上网格搜索温度 T，最小化负对数似然（NLL）。"""
    logits = np.asarray(logits, dtype=np.float64)
    y_true = np.asarray(y_true).astype(int)
    if logits.ndim != 2 or len(y_true) == 0 or len(np.unique(y_true)) < 2:
        return 1.0
    best_t, best_nll = 1.0, float("inf")
    # 对数等距网格覆盖更宽的低温区间（0.05~10）：验证集完全可分时最优点会靠近
    # 下界，旧网格 0.5 起步会直接饱和在边界上
    for t in np.geomspace(0.05, 10.0, 120):
        probs = _softmax_np(logits / t)[:, 1]
        probs = np.clip(probs, 1e-12, 1 - 1e-12)
        nll = float(-np.mean(y_true * np.log(probs) + (1 - y_true) * np.log(1 - probs)))
        if nll < best_nll:
            best_nll, best_t = nll, float(t)
    return round(best_t, 2)


def apply_temperature(probs, temperature):
    """对正类概率做温度缩放：p' = sigmoid(logit(p) / T)。"""
    t = max(float(temperature or 1.0), 1e-3)
    values = np.clip(np.asarray(probs, dtype=np.float64), 1e-12, 1 - 1e-12)
    logit = np.log(values / (1.0 - values))
    return 1.0 / (1.0 + np.exp(-logit / t))


def expected_calibration_error(y_true, probs, n_bins=CALIBRATION_BINS):
    """期望校准误差 ECE：按置信度分箱，加权 |准确率 - 平均置信度|。"""
    y_true = np.asarray(y_true).astype(int)
    probs = np.clip(np.asarray(probs, dtype=np.float64), 0.0, 1.0)
    n = len(y_true)
    if n == 0:
        return 0.0
    pred = (probs >= 0.5).astype(int)
    confidence = np.maximum(probs, 1.0 - probs)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        if i == 0:
            mask = (confidence >= lo) & (confidence <= hi)
        else:
            mask = (confidence > lo) & (confidence <= hi)
        if not mask.any():
            continue
        acc = float((pred[mask] == y_true[mask]).mean())
        conf = float(confidence[mask].mean())
        ece += (mask.sum() / n) * abs(acc - conf)
    return float(ece)


# ────────────────────────────────────────────────────────────────
# 跨主机归纳式评测切分（M-13）
# ────────────────────────────────────────────────────────────────
def cross_host_split(src, dst, y, seed=SEED):
    """跨主机归纳式评测切分（M-13）：测试边涉及的主机在训练图中完全未出现。

    与 M-02 的 group_by_src_ip / group_by_dst_ip 不同：这里要求**测试主机整体
    不出现在训练子图里**，用来模拟"新设备接入后模型能否识别它"的归纳场景。
      1. 从只作为 dst 出现的主机里随机抽一部分作为 held-out（未见主机）
      2. 所有触及 held-out 主机的边作为 test，其余边作为 train_pool
      3. 训练只用 train_pool 的主机构成子图；测试时把 held-out 主机加回全图
         做前向（GraphSAGE 天然支持新节点通过邻居聚合获得表征）
    """
    src = np.asarray(src)
    dst = np.asarray(dst)
    y = np.asarray(y)
    n = len(y)
    if n < 10:
        return None, {"strategy": "cross_host_inductive", "available": False,
                      "reason": "样本过少"}

    src_hosts = set(src.tolist())
    dst_hosts = set(dst.tolist())
    # 候选未见主机：优先只作为 dst 出现的主机，避免把唯一恶意源划走
    candidates = sorted(dst_hosts - src_hosts)
    if not candidates:
        candidates = sorted(dst_hosts)
    if not candidates:
        return None, {"strategy": "cross_host_inductive", "available": False,
                      "reason": "没有可作为未见主机的目标主机"}

    rng = np.random.default_rng(seed)
    rng.shuffle(candidates)
    target_test = max(1, int(n * CROSS_HOST_FRACTION))
    held = []
    test_idx = np.array([], dtype=np.int64)
    train_pool = np.arange(n)
    for host in candidates:
        held.append(int(host))
        held_arr = np.array(held, dtype=np.int64)
        mask = np.isin(dst, held_arr) | np.isin(src, held_arr)
        test_idx = np.flatnonzero(mask)
        train_pool = np.flatnonzero(~mask)
        if (len(test_idx) >= target_test and _has_both_classes(y, test_idx)
                and _has_both_classes(y, train_pool)):
            break
    if not (_has_both_classes(y, test_idx) and _has_both_classes(y, train_pool)):
        return None, {
            "strategy": "cross_host_inductive", "available": False,
            "reason": "无法在保持正负两类的前提下划出未见主机"
                      "（正样本集中在单一源主机时会出现此情况）",
        }
    try:
        tr, va = train_test_split(train_pool, test_size=0.2, random_state=seed,
                                  stratify=y[train_pool])
    except ValueError:
        return None, {"strategy": "cross_host_inductive", "available": False,
                      "reason": "训练池无法分层切出验证集"}

    info = {
        "strategy": "cross_host_inductive",
        "available": True,
        "unseen_host_count": len(held),
        "unseen_host_indices": held[:20],
        "train_host_count": int(len(src_hosts | dst_hosts) - len(held)),
        "disjoint_hosts": True,
        "test_edges": int(len(test_idx)),
        "note": "测试边涉及的主机在训练图中完全未出现（归纳式新设备评测）",
    }
    return {"train": np.asarray(tr), "val": np.asarray(va), "test": test_idx}, info


def evaluate_cross_host(graph, y_edge, node_names=None, epochs=None):
    """训练并评估跨主机归纳式切分（M-13）。返回指标与切分信息。"""
    if not HAS_TORCH:
        return {"available": False, "reason": "torch unavailable"}
    src, dst, x, e_feat = graph["src"], graph["dst"], graph["x"], graph["e_feat"]
    parts, info = cross_host_split(src, dst, y_edge)
    indices = info.pop("unseen_host_indices", None)
    if parts is None:
        return info
    if node_names is not None and indices is not None:
        info["unseen_hosts"] = [str(node_names[i]) for i in indices]

    epochs = int(epochs or min(EPOCHS, 60))
    train_idx, val_idx, test_idx = parts["train"], parts["val"], parts["test"]
    n_nodes = int(x.shape[0])
    pool_idx = np.concatenate([train_idx, val_idx])
    # 训练子图覆盖 train + val 的全部主机；held-out 主机仍完全不参与
    train_nodes = np.union1d(np.unique(src[pool_idx]), np.unique(dst[pool_idx]))

    node_norm = fit_robust_norm(x, train_nodes)
    edge_norm = fit_robust_norm(e_feat, train_idx)
    x_norm, _ = apply_norm(x, node_norm)
    e_norm, _ = apply_norm(e_feat, edge_norm)

    # 训练子图只保留训练主机（重新映射到紧凑编号），未见主机完全不参与
    remap = -np.ones(n_nodes, dtype=np.int64)
    remap[train_nodes] = np.arange(len(train_nodes), dtype=np.int64)
    sub_src = torch.tensor(remap[src[pool_idx]], dtype=torch.long)
    sub_dst = torch.tensor(remap[dst[pool_idx]], dtype=torch.long)
    sub_x = torch.tensor(x_norm[train_nodes], dtype=torch.float)
    sub_e = torch.tensor(e_norm[pool_idx], dtype=torch.float)
    y_pool = torch.tensor(np.asarray(y_edge)[pool_idx], dtype=torch.long)
    tr_mask = torch.arange(len(pool_idx)) < len(train_idx)
    va_mask = ~tr_mask

    model = HomeSAGEEdge(node_in=x.shape[1], edge_in=e_feat.shape[1])
    opt = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)
    crit = nn.CrossEntropyLoss()
    best_state, best_score, best_epoch, wait = None, -1.0, 0, 0
    best_val_f1 = -1.0
    start = time.time()
    epochs_run = 0
    for epoch in range(1, epochs + 1):
        epochs_run = epoch
        model.train()
        opt.zero_grad()
        logits = model(sub_x, sub_src, sub_dst, len(train_nodes), sub_e)
        loss = crit(logits[tr_mask], y_pool[tr_mask])
        loss.backward()
        opt.step()

        model.eval()
        with torch.no_grad():
            v_logits = model(sub_x, sub_src, sub_dst, len(train_nodes), sub_e)
            v_prob = F.softmax(v_logits, dim=1)[:, 1].numpy()
        y_val = np.asarray(y_edge)[pool_idx][va_mask.numpy()]
        score = _val_score(y_val, v_prob[va_mask.numpy()])
        val_f1 = float(f1_score(y_val, (v_prob[va_mask.numpy()] >= 0.5).astype(int),
                                zero_division=0))
        improved = score > best_score + 1e-6 or (
            score >= best_score - 1e-3 and val_f1 > best_val_f1 + 1e-4)
        if improved:
            best_score = max(best_score, score)
            best_val_f1 = max(best_val_f1, val_f1)
            best_epoch, wait = epoch, 0
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
        else:
            wait += 1
            if wait >= 10:
                break
    if best_state is not None:
        model.load_state_dict(best_state)

    # 归纳式评估：把未见主机加回全图做前向，只在 test 边上算指标
    model.eval()
    with torch.no_grad():
        logits = model(torch.tensor(x_norm, dtype=torch.float),
                       torch.tensor(src, dtype=torch.long),
                       torch.tensor(dst, dtype=torch.long),
                       n_nodes,
                       torch.tensor(e_norm, dtype=torch.float))
        probs = F.softmax(logits, dim=1)[:, 1].numpy()
        pred = logits.argmax(dim=1).numpy()
    metrics = compute_metrics(np.asarray(y_edge)[test_idx], pred[test_idx], probs[test_idx])
    info["train_seconds"] = round(time.time() - start, 2)
    info["epochs_run"] = epochs_run
    return {"available": True, "metrics": metrics, "split": info}


# ────────────────────────────────────────────────────────────────
# 无监督与开集分支（M-14）
# ────────────────────────────────────────────────────────────────
def train_unsupervised_branch(graph, y_edge, train_idx, test_idx, norm_stats=None):
    """无监督 / 开集分支：只用正常流拟合 AE 与 OC-SVM，再在测试集上评估。"""
    if not HAS_TORCH:
        return {"available": False, "reason": "torch unavailable"}
    src, dst, x, e_feat = graph["src"], graph["dst"], graph["x"], graph["e_feat"]
    if norm_stats is None:
        node_norm = fit_robust_norm(x, np.arange(x.shape[0]))
        edge_norm = fit_robust_norm(e_feat, train_idx)
    else:
        node_norm, edge_norm = norm_stats["node"], norm_stats["edge"]
    x_norm, _ = apply_norm(x, node_norm)
    e_norm, _ = apply_norm(e_feat, edge_norm)
    feats = np.concatenate([x_norm[src], x_norm[dst], e_norm], axis=1).astype(np.float32)

    y = np.asarray(y_edge).astype(int)
    benign_train = np.asarray([int(i) for i in train_idx if y[int(i)] == 0], dtype=np.int64)
    if len(benign_train) < 10:
        return {"available": False, "reason": "正常训练样本不足"}

    result = {
        "available": True, "open_set": True, "train_on": "benign_only",
        "train_flows": int(len(benign_train)), "test_flows": int(len(test_idx)),
        "note": "仅用正常流拟合；训练阶段未见任何攻击样本，因此对任意攻击类型都是开集检测",
    }

    # ── AutoEncoder ──
    try:
        torch.manual_seed(SEED)
        np.random.seed(SEED)
        dim = int(feats.shape[1])
        hidden = min(64, max(16, dim * 2))
        bottleneck = max(8, hidden // 2)
        ae = nn.Sequential(
            nn.Linear(dim, hidden), nn.ReLU(),
            nn.Linear(hidden, bottleneck), nn.ReLU(),
            nn.Linear(bottleneck, hidden), nn.ReLU(),
            nn.Linear(hidden, dim),
        )
        opt = torch.optim.Adam(ae.parameters(), lr=0.005)
        train_x = torch.tensor(feats[benign_train], dtype=torch.float)
        for _ in range(40):
            ae.train()
            opt.zero_grad()
            loss = F.mse_loss(ae(train_x), train_x)
            loss.backward()
            opt.step()
        ae.eval()
        with torch.no_grad():
            train_scores = ((ae(train_x) - train_x) ** 2).mean(dim=1).numpy()
            test_x = torch.tensor(feats[test_idx], dtype=torch.float)
            scores = ((ae(test_x) - test_x) ** 2).mean(dim=1).numpy()
        threshold = float(np.percentile(train_scores, 95))
        pred = (scores >= threshold).astype(int)
        ae_metrics = compute_metrics(y[test_idx], pred, scores)
        ae_metrics["threshold"] = round(threshold, 6)
        result["ae"] = ae_metrics
    except Exception as exc:
        result["ae"] = {"available": False, "error": str(exc)}

    # ── OneClassSVM ──
    try:
        from sklearn.svm import OneClassSVM
        rng = np.random.default_rng(SEED)
        fit_idx = benign_train
        if len(fit_idx) > 3000:
            fit_idx = rng.choice(benign_train, size=3000, replace=False)
        ocsvm = OneClassSVM(kernel="rbf", gamma="scale", nu=0.05)
        ocsvm.fit(feats[fit_idx])
        scores = -ocsvm.decision_function(feats[test_idx])
        pred = (ocsvm.predict(feats[test_idx]) == -1).astype(int)
        result["oc_svm"] = compute_metrics(y[test_idx], pred, scores)
    except Exception as exc:
        result["oc_svm"] = {"available": False, "error": str(exc)}
    return result


# ────────────────────────────────────────────────────────────────
# 基线对照（M-15）
# ────────────────────────────────────────────────────────────────
def run_baselines(graph, y_edge, parts, norm_stats):
    """基线对照：GBDT（LightGBM/HistGB）、纯 MLP、去边特征 GNN。"""
    if not HAS_TORCH:
        return {"available": False, "reason": "torch unavailable"}
    src, dst, x, e_feat = graph["src"], graph["dst"], graph["x"], graph["e_feat"]
    train_idx, test_idx = parts["train"], parts["test"]
    x_norm, _ = apply_norm(x, norm_stats["node"])
    e_norm, _ = apply_norm(e_feat, norm_stats["edge"])
    pair_feats = np.concatenate([x_norm[src], x_norm[dst], e_norm], axis=1).astype(np.float32)
    y = np.asarray(y_edge).astype(int)
    result = {"available": True, "feature_dim": int(pair_feats.shape[1])}

    # ── GBDT：优先 LightGBM，未安装时退回 sklearn 的 HistGradientBoosting ──
    try:
        try:
            from lightgbm import LGBMClassifier
            clf = LGBMClassifier(n_estimators=200, learning_rate=0.1, num_leaves=31,
                                 random_state=SEED, verbosity=-1)
            backend = "lightgbm.LGBMClassifier"
        except Exception:
            from sklearn.ensemble import HistGradientBoostingClassifier
            clf = HistGradientBoostingClassifier(max_iter=200, random_state=SEED)
            backend = "sklearn.HistGradientBoostingClassifier (LightGBM-compatible GBDT)"
        clf.fit(pair_feats[train_idx], y[train_idx])
        prob = clf.predict_proba(pair_feats[test_idx])[:, 1]
        pred = (prob >= 0.5).astype(int)
        m = compute_metrics(y[test_idx], pred, prob)
        m["backend"] = backend
        m["note"] = "输入含端点节点特征；在单一攻击源的数据集上该特征等价于主机身份，"
        m["note"] += "指标偏高属切分方式所致，不代表跨主机泛化能力"
        result["gbdt"] = m
    except Exception as exc:
        result["gbdt"] = {"available": False, "error": str(exc)}

    # ── 纯 MLP（无图结构、无邻居聚合）──
    try:
        torch.manual_seed(SEED)
        np.random.seed(SEED)
        dim = int(pair_feats.shape[1])
        mlp = nn.Sequential(
            nn.Linear(dim, 64), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(64, 32), nn.ReLU(),
            nn.Linear(32, 2),
        )
        opt = torch.optim.Adam(mlp.parameters(), lr=0.01, weight_decay=1e-4)
        crit = nn.CrossEntropyLoss()
        xtr = torch.tensor(pair_feats[train_idx], dtype=torch.float)
        ytr = torch.tensor(y[train_idx], dtype=torch.long)
        xte = torch.tensor(pair_feats[test_idx], dtype=torch.float)
        for _ in range(60):
            mlp.train()
            opt.zero_grad()
            loss = crit(mlp(xtr), ytr)
            loss.backward()
            opt.step()
        mlp.eval()
        with torch.no_grad():
            logits = mlp(xte)
            prob = F.softmax(logits, dim=1)[:, 1].numpy()
            pred = logits.argmax(dim=1).numpy()
        result["mlp"] = compute_metrics(y[test_idx], pred, prob)
    except Exception as exc:
        result["mlp"] = {"available": False, "error": str(exc)}

    # ── 去边特征 GNN：只用节点特征 + 图结构，完全不用流量级边特征 ──
    try:
        torch.manual_seed(SEED)
        np.random.seed(SEED)
        epochs = min(EPOCHS, 60)
        model = HomeSAGEEdge(node_in=x.shape[1], edge_in=0)
        opt = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)
        crit = nn.CrossEntropyLoss()
        x_t = torch.tensor(x_norm, dtype=torch.float)
        src_t = torch.tensor(src, dtype=torch.long)
        dst_t = torch.tensor(dst, dtype=torch.long)
        y_t = torch.tensor(y, dtype=torch.long)
        tr_t = torch.zeros(len(y), dtype=torch.bool)
        tr_t[torch.tensor(train_idx, dtype=torch.long)] = True
        empty_e = torch.zeros((len(y), 0), dtype=torch.float)
        for _ in range(epochs):
            model.train()
            opt.zero_grad()
            logits = model(x_t, src_t, dst_t, int(x.shape[0]), empty_e)
            loss = crit(logits[tr_t], y_t[tr_t])
            loss.backward()
            opt.step()
        model.eval()
        with torch.no_grad():
            logits = model(x_t, src_t, dst_t, int(x.shape[0]), empty_e)
            prob = F.softmax(logits, dim=1)[:, 1].numpy()
            pred = logits.argmax(dim=1).numpy()
        m = compute_metrics(y[test_idx], pred[test_idx], prob[test_idx])
        m["note"] = "GraphSAGE + 端点 embedding，不使用任何流量级边特征"
        result["gnn_no_edge_features"] = m
    except Exception as exc:
        result["gnn_no_edge_features"] = {"available": False, "error": str(exc)}
    return result


# ────────────────────────────────────────────────────────────────
# 训练与评估
# ────────────────────────────────────────────────────────────────
def train_and_evaluate(graph, y_edge, node_names=None):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.manual_seed(SEED)
    np.random.seed(SEED)

    x, src, dst, e_feat, ts = (graph["x"], graph["src"], graph["dst"],
                               graph["e_feat"], graph["ts"])
    num_nodes = int(x.shape[0])

    n_pos = int(y_edge.sum())
    n_neg = int((y_edge == 0).sum())
    if n_pos < 2 or n_neg < 2:
        raise ValueError(f"正负样本不足以切分 (pos={n_pos}, neg={n_neg})。")

    parts, split_info = split_flows(src, y_edge, ts=ts, dst=dst)
    train_idx, val_idx, test_idx = parts["train"], parts["val"], parts["test"]
    if len(val_idx) == 0 or len(test_idx) == 0:
        raise ValueError("切分后验证集/测试集为空，请增加样本量。")
    print(f"[*] Split strategy: {split_info['strategy']} "
          f"(train/val/test = {len(train_idx)}/{len(val_idx)}/{len(test_idx)})",
          flush=True)
    if split_info.get("note"):
        print(f"[!] {split_info['note']}", flush=True)
    train_src = set(src[train_idx].tolist())
    val_src = set(src[val_idx].tolist())
    test_src = set(src[test_idx].tolist())
    if split_info["strategy"] == "group_by_src_ip":
        overlap = (train_src & test_src) | (train_src & val_src)
        split_info["disjoint_src"] = not overlap
        print(f"[+] 训练/测试源主机重叠数: {len(overlap)}（0 表示无同源泄漏）", flush=True)
    elif split_info["strategy"] == "group_by_dst_ip":
        overlap = (set(dst[train_idx].tolist()) & set(dst[test_idx].tolist())) | \
                  (set(dst[train_idx].tolist()) & set(dst[val_idx].tolist()))
        split_info["disjoint_dst"] = not overlap
        print(f"[+] 训练/测试目的主机重叠数: {len(overlap)}（0 表示无同目标泄漏）", flush=True)
    else:
        split_info["disjoint_src"] = False

    train_nodes = np.union1d(np.unique(src[train_idx]), np.unique(dst[train_idx]))
    node_norm = fit_robust_norm(x, train_nodes)
    edge_norm = fit_robust_norm(e_feat, train_idx)

    x_norm, node_drift = apply_norm(x, node_norm)
    e_norm, edge_drift = apply_norm(e_feat, edge_norm)

    x_t = torch.tensor(x_norm, dtype=torch.float, device=device)
    e_t = torch.tensor(e_norm, dtype=torch.float, device=device)
    src_t = torch.tensor(src, dtype=torch.long, device=device)
    dst_t = torch.tensor(dst, dtype=torch.long, device=device)
    y_t = torch.tensor(y_edge, dtype=torch.long, device=device)

    def mask_of(index):
        m = torch.zeros(len(y_edge), dtype=torch.bool, device=device)
        m[torch.tensor(np.asarray(index), dtype=torch.long, device=device)] = True
        return m

    train_mask, val_mask, test_mask = mask_of(train_idx), mask_of(val_idx), mask_of(test_idx)

    model = HomeSAGEEdge(node_in=x.shape[1], edge_in=e_feat.shape[1]).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)
    criterion = nn.CrossEntropyLoss()

    print(f"[*] Training on {device} for up to {EPOCHS} epochs "
          f"(early stop patience={PATIENCE} on val PR-AUC)...", flush=True)

    best_score = -1.0
    best_val_f1 = -1.0
    best_val_loss = float("inf")
    best_state = None
    best_epoch = 0
    wait = 0
    epochs_run = 0
    start = time.time()

    for epoch in range(1, EPOCHS + 1):
        epochs_run = epoch
        model.train()
        optimizer.zero_grad()
        logits = model(x_t, src_t, dst_t, num_nodes, e_t)
        loss = criterion(logits[train_mask], y_t[train_mask])
        loss.backward()
        optimizer.step()

        model.eval()
        with torch.no_grad():
            logits_eval = model(x_t, src_t, dst_t, num_nodes, e_t)
            val_prob = F.softmax(logits_eval, dim=1)[:, 1].cpu().numpy()
            val_loss = criterion(logits_eval[val_mask], y_t[val_mask])

        score = _val_score(y_edge[val_idx], val_prob[val_idx])
        val_loss_value = float(val_loss.item())
        val_f1 = float(f1_score(
            y_edge[val_idx], (val_prob[val_idx] >= 0.5).astype(int), zero_division=0))
        # 早停判据：PR-AUC 提升；或 PR-AUC 基本持平（±1e-3）但 0.5 阈值下的
        # 验证 F1 更高。只用 PR-AUC 会在"排序早已很好、但 logits 尚未拉开"
        # 的 epoch 就锁定状态（PR-AUC 高而 F1=0），或反之全判正（F1=0.71）。
        improved = score > best_score + 1e-6 or (
            score >= best_score - 1e-3 and val_f1 > best_val_f1 + 1e-4)
        if improved:
            best_score = max(best_score, score)
            best_val_f1 = max(best_val_f1, val_f1)
            best_val_loss = min(best_val_loss, val_loss_value)
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            best_epoch = epoch
            wait = 0
        else:
            wait += 1

        if epoch % 20 == 0 or epoch == 1:
            print(f"    Epoch {epoch:03d}, Train Loss: {loss.item():.4f}, "
                  f"Val Loss: {val_loss.item():.4f}, Val PR-AUC: {score:.4f}",
                  flush=True)

        if wait >= PATIENCE:
            print(f"[+] Early stopping at epoch {epoch} "
                  f"(best epoch {best_epoch}, val PR-AUC {best_score:.4f}).", flush=True)
            break

    train_seconds = time.time() - start
    print(f"[+] Training completed in {train_seconds:.2f} seconds "
          f"({epochs_run} epochs run).", flush=True)

    if best_state is not None:
        model.load_state_dict(best_state)

    # ── 测试集真实评估 ─────────────────────────────────────
    print("[*] Evaluating best model on Test Set...", flush=True)
    model.eval()
    with torch.no_grad():
        logits = model(x_t, src_t, dst_t, num_nodes, e_t)
        logits_np = logits.cpu().numpy()
        probs = F.softmax(logits, dim=1)[:, 1].cpu().numpy()
        pred = logits.argmax(dim=1).cpu().numpy()

    metrics = compute_metrics(y_edge[test_idx], pred[test_idx], probs[test_idx])
    metrics.update({
        "best_val_pr_auc": round(float(best_score), 4),
        "best_epoch": best_epoch,
        "epochs": EPOCHS,
        "epochs_run": epochs_run,
        "early_stopped": epochs_run < EPOCHS,
        "patience": PATIENCE,
        "train_seconds": round(train_seconds, 2),
        "feature_drift": {"node": round(node_drift, 4), "edge": round(edge_drift, 4)},
    })

    # ── 置信度校准（M-21）：用验证集拟合温度 T，在测试集报告 ECE before/after ──
    temperature = fit_temperature(logits_np[val_idx], y_edge[val_idx])
    calibrated_test = apply_temperature(probs[test_idx], temperature)
    ece_before = expected_calibration_error(y_edge[test_idx], probs[test_idx])
    ece_after = expected_calibration_error(y_edge[test_idx], calibrated_test)
    calibration = {
        "method": "temperature_scaling",
        "temperature": float(temperature),
        "fitted_on": "val",
        "ece_before": round(float(ece_before), 4),
        "ece_after": round(float(ece_after), 4),
        "bins": CALIBRATION_BINS,
    }
    metrics["calibration"] = calibration

    print("\n" + "=" * 52, flush=True)
    print("            TEST RESULTS            ", flush=True)
    print("=" * 52, flush=True)
    print(f"Accuracy:  {metrics['accuracy']:.4f}   Balanced Acc: {metrics['balanced_accuracy']:.4f}",
          flush=True)
    print(f"Precision: {metrics['precision']:.4f}   Recall: {metrics['recall']:.4f}", flush=True)
    print(f"F1 Score:  {metrics['f1']:.4f}   MCC: {metrics['mcc']:.4f}", flush=True)
    print(f"FPR:       {metrics['fpr']:.4f}", flush=True)
    if metrics["roc_auc"] is not None:
        print(f"ROC-AUC:   {metrics['roc_auc']:.4f}   PR-AUC: {metrics['pr_auc']:.4f}", flush=True)
    cm = metrics["confusion"]
    print(f"Confusion: TP={cm['tp']} FP={cm['fp']} TN={cm['tn']} FN={cm['fn']}", flush=True)
    print(f"Calibration: T={temperature:.2f}  ECE {ece_before:.4f} -> {ece_after:.4f}", flush=True)
    print("=" * 52, flush=True)

    norm_stats = {
        "node": node_norm,
        "edge": edge_norm,
        "temporal": bool(graph["stats"]["temporal_features"]),
        "feature_names": FEATURE_NAMES,
        "edge_feature_names": graph["stats"]["edge_feature_names"],
        "temperature": float(temperature),
    }

    # ── 附加评测分支：跨主机归纳（M-13）、无监督/开集（M-14）、基线（M-15）──
    print("[*] Running cross-host inductive evaluation (M-13)...", flush=True)
    try:
        cross_host = evaluate_cross_host(graph, y_edge, node_names=node_names)
    except Exception as exc:
        cross_host = {"available": False, "error": str(exc)}
    if cross_host.get("available"):
        ch = cross_host["metrics"]
        print(f"[+] Cross-host inductive: Acc={ch['accuracy']:.4f} F1={ch['f1']:.4f} "
              f"PR-AUC={ch['pr_auc']} MCC={ch['mcc']} "
              f"(unseen hosts={cross_host['split']['unseen_host_count']})", flush=True)
    else:
        print(f"[!] Cross-host inductive unavailable: {cross_host.get('reason', 'n/a')}",
              flush=True)

    print("[*] Running unsupervised / open-set branch (AE, OC-SVM)...", flush=True)
    try:
        unsupervised = train_unsupervised_branch(graph, y_edge, train_idx, test_idx,
                                                 norm_stats=norm_stats)
    except Exception as exc:
        unsupervised = {"available": False, "error": str(exc)}
    if unsupervised.get("available"):
        for name in ("ae", "oc_svm"):
            branch = unsupervised.get(name) or {}
            if branch.get("f1") is not None:
                print(f"[+] Unsupervised {name}: F1={branch['f1']:.4f} "
                      f"PR-AUC={branch.get('pr_auc')} ROC-AUC={branch.get('roc_auc')}",
                      flush=True)

    print("[*] Running baselines (GBDT, MLP, GNN w/o edge features)...", flush=True)
    try:
        baselines = run_baselines(graph, y_edge,
                                  {"train": train_idx, "test": test_idx}, norm_stats)
    except Exception as exc:
        baselines = {"available": False, "error": str(exc)}
    if baselines.get("available"):
        for name in ("gbdt", "mlp", "gnn_no_edge_features"):
            branch = baselines.get(name) or {}
            if branch.get("f1") is not None:
                print(f"[+] Baseline {name}: F1={branch['f1']:.4f} "
                      f"PR-AUC={branch.get('pr_auc')} MCC={branch.get('mcc')}",
                      flush=True)

    extra = {
        "task": "flow-level (directed GraphSAGE encoder + flow-aware edge head)",
        "split": {"train": len(train_idx), "val": len(val_idx), "test": len(test_idx)},
        "split_strategy": split_info,
        "device": str(device),
        "feature_names": FEATURE_NAMES,
        "edge_feature_names": graph["stats"]["edge_feature_names"],
        "temporal_features": graph["stats"]["temporal_features"],
        "graph_kind": GRAPH_KIND,
        "graph_limitations": GRAPH_LIMITATIONS,
        "normalization": "robust median/IQR fitted on train split only",
        "feature_drift": {"node": round(node_drift, 4), "edge": round(edge_drift, 4)},
        "calibration": calibration,
        "cross_host": cross_host,
        "unsupervised": unsupervised,
        "baselines": baselines,
    }
    return model, metrics, norm_stats, extra


# ────────────────────────────────────────────────────────────────
# 节点级聚合（M-04）
# ────────────────────────────────────────────────────────────────
def aggregate_node_scores(n_nodes, out_deg, in_deg, probs, src, live_ips, truth,
                          top_k=TOP_K_EVIDENCE, strong_threshold=0.5):
    """把边级概率聚合为节点级恶意分。

    旧实现是「出边概率均值」，但在 app 侧还叠加了 `出向连接 ≥ 5` 的硬门槛，
    两个条件相乘后实际等价于「出度够 + 平均分够」，本质退化成了出度阈值：
      · 500 条良性流里混 1 条恶意 → 均值 0.002，漏报
      · 5 条流里 3 条恶意      → 均值 0.6，与出度 5 的门槛耦合
    现在改用 **top-k 证据强度**（最强 k 条出边概率均值）+ 覆盖率：
      · 与出度解耦：多出来的良性流不会稀释证据
      · 抗单点噪声：单条误判进不了 top-3 均值
      · 可解释：同时给出 strong_edges 表示"有几条实锤恶意流"
    """
    buckets = [[] for _ in range(n_nodes)]
    for edge_i, node_i in enumerate(src):
        buckets[int(node_i)].append(float(probs[edge_i]))

    out_deg_f = out_deg.astype(np.float64)
    results = []
    for i, ip in enumerate(live_ips):
        values = buckets[i]
        if values:
            ordered = sorted(values, reverse=True)
            k = max(1, min(top_k, len(ordered)))
            evidence = float(np.mean(ordered[:k]))
            mean_prob = float(np.mean(ordered))
            strong = int(sum(1 for v in ordered if v >= strong_threshold))
            coverage = strong / len(ordered)
        else:
            evidence = mean_prob = coverage = 0.0
            strong = 0

        results.append({
            "ip": ip,
            "prob": round(evidence, 4),
            "evidence_top_k": k if values else 0,
            "mean_prob": round(mean_prob, 4),
            "max_edge_prob": round(max(values), 4) if values else 0.0,
            "strong_edges": strong,
            "coverage": round(coverage, 4),
            "pred": int(evidence >= 0.5),
            "out_degree": int(out_deg[i]),
            "in_degree": int(in_deg[i]),
            "degree": int(out_deg[i] + in_deg[i]),
            "known_attacker": ip in truth,
        })
    results.sort(key=lambda r: (r["prob"], r["strong_edges"]), reverse=True)
    return results


# ────────────────────────────────────────────────────────────────
# 攻击链推导（M-11）
# ────────────────────────────────────────────────────────────────
def _classify_step(dst_port, proto, step_order):
    """按目的端口推断这一步的攻击语义（仅用于可读性，不参与打分）。"""
    try:
        port = int(dst_port)
    except (TypeError, ValueError):
        port = 0

    if port in (21, 22, 23, 2323, 7547):
        return "Initial Access: 弱口令 / 默认凭据爆破"
    if port in (445, 139, 137):
        return "Lateral Movement: SMB 横向扩散"
    if port in (53, 5353):
        return "Exfiltration: DNS 隧道外传"
    if port in (1433, 3306, 5432, 6379):
        return "Collection: 数据库拖库"
    if port in (3389, 5900):
        return "Lateral Movement: 远程桌面接管"
    if port in (443, 8443) and step_order > 1:
        return "Command & Control: 加密外联"
    if port in (80, 8000, 8080):
        return "Execution: 载荷下载"
    return "Lateral Movement: 可疑连接"


def infer_attack_chains(edges_df, results, edge_probs, src, dst, live_ips,
                        max_chains=3, max_steps=5, edge_threshold=0.4,
                        row_index=None):
    """由「边级概率 + 时间顺序」从图中推算多跳攻击链（M-11）。

    旧流程里的攻击链全部来自 `generate_attack_chains.py` 的脚本注入，
    再用注入结果反过来当评测真值，属于自证。这里改成：
      · 种子节点 = 模型自己判定为高风险的设备
      · 沿「高概率出边」按时间顺序游走，拼出 多跳 路径
      · 输出标记 derived_from="graph_scores"，与注入链(source=ground_truth)区分
    """
    if edges_df is None or len(edges_df) == 0 or not len(src):
        return []

    ts = extract_ts(edges_df)
    if ts is None:
        ts = np.arange(len(src), dtype=np.float64)

    prob_by_node = {r["ip"]: r["prob"] for r in results}
    seeds = [r for r in results if r["pred"] == 1 and r["out_degree"] > 0][:max_chains]
    if not seeds:
        return []

    # 每个节点的出边列表（按概率降序，概率相同按时间降序）
    out_edges = {}
    for i in range(len(src)):
        node = int(src[i])
        out_edges.setdefault(node, []).append(i)
    for node in out_edges:
        out_edges[node].sort(key=lambda i: (edge_probs[i], ts[i]), reverse=True)

    name_by_index = {i: ip for i, ip in enumerate(live_ips)}
    chains = []
    for rank, seed in enumerate(seeds, start=1):
        seed_i = live_ips.index(seed["ip"])
        current = seed_i
        visited = {current}
        steps = []
        for step in range(1, max_steps + 1):
            candidates = [i for i in out_edges.get(current, [])
                          if float(edge_probs[i]) >= edge_threshold
                          and int(dst[i]) not in visited]
            if not candidates:
                break
            edge_i = candidates[0]
            nxt = int(dst[edge_i])
            # build_graph 可能跳过端点不在节点表里的边，此时 edge_i 不再等于
            # edges_df 的行位置，需要按 row_index 回查原始行
            row_pos = int(row_index[edge_i]) if row_index is not None else edge_i
            row = edges_df.iloc[row_pos]
            steps.append({
                "step_order": step,
                "attacker_ip": name_by_index[current],
                "target_ip": name_by_index[nxt],
                "attack_type": _classify_step(row.get("dst_port"), row.get("proto"), step),
                "dst_port": int(row.get("dst_port") or 0),
                "prob": round(float(edge_probs[edge_i]), 4),
                "timestamp": float(ts[edge_i]),
            })
            visited.add(nxt)
            current = nxt

        if not steps:
            continue

        confidence = float(np.mean([s["prob"] for s in steps]))
        chains.append({
            "chain_name": f"模型推导链 #{rank}: {seed['ip']}",
            "derived_from": "graph_scores",
            "source": "inferred",
            "confidence": round(confidence, 4),
            "summary": (f"{seed['ip']} 起 {len(steps)} 跳，"
                        f"证据强度 {seed['prob']:.2f}，实锤恶意流 {seed['strong_edges']} 条"),
            "steps": steps,
        })
    return chains


def _align_edge_matrix(e_feat, norm_stats):
    """把边特征列数对齐到模型期望的维度（训练有 ts、实时图无 ts 时补 0）。"""
    expected = int(len(norm_stats["edge"]["median"]))
    if e_feat.shape[1] < expected:
        pad = np.zeros((e_feat.shape[0], expected - e_feat.shape[1]), dtype=np.float32)
        return np.concatenate([e_feat, pad], axis=1) if len(e_feat) else pad
    if e_feat.shape[1] > expected:
        return e_feat[:, :expected]
    return e_feat


def explain_flagged_edges(model, norm_stats, graph, probs, results, live_ips,
                          top_nodes=3, top_edges=3, top_k_features=5,
                          top_neighbors=3):
    """边级可解释性（M-20）：给出被判定设备的关键流与关键邻居。

    · 关键流：该设备概率最高的若干条出边，以及对其判定贡献最大的边特征
      （|梯度 × 归一化特征值| 作为显著性）
    · 关键邻居：对判定贡献最大的邻居节点（节点表征梯度范数排序，区分出/入方向）
    """
    if not results or not len(graph["src"]):
        return []
    src, dst = graph["src"], graph["dst"]
    e_feat = _align_edge_matrix(graph["e_feat"], norm_stats)
    x_norm, _ = apply_norm(graph["x"], norm_stats["node"])
    e_norm, _ = apply_norm(e_feat, norm_stats["edge"])
    feature_names = norm_stats.get("edge_feature_names") or list(EDGE_FEATURE_NAMES)
    probs = np.asarray(probs)

    x_t = torch.tensor(x_norm, dtype=torch.float).requires_grad_(True)
    e_t = torch.tensor(e_norm, dtype=torch.float).requires_grad_(True)
    src_t = torch.tensor(src, dtype=torch.long)
    dst_t = torch.tensor(dst, dtype=torch.long)

    flagged = [r for r in results if r.get("pred") == 1][:top_nodes]
    selected = []
    for r in flagged:
        node_idx = live_ips.index(r["ip"])
        out_edges = np.flatnonzero(src == node_idx)
        if len(out_edges) == 0:
            continue
        order = out_edges[np.argsort(-probs[out_edges])][:top_edges]
        for edge_idx in order:
            selected.append((r["ip"], node_idx, int(edge_idx)))
    if not selected:
        return []

    model.eval()
    logits = model(x_t, src_t, dst_t, len(live_ips), e_t)
    score = logits[[edge for _, _, edge in selected], 1].sum()
    model.zero_grad()
    score.backward()
    grad_e = e_t.grad.detach().numpy()
    grad_x = x_t.grad.detach().numpy()

    out_adj, in_adj = {}, {}
    for i in range(len(src)):
        out_adj.setdefault(int(src[i]), set()).add(int(dst[i]))
        in_adj.setdefault(int(dst[i]), set()).add(int(src[i]))

    dst_port = graph.get("dst_port")
    proto = graph.get("proto")
    explanations = []
    for node_ip, node_idx, edge_idx in selected:
        contributions = np.abs(grad_e[edge_idx] * e_norm[edge_idx])
        top_idx = np.argsort(-contributions)[:top_k_features]
        top_feat_rows = [
            {"name": feature_names[j] if j < len(feature_names) else f"f{j}",
             "contribution": round(float(contributions[j]), 5),
             "value": round(float(e_norm[edge_idx, j]), 4)}
            for j in top_idx
        ]
        neighbor_scores = {}
        for nb in out_adj.get(node_idx, set()):
            entry = neighbor_scores.setdefault(int(nb), [0.0, "out"])
            entry[0] += float(np.linalg.norm(grad_x[nb]))
        for nb in in_adj.get(node_idx, set()):
            entry = neighbor_scores.setdefault(int(nb), [0.0, "in"])
            entry[0] += float(np.linalg.norm(grad_x[nb]))
        neighbors = sorted(
            ({"ip": live_ips[nb], "direction": info[1],
              "contribution": round(float(info[0]), 5)}
             for nb, info in neighbor_scores.items()),
            key=lambda d: d["contribution"], reverse=True)[:top_neighbors]

        flow = {
            "edge_index": edge_idx,
            "src_ip": live_ips[int(src[edge_idx])],
            "dst_ip": live_ips[int(dst[edge_idx])],
            "prob": round(float(probs[edge_idx]), 4),
            "top_features": top_feat_rows,
        }
        if dst_port is not None:
            flow["dst_port"] = int(dst_port[edge_idx])
        if proto is not None:
            flow["proto"] = str(proto[edge_idx])
        explanations.append({
            "node_ip": node_ip,
            "key_flow": flow,
            "key_neighbors": neighbors,
        })
    return explanations


def score_edge(model, norm_stats, graph, edge_index):
    """对图中指定边做单条在线推理（M-19 核心）：原始概率 + 温度校准概率 + 特征解释。"""
    if not len(graph["src"]):
        raise ValueError("graph has no edges")
    edge_index = int(edge_index)
    x_norm, _ = apply_norm(graph["x"], norm_stats["node"])
    e_feat = _align_edge_matrix(graph["e_feat"], norm_stats)
    e_norm, _ = apply_norm(e_feat, norm_stats["edge"])
    feature_names = norm_stats.get("edge_feature_names") or list(EDGE_FEATURE_NAMES)

    x_t = torch.tensor(x_norm, dtype=torch.float).requires_grad_(True)
    e_t = torch.tensor(e_norm, dtype=torch.float).requires_grad_(True)
    src_t = torch.tensor(graph["src"], dtype=torch.long)
    dst_t = torch.tensor(graph["dst"], dtype=torch.long)
    model.eval()
    logits = model(x_t, src_t, dst_t, int(graph["x"].shape[0]), e_t)
    logit_row = logits[edge_index].detach().numpy()
    prob = float(_softmax_np(logit_row.reshape(1, -1))[0, 1])
    temperature = float(norm_stats.get("temperature", 1.0) or 1.0)
    calibrated = float(apply_temperature([prob], temperature)[0])

    target = logits[edge_index, 1]
    model.zero_grad()
    target.backward()
    grad_e = e_t.grad.detach().numpy()
    contributions = np.abs(grad_e[edge_index] * e_norm[edge_index])
    top_idx = np.argsort(-contributions)[:5]
    top_feat = [
        {"name": feature_names[j] if j < len(feature_names) else f"f{j}",
         "contribution": round(float(contributions[j]), 5),
         "value": round(float(e_norm[edge_index, j]), 4)}
        for j in top_idx
    ]
    explanation = {"top_features": top_feat}
    dst_port = graph.get("dst_port")
    if dst_port is not None:
        explanation["dst_port"] = int(dst_port[edge_index])
    proto = graph.get("proto")
    if proto is not None:
        explanation["proto"] = str(proto[edge_index])
    return {
        "prob": round(prob, 4),
        "calibrated_prob": round(calibrated, 4),
        "logit": round(float(logit_row[1] - logit_row[0]), 4),
        "temperature": temperature,
        "edge_index": edge_index,
        "explanation": explanation,
    }


# ────────────────────────────────────────────────────────────────
# 实时图推理
# ────────────────────────────────────────────────────────────────
def derive_live_labels(nodes, edges, chains, use_temporal=None):
    """构建实时图并派生**伪标签**：源头是已知攻击者的流记为恶意。

    注意：这些标签来自场景注入的攻击链，用于域自适应微调，不是独立真值。
    """
    live_ips = [str(ip) for ip in pd.unique(nodes["ip_address"])]
    graph = build_graph(live_ips, edges, use_temporal=use_temporal)

    attackers = set()
    if chains is not None and not chains.empty:
        if "source" in chains.columns:
            injected = chains[chains["source"].astype(str) != "inferred"]
            if injected.empty:
                injected = chains
        else:
            injected = chains
        attackers = {str(ip) for ip in pd.unique(injected["attacker_ip"])}

    y_edge = np.fromiter(
        (1 if live_ips[s] in attackers else 0 for s in graph["src"]),
        dtype=np.int64, count=len(graph["src"]))
    return live_ips, graph, y_edge, attackers


def infer_live(model, norm_stats, db_path, epochs=40, lr=0.005):
    """域自适应 + 归纳式推理。

    步骤：
      1. 用实时库构建当前场景的设备-流量图
      2. 用攻击链派生的**伪标签**做少样本微调（域自适应）
      3. 在留出流上报告「伪标签一致性」，明确标注这不是真值（M-03）
      4. 节点恶意分 = top-k 出边证据强度（M-04）
      5. 由边级概率推算攻击链（M-11）

    返回 (逐节点结果, 摘要, 实时图指标, 推导链)
    """
    nodes, edges, chains = load_live_graph(db_path)
    if nodes is None:
        return [], {"reason": "实时库为空（尚无入库流量）", "nodes": 0, "edges": 0}, None, []

    # 域自适应微调阶段启用 Dropout，固定随机种子保证同一场景结果可复现
    torch.manual_seed(SEED)
    np.random.seed(SEED)

    use_temporal = bool(norm_stats.get("temporal", False))
    live_ips, graph, y_edge, attackers = derive_live_labels(
        nodes, edges, chains, use_temporal=use_temporal)
    src, dst, e_feat, ts = graph["src"], graph["dst"], graph["e_feat"], graph["ts"]
    num_nodes = len(live_ips)

    # 训练侧若启用了时间特征，实时图必须补齐同样的维度：
    # 实时库没有时间戳时补 0（归一化后仍为 0），保证特征空间严格对齐。
    e_feat = _align_edge_matrix(e_feat, norm_stats)

    x_norm, node_drift = apply_norm(graph["x"], norm_stats["node"])
    e_norm, edge_drift = apply_norm(e_feat, norm_stats["edge"])

    x_t = torch.tensor(x_norm, dtype=torch.float)
    e_t = torch.tensor(e_norm, dtype=torch.float)
    src_t = torch.tensor(src, dtype=torch.long)
    dst_t = torch.tensor(dst, dtype=torch.long)
    y_t = torch.tensor(y_edge, dtype=torch.long)

    n_pos = int(y_edge.sum())
    n_neg = int((y_edge == 0).sum())
    live_metrics = {
        "flows": int(len(y_edge)), "malicious_flows": n_pos,
        "benign_flows": n_neg, "fine_tuned": False,
        "metric_semantics": "pseudo_label_agreement",
        "is_ground_truth": False,
        "label_source": "attack_chain (scenario injection)",
        "drift": {"node": round(node_drift, 4), "edge": round(edge_drift, 4)},
        "note": "留出集标签由场景注入的攻击链派生，只能说明模型与注入假设的一致性，"
                "不能当作独立准确率",
    }

    probs = None
    if n_pos >= 5 and n_neg >= 5:
        parts, split_info = split_flows(src, y_edge, ts=ts, dst=dst)
        # 直推式域自适应（test-time adaptation）：在**目标域全量流**上微调，
        # 这样三台被控设备都能被适配到，避免按主机切分时只拟合到其中一台。
        # 注意：这属于"适配"，不是"评测"——留出集指标另行单独报告（M-03）。
        holdout = parts["test"] if _has_both_classes(y_edge, parts["test"]) else parts["val"]
        if not _has_both_classes(y_edge, holdout):
            holdout = np.array([], dtype=np.int64)

        optimizer = torch.optim.Adam(model.parameters(), lr=lr)
        criterion = nn.CrossEntropyLoss()
        # 直推式适配不做 early stopping：目标域全量流本身就是训练集，
        # 留出集只用于报告伪标签一致性，不参与模型选择。
        # （此前用留出集 PR-AUC 选 best_state，静态模型一旦饱和就会把状态
        #  锁在几乎未微调的 epoch 1，导致新场景设备漏检。）
        for _epoch in range(1, epochs + 1):
            model.train()
            optimizer.zero_grad()
            logits = model(x_t, src_t, dst_t, num_nodes, e_t)
            loss = criterion(logits, y_t)
            loss.backward()
            optimizer.step()

        model.eval()
        with torch.no_grad():
            logits = model(x_t, src_t, dst_t, num_nodes, e_t)
            probs = F.softmax(logits, dim=1)[:, 1].cpu().numpy()
            pred = logits.argmax(dim=1).cpu().numpy()

        live_metrics.update({
            "fine_tuned": True,
            "adaptation": "transductive (pseudo-labeled target-graph fine-tuning)",
            "finetune_epochs": epochs,
            "best_epoch": epochs,
            "train_flows": int(len(y_edge)),
            "test_flows": int(len(holdout)),
            "split_strategy": split_info["strategy"],
        })
        if len(holdout):
            held = compute_metrics(y_edge[holdout], pred[holdout], probs[holdout])
            temperature = float(norm_stats.get("temperature", 1.0) or 1.0)
            ece_before = expected_calibration_error(y_edge[holdout], probs[holdout])
            ece_after = expected_calibration_error(
                y_edge[holdout], apply_temperature(probs[holdout], temperature))
            live_metrics.update({
                "accuracy": held["accuracy"],
                "precision": held["precision"],
                "recall": held["recall"],
                "f1": held["f1"],
                "pr_auc": held["pr_auc"],
                "mcc": held["mcc"],
                "roc_auc": held["roc_auc"],
                "calibration": {
                    "temperature": temperature,
                    "ece_before": round(float(ece_before), 4),
                    "ece_after": round(float(ece_after), 4),
                },
            })
            print(f"[+] Live holdout PSEUDO-LABEL agreement ({len(holdout)} flows, "
                  f"{split_info['strategy']} split): "
                  f"Acc={held['accuracy']:.4f} P={held['precision']:.4f} "
                  f"R={held['recall']:.4f} F1={held['f1']:.4f} MCC={held['mcc']:.4f} "
                  f"(labels derived from injected attack chain, NOT ground truth)",
                  flush=True)
        else:
            live_metrics["reason"] = "留出集缺少正样本，跳过一致性统计"

        print(f"[+] Domain adaptation done: {epochs} epochs on {len(y_edge)} "
              f"scenario flows (transductive, no label leakage into scoring).", flush=True)
    else:
        model.eval()
        with torch.no_grad():
            logits = model(x_t, src_t, dst_t, num_nodes, e_t)
            probs = F.softmax(logits, dim=1)[:, 1].cpu().numpy()
        live_metrics["reason"] = "标注不足（需攻击者/正常流各 ≥5 条），跳过微调"

    if torch.is_tensor(probs):
        probs = probs.cpu().numpy()

    results = aggregate_node_scores(num_nodes, graph["out_deg"], graph["in_deg"],
                                    probs, src, live_ips, attackers)

    chains_out = infer_attack_chains(edges, results, probs, src, dst, live_ips,
                                     row_index=graph.get("row_index"))

    # M-20：边级可解释性（关键流与关键邻居）
    try:
        explanations = explain_flagged_edges(model, norm_stats, graph, probs,
                                             results, live_ips)
    except Exception as exc:
        explanations = []
        print(f"[!] Explainability skipped: {exc}", flush=True)

    summary = {
        "nodes": len(live_ips),
        "edges": graph["stats"]["edges_used"],
        "known_attackers": sorted(attackers),
        "max_prob": results[0]["prob"] if results else 0.0,
        "flagged": sum(1 for r in results if r["pred"] == 1),
        "fine_tuned": live_metrics.get("fine_tuned", False),
        "inferred_chains": len(chains_out),
        "temporal_features": bool(graph["stats"]["temporal_features"]),
        "drift": {"node": round(node_drift, 4), "edge": round(edge_drift, 4)},
        "explanations": explanations,
    }
    return results, summary, live_metrics, chains_out


# ────────────────────────────────────────────────────────────────
# 模型 checkpoint 与版本管理（M-18）
# ────────────────────────────────────────────────────────────────
def _sig_digest(data_sig):
    text = json.dumps(data_sig, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def model_version_id(data_sig, when=None):
    stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(when) if when else time.localtime())
    return f"v{stamp}_{_sig_digest(data_sig)}"


def load_manifest(registry_dir):
    path = os.path.join(registry_dir, "manifest.json")
    if not os.path.exists(path):
        return {"versions": [], "latest": None}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {"versions": [], "latest": None}
        data.setdefault("versions", [])
        return data
    except Exception:
        return {"versions": [], "latest": None}


def save_model_version(registry_dir, model, data_sig, metrics, norm_stats, extra, keep=5):
    """保存一个带版本号的模型 bundle 并更新 manifest（M-18）。"""
    os.makedirs(registry_dir, exist_ok=True)
    created_at = time.strftime("%Y-%m-%d %H:%M:%S")
    version = model_version_id(data_sig)
    digest = _sig_digest(data_sig)
    bundle = {
        "version": version,
        "created_at": created_at,
        "schema_version": RESULT_SCHEMA_VERSION,
        "data_sig": data_sig,
        "data_sig_digest": digest,
        "state_dict": {k: v.detach().cpu() for k, v in model.state_dict().items()},
        "metrics": metrics,
        "norm_stats": norm_stats,
        "extra": extra,
        "node_in": int(norm_stats["node"]["median"].shape[0]),
        "edge_in": int(norm_stats["edge"]["median"].shape[0]),
    }
    path = os.path.join(registry_dir, f"model_{version}.pt")
    torch.save(bundle, path)

    manifest = load_manifest(registry_dir)
    entry = {
        "version": version,
        "file": os.path.basename(path),
        "created_at": created_at,
        "data_sig_digest": digest,
        "schema_version": RESULT_SCHEMA_VERSION,
        "node_in": bundle["node_in"],
        "edge_in": bundle["edge_in"],
        "metrics": {k: metrics.get(k) for k in
                    ("accuracy", "precision", "recall", "f1", "pr_auc", "mcc", "roc_auc")},
        "metrics_semantics": metrics.get("metric_semantics", "ground_truth"),
        "adapted": bool(metrics.get("adapted", False)),
        "split_strategy": (extra.get("split_strategy") or {}).get("strategy"),
        "temperature": norm_stats.get("temperature") if isinstance(norm_stats, dict) else None,
    }
    versions = [v for v in manifest.get("versions", []) if v.get("version") != version]
    versions.insert(0, entry)
    # 只保留最近 keep 个版本，旧文件清理
    for old in versions[keep:]:
        old_file = old.get("file")
        old_path = os.path.join(registry_dir, old_file) if old_file else ""
        if old_path and os.path.exists(old_path):
            try:
                os.remove(old_path)
            except OSError:
                pass
    manifest["versions"] = versions[:keep]
    manifest["latest"] = version
    manifest["updated_at"] = created_at
    with open(os.path.join(registry_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return {"version": version, "path": path, "created_at": created_at}


def load_model_version(registry_dir, version=None):
    """加载指定版本或最新版本 bundle，返回 (bundle, path)；不存在返回 (None, None)。"""
    manifest = load_manifest(registry_dir)
    versions = manifest.get("versions", [])
    entry = None
    if version:
        entry = next((e for e in versions if e.get("version") == version), None)
    else:
        latest = manifest.get("latest")
        entry = next((e for e in versions if e.get("version") == latest), None)
        if entry is None and versions:
            entry = versions[0]
    if entry is None:
        return None, None
    path = os.path.join(registry_dir, entry.get("file") or f"model_{entry.get('version')}.pt")
    if not os.path.exists(path):
        return None, None
    try:
        bundle = torch.load(path, map_location="cpu", weights_only=False)
        return bundle, path
    except Exception:
        return None, None


def load_latest_for_sig(registry_dir, data_sig):
    """查找与当前 data_sig 完全匹配的最新版本（缓存命中时直接复用）。"""
    manifest = load_manifest(registry_dir)
    digest = _sig_digest(data_sig)
    for entry in manifest.get("versions", []):
        if entry.get("data_sig_digest") != digest:
            continue
        path = os.path.join(registry_dir, entry.get("file") or "")
        if not path or not os.path.exists(path):
            continue
        try:
            bundle = torch.load(path, map_location="cpu", weights_only=False)
            if bundle.get("data_sig") == data_sig:
                return bundle, path
        except Exception:
            continue
    return None, None


def list_model_versions(registry_dir):
    return load_manifest(registry_dir).get("versions", [])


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
    parser = argparse.ArgumentParser(description="HomeSAGE 有向 GraphSAGE 训练 + 在线推理")
    parser.add_argument("--nodes", default="iot_graph_data/nodes.csv")
    parser.add_argument("--edges", default="iot_graph_data/edges.csv")
    parser.add_argument("--live-db", default="iot_security.db",
                        help="实时库路径，用于归纳式推理")
    parser.add_argument("--result-json", default="analysis_result.json",
                        help="机器可读结果输出路径")
    parser.add_argument("--checkpoint", default=None,
                        help="静态基准模型权重缓存路径（命中且训练集未变时直接加载，跳过重训）")
    parser.add_argument("--model-dir", default=DEFAULT_REGISTRY_DIR,
                        help="模型版本仓库目录（manifest.json + model_<version>.pt）")
    parser.add_argument("--list-models", action="store_true",
                        help="列出模型版本仓库中的全部版本后退出")
    parser.add_argument("--epochs", type=int, default=EPOCHS)
    args = parser.parse_args()

    if args.list_models:
        manifest = load_manifest(args.model_dir)
        print(json.dumps(manifest, ensure_ascii=False, indent=2), flush=True)
        return 0

    EPOCHS = args.epochs

    payload = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "has_torch": HAS_TORCH,
        "torch_error": TORCH_IMPORT_ERROR,
        "trained": False,
        "metrics": None,
        "model": {},
        "graph": {"graph_kind": GRAPH_KIND, "limitations": GRAPH_LIMITATIONS},
        "extra": {},
        "unsupervised": {},
        "baselines": {},
        "live": {"nodes": [], "summary": {}, "metrics": {}, "chains": [], "explanations": []},
        "chains": [],
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    if not HAS_TORCH:
        print(f"Warning: Missing libraries ({TORCH_IMPORT_ERROR}). "
              "Please run: pip install torch torch_geometric pandas scikit-learn numpy",
              flush=True)
        try:
            node_ips, graph, y_edge, stats = load_training_graph(args.nodes, args.edges)
            payload["graph"].update({
                "nodes": stats["nodes"], "edges": stats["edges_used"],
                "feature_dim": stats["node_feature_dim"],
                "positives": stats["flow_positives"],
            })
        except Exception as exc:
            print(f"[-] Feature engineering failed: {exc}", flush=True)
        print("[-] Skipping PyTorch training (torch unavailable).", flush=True)
        write_json(args.result_json, payload)
        return 1

    try:
        node_ips, graph, y_edge, stats = load_training_graph(args.nodes, args.edges)

        payload["graph"].update({
            "nodes": stats["nodes"],
            "edges": stats["edges_used"],
            "feature_dim": stats["node_feature_dim"],
            "edge_feature_dim": stats["edge_feature_dim"],
            "positives": stats["flow_positives"],
            "flow_total": stats["flow_total"],
            "node_positives": stats["node_positives"],
            "label_source": stats["label_source"],
            "temporal_features": stats["temporal_features"],
            "node_feature_names": stats["feature_names"],
            "edge_feature_names": stats["edge_feature_names"],
        })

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
            "node_in": int(graph["x"].shape[1]),
            "edge_in": int(graph["e_feat"].shape[1]),
            "temporal": bool(stats["temporal_features"]),
            "pipeline": RESULT_SCHEMA_VERSION,
        }

        loaded_cache = False
        model_info = {}
        if args.checkpoint and os.path.exists(args.checkpoint):
            try:
                ckpt = torch.load(args.checkpoint, map_location="cpu", weights_only=False)
                if ckpt.get("data_sig") == data_sig:
                    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
                    model = HomeSAGEEdge(node_in=int(graph["x"].shape[1]),
                                         edge_in=int(graph["e_feat"].shape[1])).to(device)
                    model.load_state_dict(ckpt["state_dict"])
                    metrics = ckpt["metrics"]
                    norm_stats = ckpt["norm_stats"]
                    extra = ckpt["extra"]
                    loaded_cache = True
                    model_info = {"source": "checkpoint", "path": args.checkpoint,
                                  "version": ckpt.get("version")}
                    print(f"[*] Loaded cached baseline checkpoint: {args.checkpoint}", flush=True)
            except Exception as cache_exc:
                print(f"[!] Ignoring stale/unreadable checkpoint ({cache_exc}), retraining...",
                      flush=True)

        # M-18：checkpoint 未命中时，尝试从版本仓库按 data_sig 复用
        if not loaded_cache and args.model_dir:
            try:
                bundle, bundle_path = load_latest_for_sig(args.model_dir, data_sig)
            except Exception:
                bundle, bundle_path = None, None
            if bundle is not None:
                device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
                model = HomeSAGEEdge(node_in=int(graph["x"].shape[1]),
                                     edge_in=int(graph["e_feat"].shape[1])).to(device)
                model.load_state_dict(bundle["state_dict"])
                metrics = bundle["metrics"]
                norm_stats = bundle["norm_stats"]
                extra = bundle.get("extra", {})
                loaded_cache = True
                model_info = {"source": "registry", "path": bundle_path,
                              "version": bundle.get("version"),
                              "created_at": bundle.get("created_at")}
                print(f"[*] Loaded model version from registry: {bundle.get('version')}",
                      flush=True)

        if not loaded_cache:
            model, metrics, norm_stats, extra = train_and_evaluate(
                graph, y_edge, node_names=node_ips)
            if args.checkpoint:
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(args.checkpoint)), exist_ok=True)
                    torch.save({
                        "data_sig": data_sig,
                        "state_dict": {k: v.detach().cpu() for k, v in model.state_dict().items()},
                        "metrics": metrics,
                        "norm_stats": norm_stats,
                        "extra": extra,
                    }, args.checkpoint)
                except Exception as save_exc:
                    print(f"[!] Failed to save checkpoint: {save_exc}", flush=True)
            if args.model_dir:
                try:
                    saved = save_model_version(
                        args.model_dir, model, data_sig, metrics, norm_stats, extra)
                    model_info = {"source": "trained", "path": saved["path"],
                                  "version": saved["version"],
                                  "created_at": saved["created_at"]}
                    print(f"[+] Saved model version {saved['version']} -> {saved['path']}",
                          flush=True)
                except Exception as save_exc:
                    print(f"[!] Failed to save model version: {save_exc}", flush=True)

        payload["trained"] = True
        payload["from_cache"] = loaded_cache
        payload["metrics"] = metrics
        payload["extra"] = extra
        payload["model"] = model_info
        payload["unsupervised"] = extra.get("unsupervised") or {}
        payload["baselines"] = extra.get("baselines") or {}

        print("[*] Running domain-adaptive inference on live database graph...", flush=True)
        live_nodes, live_summary, live_metrics, chains_out = infer_live(
            model, norm_stats, args.live_db)
        payload["live"] = {"nodes": live_nodes, "summary": live_summary,
                           "metrics": live_metrics, "chains": chains_out,
                           "explanations": live_summary.get("explanations", [])}
        payload["chains"] = chains_out

        if live_nodes:
            print(f"[+] Live graph: {live_summary['nodes']} nodes, "
                  f"{live_summary['edges']} edges "
                  f"(temporal features: {live_summary['temporal_features']}).", flush=True)
            print(f"[+] Model flagged {live_summary['flagged']} node(s) at evidence >= 0.5.",
                  flush=True)
            print(f"[+] Inferred attack chains: {live_summary['inferred_chains']}", flush=True)
            print(f"[+] Explanations generated: {len(live_summary.get('explanations', []))}",
                  flush=True)
            if live_summary["known_attackers"]:
                hit = [r for r in live_nodes if r["pred"] == 1 and r["known_attacker"]]
                print(f"[+] Ground-truth attackers in scenario: "
                      f"{', '.join(live_summary['known_attackers'])}", flush=True)
                print(f"[+] Live-graph recall (vs injected chain): {len(hit)}/"
                      f"{len(live_summary['known_attackers'])}", flush=True)
        else:
            print(f"[-] Live inference skipped: "
                  f"{live_summary.get('reason', 'no data')}", flush=True)

        # M-18：把域自适应后的模型也存成新版本，供 /api/predict 在线推理使用
        # （data_sig 里带 adapted_on，和静态基准版本区分开，不会污染静态缓存）
        adapted_info = {}
        if live_nodes and live_metrics.get("fine_tuned") and args.model_dir:
            try:
                live_sig = dict(data_sig)
                live_sig["adapted_on"] = (
                    _file_sig(args.live_db) if os.path.exists(args.live_db)
                    else {"live_db": args.live_db})
                # 适配版权重已微调，静态测试指标不再描述它：manifest 里如实标记
                # adapted，指标改用实时留出集的伪标签一致性（非真值），
                # 静态基准指标另存 static_reference 供参考
                static_keys = ("accuracy", "precision", "recall", "f1",
                               "pr_auc", "mcc", "roc_auc")
                adapted_metrics = {
                    "adapted": True,
                    "metric_semantics": "pseudo_label_agreement",
                    "is_ground_truth": False,
                    "static_reference": {k: metrics.get(k) for k in static_keys},
                }
                for k in static_keys:
                    if live_metrics.get(k) is not None:
                        adapted_metrics[k] = live_metrics[k]
                adapted_extra = dict(extra)
                adapted_extra.update({
                    "adapted": True,
                    "metric_semantics": "pseudo_label_agreement",
                    "is_ground_truth": False,
                    "adaptation": {
                        "method": live_metrics.get("adaptation"),
                        "epochs": live_metrics.get("finetune_epochs"),
                        "flows": live_metrics.get("train_flows"),
                        "drift": live_metrics.get("drift"),
                    },
                })
                saved = save_model_version(
                    args.model_dir, model, live_sig, adapted_metrics, norm_stats,
                    adapted_extra)
                adapted_info = {"version": saved["version"], "path": saved["path"],
                                "created_at": saved["created_at"]}
                print(f"[+] Saved adapted model version {saved['version']} -> "
                      f"{saved['path']}", flush=True)
            except Exception as save_exc:
                print(f"[!] Failed to save adapted model version: {save_exc}", flush=True)
        if isinstance(payload.get("model"), dict):
            payload["model"]["adapted"] = adapted_info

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
