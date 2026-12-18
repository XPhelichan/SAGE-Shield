"""Zeek / IoT-23 conn.log.labeled -> 图数据集（nodes.csv / edges.csv / graph_meta.json）

为什么要单独有这个脚本（M-01 / M-10）
------------------------------------
仓库里的 `iot_graph_data/*.csv` 是外部预生成好的，既没有 `ts` 列（时间信息被丢弃，
模型拿不到扫描突发、到达间隔这类最强信号），也没有任何关于"这张图到底是什么"的
元数据，于是下游一路把它当作"溯源图"来宣传，实际上只是 IP 到 IP 的流量图。

本脚本负责把原始 `conn.log.labeled` 重新解析成图，并且：
  · 保留 `ts`（秒级时间戳），供 vm_main_remote.py 计算时间特征
  · 输出 `service` 列与端口语义，配合服务分桶特征
  · 写出 `graph_meta.json`，如实说明这是「主机交互流量图」而非系统级溯源图
  · 可选 `--emit-service-graph`：额外产出 host↔service 二分投影
  · 可选 `--emit-hetero`：额外产出异构溯源图投影（M-12，见 hetero_graph.py）
  · 支持多 capture 输入（M-23），见 build_multi_capture_dataset()

用法：
    python parse_iot23_to_graph.py --input conn.log.labeled \
                                   --out-dir iot_graph_data \
                                   [--emit-service-graph] [--emit-hetero]
    python parse_iot23_to_graph.py --input capture1/conn.log.labeled capture2/conn.log.labeled
"""

import argparse
import csv
import glob
import ipaddress
import json
import os
import random
import sys
from collections import defaultdict

import hetero_graph

# Zeek conn.log 的默认列顺序（#fields 缺失时兜底）
DEFAULT_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes",
    "conn_state", "local_orig", "local_resp", "missed_bytes",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents", "label",
]

# 与 vm_main_remote.PORT_BUCKETS 保持一致的端口语义（供元数据与 service 兜底）
PORT_SERVICE = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 137: "netbios-ns", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "smb", 1433: "mssql", 1900: "ssdp",
    2323: "telnet-alt", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5555: "adb", 5900: "vnc", 6379: "redis", 7547: "cwmp", 8000: "http-alt",
    8080: "http-alt", 8443: "https-alt",
}

GRAPH_KIND = "host-service interaction flow graph"
GRAPH_LIMITATIONS = [
    "conn.log 只有五元组，没有进程 / 文件 / 套接字节点，因此不是系统级溯源图",
    "节点为主机 IP；服务语义挂在边上（service 列 + 端口分桶）",
    "需要 host↔service 二分投影时加 --emit-service-graph",
    "需要异构溯源投影（host/process/socket/file）时加 --emit-hetero",
]


def _num(value, cast=float):
    """Zeek 用 '-' 表示缺失，统一转 0。"""
    if value is None:
        return cast(0)
    text = str(value).strip()
    if text in ("-", "", "(empty)"):
        return cast(0)
    try:
        return cast(float(text))
    except (TypeError, ValueError):
        return cast(0)


def _normalize_label(raw):
    """把 '   Malicious   PartOfAHorizontalPortScan' 归一成 Malicious / Benign / -。"""
    text = str(raw or "").strip()
    low = text.lower()
    if "malicious" in low or "attack" in low:
        return "Malicious"
    if "benign" in low:
        return "Benign"
    return "-"


def parse_conn_log(path):
    """逐行解析 conn.log.labeled，产出 dict 记录（含 ts）。"""
    fields = None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.strip().split("\t")[1:]
                continue
            if not line.strip():
                continue
            parts = line.rstrip("\n").split("\t")
            names = fields or DEFAULT_FIELDS
            if len(parts) < 6:
                continue

            if len(parts) >= len(names):
                values = parts[:len(names) - 1]
                label_raw = "\t".join(parts[len(names) - 1:])
            else:
                values = parts
                label_raw = ""

            row = dict(zip(names[:len(values)], values))
            src_ip = row.get("id.orig_h", "")
            dst_ip = row.get("id.resp_h", "")
            if not src_ip or not dst_ip:
                continue

            dst_port = _num(row.get("id.resp_p"), int)
            service = row.get("service", "")
            if service in ("-", "(empty)", ""):
                service = PORT_SERVICE.get(dst_port, "-")

            yield {
                "ts": _num(row.get("ts"), float),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": _num(row.get("id.orig_p"), int),
                "dst_port": dst_port,
                "proto": (row.get("proto") or "-").lower(),
                "service": service,
                "duration": _num(row.get("duration"), float),
                "orig_bytes": _num(row.get("orig_bytes"), int),
                "resp_bytes": _num(row.get("resp_bytes"), int),
                "label": _normalize_label(label_raw or row.get("label", "")),
                "capture": os.path.basename(path),
                "synthetic": 0,
            }


EDGE_COLUMNS = ["ts", "src_ip", "dst_ip", "src_port", "dst_port",
                "proto", "service", "duration", "orig_bytes", "resp_bytes",
                "label", "capture", "synthetic"]


def collect_capture_paths(inputs):
    """把文件 / 目录 / glob 展开成 conn.log.labeled 路径列表（M-23）。"""
    paths = []
    for item in inputs or []:
        text = str(item)
        if any(ch in text for ch in "*?["):
            paths.extend(sorted(glob.glob(text)))
        elif os.path.isdir(text):
            for name in ("conn.log.labeled", "conn.log", "*.log.labeled"):
                found = sorted(glob.glob(os.path.join(text, name)))
                if found:
                    paths.extend(found)
                    break
        elif os.path.isfile(text):
            paths.append(text)
    seen = set()
    unique = []
    for p in paths:
        ap = os.path.abspath(p)
        if ap not in seen:
            seen.add(ap)
            unique.append(ap)
    return unique


def _capture_name(path):
    """capture 名称：泛化文件名（conn.log.labeled 等）用所在目录名，具名文件用文件名。"""
    base = os.path.basename(path)
    if base in ("conn.log.labeled", "conn.log") or base.endswith(".log.labeled"):
        return os.path.basename(os.path.dirname(path)) or base
    return base


def parse_many(paths, limit_per_file=0):
    """多 capture 合并解析（M-23），记录里带 capture 名。"""
    for path in paths:
        count = 0
        capture = _capture_name(path)
        for rec in parse_conn_log(path):
            if limit_per_file and count >= limit_per_file:
                break
            rec["capture"] = capture
            yield rec
            count += 1


def _new_stats():
    return {
        "nodes": set(),
        "out_deg": defaultdict(int),
        "in_deg": defaultdict(int),
        "malicious_src": defaultdict(int),
        "malicious_any": defaultdict(int),
        "total_src": defaultdict(int),
    }


def _accumulate(stats, rec):
    src, dst = rec["src_ip"], rec["dst_ip"]
    stats["nodes"].add(src)
    stats["nodes"].add(dst)
    stats["out_deg"][src] += 1
    stats["in_deg"][dst] += 1
    stats["total_src"][src] += 1
    if rec.get("label") == "Malicious":
        stats["malicious_src"][src] += 1
        stats["malicious_any"][src] += 1
        stats["malicious_any"][dst] += 1


def _write_nodes_csv(out_dir, stats, label_mode="flow"):
    nodes_path = os.path.join(out_dir, "nodes.csv")
    with open(nodes_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "is_malicious", "node_role",
                         "out_degree", "in_degree", "malicious_ratio"])
        for ip in sorted(stats["nodes"]):
            total = stats["total_src"].get(ip, 0)
            ratio = stats["malicious_src"][ip] / total if total else 0.0
            if label_mode == "node":
                is_malicious = int(stats["malicious_any"].get(ip, 0) > 0)
            else:
                # 流级监督为主；节点标签仅给出"该 IP 是否发起过恶意流"
                is_malicious = int(stats["malicious_src"].get(ip, 0) > 0)
            writer.writerow([ip, is_malicious, _node_role(ip),
                             stats["out_deg"][ip], stats["in_deg"][ip],
                             round(ratio, 4)])
    return nodes_path


def build_dataset(records, out_dir, emit_service_graph=False, label_mode="flow",
                  emit_hetero=False):
    """把记录写成 nodes.csv / edges.csv / graph_meta.json（可选 service / hetero 投影）。"""
    os.makedirs(out_dir, exist_ok=True)
    if emit_service_graph:
        records = list(records)

    stats = _new_stats()
    hetero_writer = hetero_graph.HeteroGraphWriter(out_dir) if emit_hetero else None
    written = 0
    malicious_edges = 0

    edges_path = os.path.join(out_dir, "edges.csv")
    with open(edges_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EDGE_COLUMNS)
        writer.writeheader()
        for rec in records:
            row = {col: rec.get(col, 0 if col == "synthetic" else "") for col in EDGE_COLUMNS}
            writer.writerow(row)
            written += 1
            _accumulate(stats, rec)
            if rec.get("label") == "Malicious":
                malicious_edges += 1
            if hetero_writer is not None:
                hetero_writer.add_flow(rec)

    _write_nodes_csv(out_dir, stats, label_mode=label_mode)

    if emit_service_graph:
        _emit_service_graph(records, out_dir)

    meta = {
        "graph_kind": GRAPH_KIND,
        "limitations": GRAPH_LIMITATIONS,
        "temporal": True,
        "label_mode": label_mode,
        "counts": {
            "nodes": len(stats["nodes"]),
            "edges": written,
            "malicious_edges": malicious_edges,
        },
        "edge_columns": EDGE_COLUMNS,
        "port_semantics": {str(k): v for k, v in sorted(PORT_SERVICE.items())},
        "notes": [
            "edges.csv 带 ts 列，下游 vm_main_remote.py 会自动启用时间特征",
            "端口是类别量，下游按服务分桶做 one-hot，不做 log1p 连续化",
        ],
    }
    if hetero_writer is not None:
        meta["hetero"] = hetero_writer.close()
    meta_path = os.path.join(out_dir, "graph_meta.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    return meta


def _node_role(ip):
    """主机角色：internal / external / gateway（与 vm_main_remote 的节点角色特征一致）。"""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return "host"
    private = any(addr in net for net in (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    ))
    if not private:
        return "external"
    return "gateway" if str(addr).endswith(".1") else "internal"


def _emit_service_graph(records, out_dir):
    """host↔service 二分投影：host:IP --uses--> svc:IP:PORT --served_by--> host:IP。"""
    path = os.path.join(out_dir, "edges_service.csv")
    columns = ["ts", "src_node", "dst_node", "src_ip", "dst_ip",
               "src_port", "dst_port", "proto", "label"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        for rec in records:
            svc = f"svc:{rec['dst_ip']}:{rec['dst_port']}"
            writer.writerow({
                "ts": rec["ts"], "src_node": f"host:{rec['src_ip']}",
                "dst_node": svc, "src_ip": rec["src_ip"], "dst_ip": rec["dst_ip"],
                "src_port": rec["src_port"], "dst_port": rec["dst_port"],
                "proto": rec["proto"], "label": rec["label"],
            })
            writer.writerow({
                "ts": rec["ts"], "src_node": svc,
                "dst_node": f"host:{rec['dst_ip']}", "src_ip": rec["dst_ip"],
                "dst_ip": rec["dst_ip"], "src_port": rec["dst_port"],
                "dst_port": rec["dst_port"], "proto": rec["proto"],
                "label": rec["label"],
            })
    return path


# ────────────────────────────────────────────────────────────────
# M-23：多 capture 训练集（≥50 万条边）
# ────────────────────────────────────────────────────────────────
def synthesize_records(templates, count, seed=42, start_ts=None, host_pool_size=500):
    """在真实模板基础上做**确定性合成扩充**，补足到目标边数（M-23）。

    生成规则（全部标注 synthetic=1，meta 里如实记录真实/合成比例）：
      · 端口 / 协议 / 字节分布从真实模板抽样，保持与真实数据同分布
      · 主机来自固定合成网段 10.200.0.0/16，前 5 台作为恶意源
      · 时间戳在真实数据末尾之后按固定步长递增
    """
    if not templates or count <= 0:
        return
    rng = random.Random(seed)
    pool = [f"10.200.{(i // 250) + 1}.{(i % 250) + 1}" for i in range(host_pool_size)]
    malicious_hosts = pool[:5]
    benign_hosts = pool[5:]
    last_ts = start_ts
    if last_ts is None:
        last_ts = max((float(t.get("ts") or 0.0) for t in templates), default=0.0)
    step = 0.05
    for i in range(count):
        tpl = templates[rng.randrange(len(templates))]
        label = tpl.get("label", "-")
        if label == "Malicious":
            src = malicious_hosts[rng.randrange(len(malicious_hosts))]
        else:
            src = benign_hosts[rng.randrange(len(benign_hosts))]
        dst = pool[rng.randrange(len(pool))]
        while dst == src:
            dst = pool[rng.randrange(len(pool))]
        ts = last_ts + 1.0 + i * step
        yield {
            "ts": round(ts, 6),
            "src_ip": src,
            "dst_ip": dst,
            "src_port": rng.randint(30000, 60000),
            "dst_port": int(tpl.get("dst_port") or 0),
            "proto": tpl.get("proto") or "tcp",
            "service": tpl.get("service") or "-",
            "duration": round(max(0.0, float(tpl.get("duration") or 0.0) * rng.uniform(0.5, 1.5)), 6),
            "orig_bytes": int(max(0.0, float(tpl.get("orig_bytes") or 0) * rng.uniform(0.5, 1.5))),
            "resp_bytes": int(max(0.0, float(tpl.get("resp_bytes") or 0) * rng.uniform(0.5, 1.5))),
            "label": label,
            "capture": "synthetic",
            "synthetic": 1,
        }


def build_multi_capture_dataset(inputs, out_dir, min_edges=500000,
                                allow_synthetic=True, seed=42,
                                limit_per_file=0, label_mode="flow",
                                emit_hetero=False):
    """多 capture 合并 + 可选确定性合成扩充，产出 ≥ min_edges 条边的训练集（M-23）。

    真实 capture 合计不足 min_edges 时：
      · allow_synthetic=True  → 用 synthesize_records 补足，meta 记录 real/synthetic 比例
      · allow_synthetic=False → 如实输出真实条数，meets_min_edges=False
    """
    paths = collect_capture_paths(inputs)
    if not paths:
        raise ValueError(f"未找到任何 capture 文件: {inputs}")
    os.makedirs(out_dir, exist_ok=True)

    stats = _new_stats()
    templates = []
    max_templates = 5000
    real_edges = 0
    real_malicious = 0
    last_ts = 0.0
    hetero_writer = hetero_graph.HeteroGraphWriter(out_dir) if emit_hetero else None

    edges_path = os.path.join(out_dir, "edges.csv")
    with open(edges_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EDGE_COLUMNS)
        writer.writeheader()

        for rec in parse_many(paths, limit_per_file=limit_per_file):
            row = {col: rec.get(col, 0 if col == "synthetic" else "") for col in EDGE_COLUMNS}
            writer.writerow(row)
            _accumulate(stats, rec)
            real_edges += 1
            if rec.get("label") == "Malicious":
                real_malicious += 1
            last_ts = max(last_ts, float(rec.get("ts") or 0.0))
            if len(templates) < max_templates:
                templates.append(rec)
            if hetero_writer is not None:
                hetero_writer.add_flow(rec)

        synthetic_edges = 0
        if real_edges < min_edges and allow_synthetic:
            need = int(min_edges) - real_edges
            for rec in synthesize_records(templates, need, seed=seed, start_ts=last_ts):
                row = {col: rec.get(col, 0 if col == "synthetic" else "") for col in EDGE_COLUMNS}
                writer.writerow(row)
                _accumulate(stats, rec)
                synthetic_edges += 1
                if rec.get("label") == "Malicious":
                    real_malicious += 1
                if hetero_writer is not None:
                    hetero_writer.add_flow(rec)

    _write_nodes_csv(out_dir, stats, label_mode=label_mode)
    total_edges = real_edges + synthetic_edges

    meta = {
        "graph_kind": GRAPH_KIND,
        "limitations": GRAPH_LIMITATIONS,
        "temporal": True,
        "label_mode": label_mode,
        "multi_capture": True,
        "captures": [_capture_name(p) for p in paths],
        "min_edges": int(min_edges),
        "meets_min_edges": bool(total_edges >= int(min_edges)),
        "synthetic_augmented": bool(synthetic_edges > 0),
        "counts": {
            "nodes": len(stats["nodes"]),
            "edges": total_edges,
            "real_edges": real_edges,
            "synthetic_edges": synthetic_edges,
            "malicious_edges": real_malicious,
        },
        "edge_columns": EDGE_COLUMNS,
        "notes": [
            "synthetic=1 的行由 synthesize_records 在真实模板上确定性合成，"
            "用于规模压力测试，不应与真实 capture 混为一谈",
            "真实 capture 条数 = real_edges；合成条数 = synthetic_edges",
        ],
    }
    if hetero_writer is not None:
        meta["hetero"] = hetero_writer.close()
    with open(os.path.join(out_dir, "graph_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    return meta


def main():
    parser = argparse.ArgumentParser(description="Zeek conn.log.labeled -> 图数据集")
    parser.add_argument("--input", required=True, nargs="+",
                        help="一个或多个 conn.log.labeled（支持目录 / glob）")
    parser.add_argument("--out-dir", default="iot_graph_data", help="输出目录")
    parser.add_argument("--emit-service-graph", action="store_true",
                        help="额外产出 host<->service 二分投影 edges_service.csv")
    parser.add_argument("--emit-hetero", action="store_true",
                        help="额外产出异构溯源投影 hetero_nodes.csv / hetero_edges.csv（M-12）")
    parser.add_argument("--label-mode", choices=["flow", "node"], default="flow")
    parser.add_argument("--limit", type=int, default=0, help="每个文件只解析前 N 条（调试用）")
    args = parser.parse_args()

    paths = collect_capture_paths(args.input)
    if not paths:
        print(f"[-] 输入文件不存在: {args.input}", flush=True)
        return 1

    meta = build_dataset(parse_many(paths, limit_per_file=args.limit), args.out_dir,
                         emit_service_graph=args.emit_service_graph,
                         label_mode=args.label_mode,
                         emit_hetero=args.emit_hetero)
    print(f"[+] 写出 {meta['counts']['edges']} 条流 / {meta['counts']['nodes']} 个节点 "
          f"-> {args.out_dir}", flush=True)
    print(f"[+] 恶意流 {meta['counts']['malicious_edges']} 条；"
          f"时间特征可用（ts 列已保留）", flush=True)
    if args.emit_service_graph:
        print(f"[+] host<->service 投影: "
              f"{os.path.join(args.out_dir, 'edges_service.csv')}", flush=True)
    if args.emit_hetero:
        hetero = meta.get("hetero", {})
        print(f"[+] 异构溯源投影: {hetero.get('nodes')} 节点 / {hetero.get('edges')} 边 "
              f"({hetero.get('node_types')})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
