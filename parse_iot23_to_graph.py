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
  · 可选 `--emit-service-graph`：额外产出 host↔service 二分投影，
    让"溯源"这件事至少有服务维度的落点，而不是只有 IP 对 IP

用法：
    python parse_iot23_to_graph.py --input conn.log.labeled \
                                   --out-dir iot_graph_data \
                                   [--emit-service-graph] [--label-mode flow|node]
"""

import argparse
import csv
import ipaddress
import json
import os
import sys
from collections import defaultdict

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
            }


EDGE_COLUMNS = ["ts", "src_ip", "dst_ip", "src_port", "dst_port",
                "proto", "service", "duration", "orig_bytes", "resp_bytes", "label"]


def build_dataset(records, out_dir, emit_service_graph=False, label_mode="flow"):
    """把记录写成 nodes.csv / edges.csv / graph_meta.json（可选 service 投影）。"""
    os.makedirs(out_dir, exist_ok=True)

    out_deg = defaultdict(int)
    in_deg = defaultdict(int)
    malicious_src = defaultdict(int)
    malicious_any = defaultdict(int)
    total_src = defaultdict(int)
    nodes = set()
    written = 0

    edges_path = os.path.join(out_dir, "edges.csv")
    with open(edges_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EDGE_COLUMNS)
        writer.writeheader()
        for rec in records:
            writer.writerow(rec)
            written += 1
            nodes.add(rec["src_ip"])
            nodes.add(rec["dst_ip"])
            out_deg[rec["src_ip"]] += 1
            in_deg[rec["dst_ip"]] += 1
            total_src[rec["src_ip"]] += 1
            if rec["label"] == "Malicious":
                malicious_src[rec["src_ip"]] += 1
                malicious_any[rec["src_ip"]] += 1
                malicious_any[rec["dst_ip"]] += 1

    nodes_path = os.path.join(out_dir, "nodes.csv")
    with open(nodes_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "is_malicious", "node_role",
                         "out_degree", "in_degree", "malicious_ratio"])
        for ip in sorted(nodes):
            ratio = malicious_src[ip] / total_src[ip] if total_src.get(ip) else 0.0
            if label_mode == "node":
                is_malicious = int(malicious_any.get(ip, 0) > 0)
            else:
                # 流级监督为主；节点标签仅给出"该 IP 是否发起过恶意流"
                is_malicious = int(malicious_src.get(ip, 0) > 0)
            writer.writerow([ip, is_malicious, _node_role(ip),
                             out_deg[ip], in_deg[ip], round(ratio, 4)])

    if emit_service_graph:
        _emit_service_graph(records, out_dir)

    meta = {
        "graph_kind": GRAPH_KIND,
        "limitations": GRAPH_LIMITATIONS,
        "temporal": True,
        "label_mode": label_mode,
        "counts": {
            "nodes": len(nodes),
            "edges": written,
            "malicious_edges": _count_malicious(edges_path),
        },
        "edge_columns": EDGE_COLUMNS,
        "port_semantics": {str(k): v for k, v in sorted(PORT_SERVICE.items())},
        "notes": [
            "edges.csv 带 ts 列，下游 vm_main_remote.py 会自动启用时间特征",
            "端口是类别量，下游按服务分桶做 one-hot，不做 log1p 连续化",
        ],
    }
    meta_path = os.path.join(out_dir, "graph_meta.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    return meta


def _count_malicious(edges_path):
    count = 0
    with open(edges_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("label") == "Malicious":
                count += 1
    return count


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


def main():
    parser = argparse.ArgumentParser(description="Zeek conn.log.labeled -> 图数据集")
    parser.add_argument("--input", required=True, help="conn.log.labeled 路径")
    parser.add_argument("--out-dir", default="iot_graph_data", help="输出目录")
    parser.add_argument("--emit-service-graph", action="store_true",
                        help="额外产出 host<->service 二分投影 edges_service.csv")
    parser.add_argument("--label-mode", choices=["flow", "node"], default="flow")
    parser.add_argument("--limit", type=int, default=0, help="只解析前 N 条（调试用）")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"[-] 输入文件不存在: {args.input}", flush=True)
        return 1

    def limited():
        for i, rec in enumerate(parse_conn_log(args.input)):
            if args.limit and i >= args.limit:
                return
            yield rec

    meta = build_dataset(limited(), args.out_dir,
                         emit_service_graph=args.emit_service_graph,
                         label_mode=args.label_mode)
    print(f"[+] 写出 {meta['counts']['edges']} 条流 / {meta['counts']['nodes']} 个节点 "
          f"-> {args.out_dir}", flush=True)
    print(f"[+] 恶意流 {meta['counts']['malicious_edges']} 条；"
          f"时间特征可用（ts 列已保留）", flush=True)
    if args.emit_service_graph:
        print(f"[+] host<->service 投影: "
              f"{os.path.join(args.out_dir, 'edges_service.csv')}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
