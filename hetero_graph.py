"""异构溯源图（M-12）数据层
==========================

`conn.log.labeled` 只提供五元组级别的连接记录，没有进程 / 文件 / 套接字对象。
M-01 已经如实说明「IP 到 IP 的流量图不是系统级溯源图」。本模块在数据层把同一批
连接记录**投影**为一张异构（heterogeneous）溯源图，让后续的图分析至少具备
进程 / 套接字 / 文件三类实体及其关联边：

    节点类型
    --------
    host     主机 IP（真实，来自 conn.log）
    process  进程：客户端进程 `proc:<src_ip>:<proto>:client`；
             服务端进程 `proc:<dst_ip>:<proto>:<service>`（由端口/服务推断，inferred=1）
    socket   套接字：`sock:<ip>:<port>:<proto>`（真实，四元组端点）
    file     文件：`file:<dst_ip>:<service>`（conn.log 不含文件名，按文件传输类服务
             聚合推断，inferred=1）

    边类型
    ------
    SPAWNS        host --SPAWNS--> process
    CONNECTS_TO   process(client) --CONNECTS_TO--> socket(src)
                  socket(src) --CONNECTS_TO--> socket(dst)      （一条流）
    ACCEPTED_BY   socket(dst) --ACCEPTED_BY--> process(server)
    ACCESSES      process(server) --ACCESSES--> file

注意：`inferred=1` 的节点/边是**基于服务语义的推断**，不是操作系统级事实；
输出 CSV 里保留该列，下游消费时应如实展示。
"""

import csv
import json
import os
from collections import Counter

HETERO_NODE_TYPES = ("host", "process", "socket", "file")
HETERO_EDGE_TYPES = ("SPAWNS", "CONNECTS_TO", "ACCEPTED_BY", "ACCESSES")

HETERO_NODE_COLUMNS = [
    "node_id", "node_type", "name", "ip", "port", "proto", "inferred", "attrs",
]
HETERO_EDGE_COLUMNS = [
    "ts", "src_node", "dst_node", "edge_type",
    "src_ip", "dst_ip", "src_port", "dst_port", "proto", "label", "inferred",
]

# 会被投影出 file 节点的服务（conn.log 没有文件名，按服务聚合到目标主机）
FILE_SERVICES = {"ftp", "ftp-data", "smb", "http", "https", "nfs", "cifs"}


def _service_of(rec):
    service = str(rec.get("service") or "").strip().lower()
    if service in ("", "-", "(empty)"):
        port = rec.get("dst_port")
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = 0
        service = f"port-{port}" if port else "unknown"
    return service


def _proto_of(rec):
    proto = str(rec.get("proto") or "").strip().lower()
    return proto if proto and proto != "-" else "unknown"


class HeteroGraphWriter:
    """流式把连接记录投影成异构图 CSV（edges 流式写，nodes 汇总后写）。"""

    def __init__(self, out_dir):
        os.makedirs(out_dir, exist_ok=True)
        self.out_dir = out_dir
        self.nodes = {}
        self._static_edges = set()
        self._edge_counts = Counter()
        self._node_counts = Counter()
        self._edge_file = open(
            os.path.join(out_dir, "hetero_edges.csv"), "w", newline="", encoding="utf-8")
        self._edge_writer = csv.DictWriter(self._edge_file, fieldnames=HETERO_EDGE_COLUMNS)
        self._edge_writer.writeheader()
        self._edge_count = 0
        self._closed = False

    # ── 节点登记 ────────────────────────────────────────────────
    def _node(self, node_id, node_type, name, ip="", port="", proto="", inferred=0, attrs=None):
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "node_id": node_id,
                "node_type": node_type,
                "name": name,
                "ip": ip,
                "port": port,
                "proto": proto,
                "inferred": int(inferred),
                "attrs": json.dumps(attrs or {}, ensure_ascii=False, sort_keys=True),
            }
            self._node_counts[node_type] += 1
        return node_id

    def _edge(self, ts, src_node, dst_node, edge_type, rec, inferred=0):
        self._edge_writer.writerow({
            "ts": ts,
            "src_node": src_node,
            "dst_node": dst_node,
            "edge_type": edge_type,
            "src_ip": rec.get("src_ip", ""),
            "dst_ip": rec.get("dst_ip", ""),
            "src_port": rec.get("src_port", 0),
            "dst_port": rec.get("dst_port", 0),
            "proto": rec.get("proto", ""),
            "label": rec.get("label", "-"),
            "inferred": int(inferred),
        })
        self._edge_count += 1
        self._edge_counts[edge_type] += 1

    def _static_edge(self, ts, src_node, dst_node, edge_type, rec, inferred=0):
        key = (src_node, dst_node, edge_type)
        if key in self._static_edges:
            return
        self._static_edges.add(key)
        self._edge(ts, src_node, dst_node, edge_type, rec, inferred=inferred)

    # ── 单条流的投影 ────────────────────────────────────────────
    def add_flow(self, rec):
        src_ip = str(rec.get("src_ip", ""))
        dst_ip = str(rec.get("dst_ip", ""))
        if not src_ip or not dst_ip:
            return
        ts = rec.get("ts", 0)
        proto = _proto_of(rec)
        service = _service_of(rec)
        src_port = rec.get("src_port", 0)
        dst_port = rec.get("dst_port", 0)

        host_src = self._node(f"host:{src_ip}", "host", src_ip, ip=src_ip)
        host_dst = self._node(f"host:{dst_ip}", "host", dst_ip, ip=dst_ip)

        proc_src = self._node(
            f"proc:{src_ip}:{proto}:client", "process",
            f"client process on {src_ip}", ip=src_ip, proto=proto, inferred=1)
        proc_dst = self._node(
            f"proc:{dst_ip}:{proto}:{service}", "process",
            f"{service} service on {dst_ip}", ip=dst_ip, proto=proto,
            port=dst_port, inferred=1)

        sock_src = self._node(
            f"sock:{src_ip}:{src_port}:{proto}", "socket",
            f"{src_ip}:{src_port}/{proto}", ip=src_ip, port=src_port, proto=proto)
        sock_dst = self._node(
            f"sock:{dst_ip}:{dst_port}:{proto}", "socket",
            f"{dst_ip}:{dst_port}/{proto}", ip=dst_ip, port=dst_port, proto=proto)

        # 结构边（去重，只写一次）
        self._static_edge(ts, host_src, proc_src, "SPAWNS", rec, inferred=1)
        self._static_edge(ts, host_dst, proc_dst, "SPAWNS", rec, inferred=1)
        self._static_edge(ts, sock_dst, proc_dst, "ACCEPTED_BY", rec, inferred=1)

        # 流级边（每条流都写）
        self._edge(ts, proc_src, sock_src, "CONNECTS_TO", rec, inferred=0)
        self._edge(ts, sock_src, sock_dst, "CONNECTS_TO", rec, inferred=0)

        # 文件节点：仅文件传输类服务，按 (目标主机, 服务) 聚合推断
        if service in FILE_SERVICES and (rec.get("orig_bytes") or rec.get("resp_bytes")):
            file_node = self._node(
                f"file:{dst_ip}:{service}", "file",
                f"{service} artifact on {dst_ip}", ip=dst_ip, inferred=1,
                attrs={"service": service})
            self._static_edge(ts, proc_dst, file_node, "ACCESSES", rec, inferred=1)

    def close(self):
        if self._closed:
            return self.summary()
        self._edge_file.close()
        nodes_path = os.path.join(self.out_dir, "hetero_nodes.csv")
        with open(nodes_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=HETERO_NODE_COLUMNS)
            writer.writeheader()
            for node in self.nodes.values():
                writer.writerow(node)
        self._closed = True
        return self.summary()

    def summary(self):
        return {
            "graph_kind": "heterogeneous provenance projection (host/process/socket/file)",
            "nodes": int(len(self.nodes)),
            "edges": int(self._edge_count),
            "node_types": {k: int(self._node_counts.get(k, 0)) for k in HETERO_NODE_TYPES},
            "edge_types": {k: int(self._edge_counts.get(k, 0)) for k in HETERO_EDGE_TYPES},
            "inferred_node_types": ["process", "file"],
            "note": "process / file 节点由端口与服务的语义推断（conn.log 不含 OS 进程与文件名），"
                    "CSV 中以 inferred=1 标注；host / socket 来自真实四元组",
        }


def build_hetero_graph(records, out_dir):
    """便捷入口：消费记录迭代器，写出 hetero_nodes.csv / hetero_edges.csv 并返回摘要。"""
    writer = HeteroGraphWriter(out_dir)
    for rec in records:
        writer.add_flow(rec)
    return writer.close()


def load_hetero_summary(out_dir):
    """读取已写出的异构图并统计规模（用于校验 / 展示）。"""
    nodes_path = os.path.join(out_dir, "hetero_nodes.csv")
    edges_path = os.path.join(out_dir, "hetero_edges.csv")
    node_counts = Counter()
    edge_counts = Counter()
    node_ids = set()
    inferred_nodes = 0
    if os.path.exists(nodes_path):
        with open(nodes_path, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                node_counts[row["node_type"]] += 1
                node_ids.add(row["node_id"])
                if row.get("inferred") == "1":
                    inferred_nodes += 1
    edges = 0
    if os.path.exists(edges_path):
        with open(edges_path, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                edge_counts[row["edge_type"]] += 1
                edges += 1
    return {
        "nodes": len(node_ids),
        "edges": edges,
        "node_types": dict(node_counts),
        "edge_types": dict(edge_counts),
        "inferred_nodes": inferred_nodes,
    }
