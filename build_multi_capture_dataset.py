"""M-23：多 capture 训练集构建 CLI（目标 ≥ 50 万条边）

用法：
    # 合并多个 capture（真实边数足够时不做合成）
    python build_multi_capture_dataset.py --captures captures/*/conn.log.labeled \
        --out-dir iot_graph_data/multi --min-edges 500000

    # 真实 capture 不足 50 万条时，允许在真实模板上做确定性合成补足
    python build_multi_capture_dataset.py --captures iot_graph_data/iot23_sample.labeled \
        --out-dir iot_graph_data/multi --min-edges 500000 --allow-synthetic

输出：
    iot_graph_data/multi/edges.csv       训练边表（带 ts / capture / synthetic 列）
    iot_graph_data/multi/nodes.csv       节点表
    iot_graph_data/multi/graph_meta.json 规模与真实/合成比例说明
"""

import argparse
import sys

from parse_iot23_to_graph import build_multi_capture_dataset


def main():
    parser = argparse.ArgumentParser(description="多 capture 训练集构建（M-23）")
    parser.add_argument("--captures", required=True, nargs="+",
                        help="一个或多个 conn.log.labeled（支持目录 / glob）")
    parser.add_argument("--out-dir", default="iot_graph_data/multi")
    parser.add_argument("--min-edges", type=int, default=500000)
    parser.add_argument("--allow-synthetic", action="store_true",
                        help="真实 capture 不足 min-edges 时用确定性合成补足")
    parser.add_argument("--limit-per-file", type=int, default=0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--emit-hetero", action="store_true")
    args = parser.parse_args()

    try:
        meta = build_multi_capture_dataset(
            args.captures, args.out_dir,
            min_edges=args.min_edges,
            allow_synthetic=args.allow_synthetic,
            seed=args.seed,
            limit_per_file=args.limit_per_file,
            emit_hetero=args.emit_hetero,
        )
    except Exception as exc:
        print(f"[-] 构建失败: {exc}", flush=True)
        return 1

    counts = meta["counts"]
    print(f"[+] 训练集写出到 {args.out_dir}", flush=True)
    print(f"    节点 {counts['nodes']} / 边 {counts['edges']} "
          f"(真实 {counts['real_edges']} + 合成 {counts['synthetic_edges']})", flush=True)
    print(f"    恶意流 {counts['malicious_edges']} / 目标 min_edges={meta['min_edges']} "
          f"/ 达标={meta['meets_min_edges']}", flush=True)
    if meta["synthetic_augmented"]:
        print("[!] 含确定性合成数据（synthetic=1），仅用于规模压力测试；"
              "指标报告请以真实 capture 为准", flush=True)
    if not meta["meets_min_edges"]:
        print("[!] 未达到 min_edges：请提供更多 capture 或加 --allow-synthetic", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
