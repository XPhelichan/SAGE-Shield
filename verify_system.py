"""端到端验证：四个场景 + 幂等性与告警更新 + 隔离保留恶意事实 + 拓扑一致性 + 节点流量统计。"""
import sys
import time

import requests

BASE = "http://127.0.0.1:8001"

EXPECTED_ATTACKERS = {
    "mirai": {"185.11.23.4", "192.168.1.101", "192.168.1.105"},
    "ransomware": {"82.14.77.9", "10.0.0.15", "192.168.1.200"},
    "exfiltration": {"192.168.1.110"},
    "darpa": {"172.16.0.22", "10.0.0.2", "10.0.0.1"},
}

FAILURES = []


def check(condition, message):
    if not condition:
        FAILURES.append(message)
        print(f"  [FAIL] {message}")
    else:
        print(f"  [PASS] {message}")


def call(path, payload=None, timeout=300):
    if payload is None:
        resp = requests.get(BASE + path, timeout=timeout)
    else:
        resp = requests.post(BASE + path, json=payload, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def run_analysis():
    return call("/api/run_analysis", {})


def alerts():
    return call("/api/dataset/ThreatAlert")


def main():
    print("=" * 74)
    print("一、四个场景端到端验证")
    print("=" * 74)

    for scenario, expected_ips in EXPECTED_ATTACKERS.items():
        t0 = time.time()
        gen = call("/api/generate_data", {"scenario": scenario})
        after_gen = len(alerts())

        res = run_analysis()
        th = res.get("thresholds", {})
        m = res.get("metrics") or {}
        lm = res.get("live_metrics") or {}
        found = res.get("threats_found")
        flagged = [a["malicious_ip"] for a in alerts()]

        print(f"\n[{scenario}] generate={gen['status']}  注入后告警数={after_gen} "
              f"from_cache={res.get('from_cache')} (耗时 {time.time() - t0:.1f}s)")
        if m:
            print(f"  IoT-23 基准   Acc={m['accuracy']:.4f}  P={m['precision']:.4f}  "
                  f"R={m['recall']:.4f}  F1={m['f1']:.4f}  AUC={m['roc_auc']}  "
                  f"PR-AUC={m.get('pr_auc')}  MCC={m.get('mcc')}")
            print(f"  切分策略      {((res.get('extra') or {}).get('split_strategy') or {}).get('strategy', 'n/a')}"
                  f"  早停轮次={m.get('best_epoch')}/{m.get('epochs_run')}")
        if lm:
            print(f"  实时场景      {lm.get('flows')} 流 / 伪标签恶意 {lm.get('malicious_flows')} / "
                  f"正常 {lm.get('benign_flows')}  fine_tuned={lm.get('fine_tuned')}")
            if lm.get("fine_tuned") and "accuracy" in lm:
                print(f"  实时留出集(伪标签一致性) Acc={lm['accuracy']:.4f}  P={lm['precision']:.4f}  "
                      f"R={lm['recall']:.4f}  F1={lm['f1']:.4f}")
        print(f"  告警判据      evidence>={th.get('prob')} 且 out_degree>={th.get('min_out_degree')}")
        print(f"  新增告警 {found} 条 -> {flagged}  推导链 {res.get('inferred_chains', 0)} 条")

        check(gen.get("status") == "success", f"{scenario}: 场景注入成功")
        check(after_gen == 0, f"{scenario}: 注入后初始告警数应为 0 (实际 {after_gen})")
        check(bool(m) and m.get("f1", 0) >= 0.90, f"{scenario}: IoT-23 基准 F1 >= 0.90 (实际 {m.get('f1')})")
        check(bool(m) and m.get("pr_auc") is not None and m.get("mcc") is not None,
              f"{scenario}: 指标含 PR-AUC 与 MCC (PR-AUC={m.get('pr_auc')}, MCC={m.get('mcc')})")
        check(set(flagged) == expected_ips,
              f"{scenario}: 命中集合匹配预期 {sorted(expected_ips)} (实际 {sorted(flagged)})")
        check(found == len(expected_ips),
              f"{scenario}: 新增告警数 == {len(expected_ips)} (实际 {found})")
        check(res.get("inferred_chains", 0) >= 1,
              f"{scenario}: 模型由图推导出攻击链 (实际 {res.get('inferred_chains', 0)} 条)")

        # 校验拓扑边端点均在节点集合中 (B-07)
        topo = call("/api/topology")
        node_ids = {n["id"] for n in topo.get("nodes", [])}
        dangling = [e for e in topo.get("edges", [])
                    if e["from"] not in node_ids or e["to"] not in node_ids]
        check(len(dangling) == 0, f"{scenario}: 拓扑无悬空边 (节点 {len(node_ids)} / 边 {len(topo.get('edges', []))})")

    print()
    print("=" * 74)
    print("二、幂等性与二次命中更新：连续分析两次不重复累加，且刷新已有告警")
    print("=" * 74)
    call("/api/generate_data", {"scenario": "mirai"})
    r1 = run_analysis()
    a1 = alerts()
    n1 = len(a1)
    r2 = run_analysis()
    a2 = alerts()
    n2 = len(a2)
    print(f"  第一次: 新增 {r1['threats_found']} 条, 更新 {r1.get('alerts_updated', 0)} 条, 库内共 {n1} 条")
    print(f"  第二次: 新增 {r2['threats_found']} 条, 更新 {r2.get('alerts_updated', 0)} 条, 库内共 {n2} 条")
    check(n2 == n1 and r2["threats_found"] == 0, "第二次分析无重复新增告警")
    check(r2.get("alerts_updated", 0) == n1, f"第二次命中刷新了全部 {n1} 条已有告警")
    check(r2.get("from_cache") is True, "第二次分析命中静态模型缓存")

    print()
    print("=" * 74)
    print("三、隔离与节点流量校验 (B-04 / B-06)")
    print("=" * 74)
    target_ip = "192.168.1.101"
    mit = call("/api/mitigate", {"ip_address": target_ip})
    info = call(f"/api/node_info/{target_ip}")
    stats = call("/api/dashboard_stats")
    check(mit.get("status") == "success", f"隔离 {target_ip} 成功")
    check(info.get("is_quarantined") is True and info.get("is_malicious") is True,
          f"隔离后 {target_ip} 仍保留 is_malicious=True 且 is_quarantined=True")
    check(stats.get("malicious_nodes") == len(EXPECTED_ATTACKERS["mirai"]) - 1,
          f"大屏未隔离恶意设备数应为 2 (实际 {stats.get('malicious_nodes')})")
    check(info.get("in_bytes", 0) > 0 and info.get("out_bytes", 0) > 0,
          f"node_info 入向/出向流量均大于 0 (in={info.get('in_bytes')}, out={info.get('out_bytes')})")

    print()
    print("=" * 74)
    print("四、模型驱动校验：告警 IP 来自模型判定")
    print("=" * 74)
    out = r2["model_output"]
    hit_line = [l for l in out.splitlines() if "告警判据" in l or "命中" in l]
    for l in hit_line:
        print("  " + l.strip())
    probs = [l.strip() for l in out.splitlines() if "证据强度" in l and "%" in l]
    for p in probs:
        print("  " + p)
    check(len(probs) == len(EXPECTED_ATTACKERS["mirai"]),
          f"日志中输出了 {len(EXPECTED_ATTACKERS['mirai'])} 台命中设备的证据强度")

    print()
    print("=" * 74)
    if FAILURES:
        print(f"总计失败 {len(FAILURES)} 项:")
        for msg in FAILURES:
            print(f"  - {msg}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
