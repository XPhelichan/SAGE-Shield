"""端到端验证：四个场景 + 幂等性 + 告警判据。"""
import json
import time

import requests

BASE = "http://127.0.0.1:8001"


def call(path, payload=None, timeout=300):
    if payload is None:
        return requests.get(BASE + path, timeout=timeout).json()
    return requests.post(BASE + path, json=payload, timeout=timeout).json()


def run_analysis():
    return call("/api/run_analysis", {})


def alerts():
    return call("/api/dataset/ThreatAlert")


print("=" * 74)
print("一、四个场景端到端验证")
print("=" * 74)

for scenario in ["mirai", "ransomware", "exfiltration", "darpa"]:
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
          f"(耗时 {time.time() - t0:.1f}s)")
    if m:
        print(f"  IoT-23 基准   Acc={m['accuracy']:.4f}  P={m['precision']:.4f}  "
              f"R={m['recall']:.4f}  F1={m['f1']:.4f}  AUC={m['roc_auc']}")
    if lm:
        print(f"  实时场景      {lm.get('flows')} 流 / 恶意 {lm.get('malicious_flows')} / "
              f"正常 {lm.get('benign_flows')}  fine_tuned={lm.get('fine_tuned')}")
        if lm.get("fine_tuned"):
            print(f"  实时留出集    Acc={lm['accuracy']:.4f}  P={lm['precision']:.4f}  "
                  f"R={lm['recall']:.4f}  F1={lm['f1']:.4f}")
    print(f"  告警判据      prob>={th.get('prob')} 且 out_degree>={th.get('min_out_degree')}")
    print(f"  新增告警 {found} 条 -> {flagged}")

print()
print("=" * 74)
print("二、幂等性：同一场景连续分析两次，告警不应重复累加")
print("=" * 74)
call("/api/generate_data", {"scenario": "mirai"})
r1 = run_analysis()
n1 = len(alerts())
r2 = run_analysis()
n2 = len(alerts())
print(f"  第一次: 新增 {r1['threats_found']} 条, 库内共 {n1} 条")
print(f"  第二次: 新增 {r2['threats_found']} 条, 库内共 {n2} 条")
print(f"  结论: {'PASS 无重复' if n2 == n1 and r2['threats_found'] == 0 else 'FAIL 重复累加'}")

print()
print("=" * 74)
print("三、模型驱动校验：告警 IP 必须来自模型判定，而不是阈值规则")
print("=" * 74)
res = run_analysis()
out = res["model_output"]
import re
hit_line = [l for l in out.splitlines() if "告警判据" in l or "命中" in l]
for l in hit_line:
    print("  " + l.strip())
probs = [l.strip() for l in out.splitlines() if "恶意流占比" in l and "%" in l]
for p in probs:
    print("  " + p)
