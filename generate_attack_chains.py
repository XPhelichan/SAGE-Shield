import csv
import datetime
import os
import random
from sqlalchemy.orm import Session
from database import SessionLocal, engine, Base
from database import DeviceNode, TrafficLog, ThreatAlert, AttackChain

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MOCK_CSV_DIR = os.path.join(BASE_DIR, "iot_graph_data", "mock")

SCENARIO_SEEDS = {
    "mirai": 42,
    "ransomware": 43,
    "exfiltration": 44,
    "darpa": 45,
}


def generate_chains(scenario="mirai", seed=None):
    rng_seed = SCENARIO_SEEDS.get(scenario, 42) if seed is None else seed
    rng = random.Random(rng_seed)
    print(f"[*] Rebuilding Database Schema for scenario: {scenario} (seed={rng_seed})...")
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    # Soft reset instead of dropping tables
    db.query(ThreatAlert).delete()
    db.query(AttackChain).delete()
    db.query(TrafficLog).delete()
    db.query(DeviceNode).delete()
    db.commit()
    
    # 家庭内网标准设备集：与前端 3D 全息舱的 10 个机位一一对应，
    # 这样房间里的每台设备都能查到真实流量与态势数据。
    HOME_DEVICES = [
        ("192.168.1.1",   "Gateway Router"),
        ("192.168.1.101", "Security Camera (门口)"),
        ("192.168.1.102", "Security Camera (客厅)"),
        ("192.168.1.103", "Smart Thermostat"),
        ("192.168.1.104", "Smart Door Lock"),
        ("192.168.1.105", "Smart TV"),
        ("192.168.1.106", "Smart Speaker"),
        ("192.168.1.107", "Smoke Sensor"),
        ("192.168.1.108", "Smart Light"),
        ("192.168.1.109", "Smart Fridge"),
    ]

    nodes = [{"ip": ip, "type": t} for ip, t in HOME_DEVICES]

    # 本场景中「已知是攻击者 / 已被控」的 IP。用于：
    #   1) 背景良性流量必须绕开它们，否则监督标签会被污染
    #   2) 图神经网络域自适应时作为边标签来源
    if scenario == "darpa":
        nodes.extend([
            {"ip": "10.0.0.1",   "type": "Host Process Node (nginx)"},
            {"ip": "10.0.0.2",   "type": "Host Process Node (sshd)"},
            {"ip": "10.0.0.5",   "type": "File System Node (/etc/passwd)"},
            {"ip": "10.0.0.8",   "type": "Network Socket Node"},
            {"ip": "172.16.0.22","type": "APT Lateral Pivot"},
            {"ip": "198.51.100.9","type": "External C2 Server (DARPA TC)"},
        ])
        attackers = {"172.16.0.22", "10.0.0.2", "10.0.0.1"}
    elif scenario == "mirai":
        nodes.extend([
            {"ip": "192.168.1.101", "type": "Compromised Camera (Mirai)"},
            {"ip": "192.168.1.105", "type": "Compromised Smart TV (Mirai)"},
            {"ip": "185.11.23.4", "type": "External Attacker (Mirai)"},
            {"ip": "203.0.113.50", "type": "Malicious C2 Server"}
        ])
        attackers = {"185.11.23.4", "192.168.1.101", "192.168.1.105"}
    elif scenario == "ransomware":
        nodes.extend([
            {"ip": "10.0.0.15", "type": "Guest Wi-Fi Phone"},
            {"ip": "192.168.1.200", "type": "User Home PC"},
            {"ip": "192.168.1.250", "type": "Synology NAS"},
            {"ip": "82.14.77.9", "type": "Dark Web Actor"}
        ])
        attackers = {"82.14.77.9", "10.0.0.15", "192.168.1.200"}
    elif scenario == "exfiltration":
        nodes.extend([
            {"ip": "192.168.1.110", "type": "Compromised Smart TV"},
            {"ip": "192.168.1.250", "type": "Synology NAS"},
            {"ip": "45.33.22.11", "type": "Data Exfiltration Drop"}
        ])
        attackers = {"192.168.1.110"}
    else:
        attackers = set()

    # 按 IP 去重：场景扩展里的条目可以覆盖标准设备集里的类型描述
    _node_map = {}
    for _n in nodes:
        _node_map[_n["ip"]] = _n["type"]
    nodes = [{"ip": ip, "type": t} for ip, t in _node_map.items()]

    for n in nodes:
        db.add(DeviceNode(ip_address=n["ip"], device_type=n["type"]))
    db.commit()
    
    # Generate Normal Background Traffic
    # 关键：良性背景流量的收发双方都必须是「非攻击者」，
    # 否则攻击者发出的正常流量会被误标为恶意，污染监督信号。
    benign_ips = [n["ip"] for n in nodes
                  if (n["ip"].startswith("192") or n["ip"].startswith("10.0"))
                  and n["ip"] not in attackers]
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) \
        - datetime.timedelta(hours=2)
    
    for _ in range(320):
        if len(benign_ips) < 2: break
        src = rng.choice(benign_ips)
        dst = rng.choice(benign_ips)
        if src == dst: continue
        db.add(TrafficLog(
            timestamp=now + datetime.timedelta(seconds=rng.randint(1, 4000)),
            src_ip=src, dst_ip=dst,
            src_port=rng.randint(10000, 60000), dst_port=rng.choice([80, 443, 53]),
            proto=rng.choice(["TCP", "UDP"]), duration=rng.uniform(0.1, 5.0),
            orig_bytes=rng.randint(100, 5000), resp_bytes=rng.randint(100, 15000)
        ))
    db.commit()

    # 扫描端口池：真实 Mirai 会横扫嵌入式设备的常见端口
    SCAN_PORTS = [21, 22, 23, 25, 53, 80, 111, 135, 139, 443, 445, 993, 995,
                  1433, 161, 1900, 2323, 3306, 3389, 5555, 6379, 7547, 8080, 8443]

    def inject_chain(chain_name, steps, start_time_offset_min):
        """注入一条攻击链。

        每一步除写入 AttackChain 事实外，还会产生一批「多端口、极小载荷、亚秒级」的
        扫描型流量。这与 IoT-23 中真实 botnet 横向扫描的统计特征同构，
        这样在 IoT-23 上训练出的判别边界才能迁移到本演示场景。
        """
        base_time = now + datetime.timedelta(minutes=start_time_offset_min)
        for attacker, target, attack_type, step, dport, proto in steps:
            base_time += datetime.timedelta(seconds=rng.randint(10, 60))

            # ① 攻击链事实（供溯源图 / 横向移动展示）
            # source=ground_truth 明确标记「这是场景脚本注入的事实」，
            # 只能用于评测对照；模型自己推导的链走 source=inferred（M-11）。
            db.add(AttackChain(
                chain_name=chain_name, step_order=step, attacker_ip=attacker,
                target_ip=target, attack_type=attack_type, timestamp=base_time,
                source="ground_truth",
            ))

            # ② 扫描突发：端口发散、零字节、亚秒时长
            burst = rng.randint(28, 48)
            for k in range(burst):
                db.add(TrafficLog(
                    timestamp=base_time + datetime.timedelta(milliseconds=k * 37),
                    src_ip=attacker, dst_ip=target,
                    src_port=rng.randint(30000, 60000),
                    dst_port=rng.choice(SCAN_PORTS),
                    proto="tcp",
                    duration=round(rng.uniform(0.0, 0.45), 6),
                    orig_bytes=rng.randint(0, 120),
                    resp_bytes=rng.randint(0, 40),
                ))

            # ③ 该步骤的落地动作（真实字节量，区别于扫描）
            db.add(TrafficLog(
                timestamp=base_time + datetime.timedelta(seconds=30),
                src_ip=attacker, dst_ip=target,
                src_port=rng.randint(30000, 60000), dst_port=dport,
                proto=proto,
                duration=round(rng.uniform(0.2, 3.0), 6),
                orig_bytes=rng.randint(200, 2400),
                resp_bytes=rng.randint(100, 900),
            ))

    # Inject chosen scenario
    if scenario == "mirai":
        chain1 = [
            ("185.11.23.4", "192.168.1.101", "Initial Access: Telnet Brute", 1, 23, "TCP"),
            ("185.11.23.4", "192.168.1.101", "Execution: Payload DL", 2, 80, "TCP"),
            ("192.168.1.101", "192.168.1.1", "Lateral Move: Enum", 3, 443, "TCP"),
            ("192.168.1.101", "192.168.1.105", "Lateral Move: ADB", 4, 5555, "TCP"),
            ("192.168.1.105", "203.0.113.50", "C2 Beaconing", 5, 443, "TCP")
        ]
        inject_chain("APT32-IoT Mirai Variant", chain1, 20)
        
    elif scenario == "ransomware":
        chain2 = [
            ("82.14.77.9", "10.0.0.15", "Initial Access: Phishing", 1, 443, "TCP"),
            ("10.0.0.15", "192.168.1.200", "Lateral: Zero-Logon", 2, 445, "TCP"),
            ("192.168.1.200", "192.168.1.250", "Impact: NAS Encryption", 3, 445, "TCP")
        ]
        inject_chain("LockBit Ransomware Spread", chain2, 20)
        
    elif scenario == "exfiltration":
        chain3 = [
            ("192.168.1.110", "192.168.1.250", "Collection: SMB Scrape", 1, 445, "TCP"),
            ("192.168.1.110", "45.33.22.11", "Exfil: DNS Tunneling", 2, 53, "UDP")
        ]
        inject_chain("Stealth Data Exfiltration", chain3, 20)
        
    db.commit()
    
    # Inject DARPA TC chain
    if scenario == "darpa":
        chain4 = [
            ("172.16.0.22", "10.0.0.2",    "Initial Access: SSH Exploit", 1, 22,  "TCP"),
            ("172.16.0.22", "10.0.0.5",    "Discovery: /etc/passwd Read", 2, 0,   "TCP"),
            ("10.0.0.2",    "10.0.0.1",    "Lateral Move: Process Inject",3, 8080,"TCP"),
            ("10.0.0.1",    "198.51.100.9","Exfil: Encrypted C2 Beacon",  4, 443, "TCP"),
        ]
        inject_chain("DARPA TC APT Provenance Chain", chain4, 15)

    # 依据真实入库流量重算节点度数，不再依赖随机加成。
    # 注意：SessionLocal 配置了 autoflush=False，必须先 commit 把上面
    # 注入的流量真正落库，否则这里 count() 只能看到已提交的行，
    # 攻击者的出度会被算成 0，后续「高活跃」告警闸门就会误挡。
    db.commit()
    for dev in db.query(DeviceNode).all():
        dev.out_degree = db.query(TrafficLog).filter(
            TrafficLog.src_ip == dev.ip_address).count()
        dev.in_degree = db.query(TrafficLog).filter(
            TrafficLog.dst_ip == dev.ip_address).count()
    db.commit()

    # 说明：此处不再预置 ThreatAlert。
    # 告警必须由 GraphSAGE 推理结果产生（见 app.py /api/run_analysis），
    # 场景生成只负责铺「流量 + 攻击链事实」，不预先写结论。
    
    print(f"[+] Successfully generated {scenario} dataset.")
    
    # --- AUTO EXPORT TO CSV ---
    print(f"[*] Exporting Database state to pure CSV format...")
    os.makedirs(MOCK_CSV_DIR, exist_ok=True)

    conn = engine.raw_connection()
    try:
        cursor = conn.cursor()

        tables_to_export = {
            "nodes.csv": "device_nodes",
            "traffic.csv": "traffic_logs",
            "alerts.csv": "threat_alerts",
            "attack_chains.csv": "attack_chains"
        }

        for filename, table in tables_to_export.items():
            cursor.execute(f"SELECT * FROM {table}")
            columns = [description[0] for description in cursor.description]
            data = cursor.fetchall()

            filepath = os.path.join(MOCK_CSV_DIR, filename)
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(columns)
                writer.writerows(data)
    finally:
        conn.close()
        db.close()

    print(f"[+] CSV mirror files securely written to: {MOCK_CSV_DIR}")

if __name__ == "__main__":
    import sys
    arg = sys.argv[1] if len(sys.argv) > 1 else "mirai"
    generate_chains(arg)
