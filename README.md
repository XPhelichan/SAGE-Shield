# SAGE-Shield · 基于溯源图与 GraphSAGE 的智能家居 IoT 安全防护系统

面向智能家居边缘网络的**实时流量监控 + 图神经网络零日异常检测**平台。
后端用 FastAPI 沉淀设备-流量图，模型侧用两层 GraphSAGE 编码器 + 流量级边分类头，
在 IoT-23 溯源图上训练后以归纳式（inductive）方式对家庭场景做域自适应微调与推理，
前端是一套赛博风格的态势感知大屏，含 3D 智慧家居全息舱。

> 本仓库只包含**运行所需的代码与数据**，克隆后按下面三步即可跑起完整演示。

---

## 一、环境要求

| 项目 | 要求 |
|------|------|
| Python | 3.10 及以上（本项目在 3.12 / 3.14 上验证） |
| 内存 | 建议 ≥ 4 GB（训练图 8771 节点 / 15000 条流） |
| 显卡 | 不需要，CPU 训练即可（120 epoch 约 5–20 秒，取决于 CPU） |
| 网络 | 启动与演示**完全离线**，前端字体、图表、图可视化均已本地化 |

---

## 二、快速启动

### 1. 克隆仓库

```bash
git clone https://github.com/XPhelichan/SAGE-Shield.git
cd SAGE-Shield
```

### 2. 安装依赖

推荐用虚拟环境，避免和系统 Python 的包互相污染：

```bash
# Windows (PowerShell / CMD)
python -m venv .venv
.venv\Scripts\activate

# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```

如果需要**体积更小的 CPU 版 PyTorch**（默认会装 CUDA 版，几百 MB 到 2 GB）：

```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
```

### 3. 启动服务

在**项目根目录**执行下面任意一种：

```bash
python run_server.py
```

```bash
python -m uvicorn app:app --host 127.0.0.1 --port 8001
```

两种方式等价，`run_server.py` 额外做了工作目录固定和缺包提示。

然后浏览器打开 <http://127.0.0.1:8001> 。

> ⚠️ **必须在项目根目录启动。**
> `database.py` 用的是相对路径 `sqlite:///./iot_security.db`，
> 换到别的目录启动会在那里新建一个空库，表现为「大屏全是 0」。
> 用 `python run_server.py` 启动则不受影响，它自己会切目录。

---

## 三、首次使用（三步看到完整效果）

仓库**不包含** `iot_security.db`（运行时产物，已在 `.gitignore` 中），
所以刚启动时是一个空库，大屏数值全为 0 —— 这是正常的，不是故障。

按下面三步走：

1. **注入场景数据**
   左侧导航下方的 **「靶场兵棋推演控制台」** → 选择场景
   （`APT Mirai 僵尸网络` / `LockBit 勒索传播` / `DNS 隐蔽发包泄露` / `DARPA TC 溯源图迁移`）
   → 点击 **「注入上述专属数据集」**。

   这一步只铺「流量 + 攻击链事实」，**不写任何告警**（注入后告警数应为 0），
   用来证明后面命中的设备确实是模型算出来的，而不是预置的。

2. **激活 AI 深度防御扫描**
   点击 **「激活 AI 深度防御扫描」**。
   后端会拉起 `vm_main_remote.py` 子进程：IoT-23 上静态训练 → 当前场景域自适应微调 → 归纳式推理，
   训练日志、实测指标、命中设备会实时打到 **「本地边缘日志」** 页面。

3. **查看结果**
   - 「总览指挥舱」：告警面板、设备健康度、吞吐时序
   - 「活跃威胁捕获」：高危设备列表与攻击链
   - 「智慧家居全息舱」：被判定为攻击者的设备变红抖动，点击可下达隔离指令

> 四个场景的参考结果（同机实测）：注入后告警 0 条；扫描后 Mirai 3 台 / LockBit 3 台 /
> 数据泄露 1 台 / DARPA 3 台命中，误报 0 台。

---

## 四、目录结构

```
SAGE-Shield/
├── app.py                      # FastAPI 后端：所有 HTTP 接口 + 告警判定策略
├── database.py                 # SQLite ORM 模型（流量边 / 设备节点 / 告警 / 攻击链）
├── vm_main_remote.py           # GraphSAGE 训练 + 域自适应 + 推理（模型实现主体）
├── vm_main.py                  # 兼容旧入口，仅转发到 vm_main_remote.main()
├── generate_attack_chains.py   # 四类攻击场景生成（流量 + 攻击链 + CSV 镜像导出）
├── parse_iot23_to_graph.py     # Zeek conn.log.labeled -> 图数据集（保留 ts + 图语义元数据）
├── hetero_graph.py             # 异构溯源图投影（host/process/socket/file 节点，M-12）
├── build_multi_capture_dataset.py # 多 capture 训练集构建（目标 ≥50 万条边，M-23）
├── run_server.py               # 启动入口（固定工作目录 + 校验 uvicorn）
├── verify_system.py            # 端到端自检脚本（四场景 + 幂等性 + 判定链路）
├── mock_streamer.py            # 流量回放器：把 CSV 逐条 POST 到 /api/traffic，模拟实时流量
├── requirements.txt
├── static/                     # 前端单页应用（全部资源本地化，断网可用）
│   ├── index.html              # 页面骨架 + 7 个视图 + 场景控制台
│   ├── main.js                 # 导航路由、图表、各视图数据拉取
│   ├── style.css               # 主样式
│   ├── room3d.js / room3d.css  # 3D 智慧家居全息舱
│   ├── fonts/                  # Orbitron + boxicons 字体文件
│   └── vendor/                 # Chart.js、vis-network、boxicons 的本地副本
└── iot_graph_data/
    ├── nodes.csv               # 训练图节点表（IoT-23 子图，8771 个节点）
    ├── edges.csv               # 训练图边表（15000 条流，带 Malicious/Benign 标签）
    └── mock/                   # 运行期由场景生成器写出，不入库（仅保留目录）
```

**运行时自动生成、不入库的文件**：`iot_security.db`、`analysis_result.json`、
`model_cache.pt`、`model_registry/`、`iot_graph_data/mock/*.csv`、
`iot_graph_data/multi/`、`__pycache__/`。

---

## 五、可调参数

告警判定需要**同时**满足两个条件，缺一不可：

```text
① 该设备「出边恶意证据强度」≥ SAGE_PROB_THRESHOLD   （最强 3 条出边概率的均值）
② 该设备「出向连接数」      ≥ SAGE_MIN_OUT_DEGREE   （即"高活跃"）
```

只满足 ② 的是普通枢纽设备，只满足 ① 的是低活动噪声，两者叠加才能挑出
「正在主动发起恶意行为」的设备。默认 `0.5` 和 `5`，可用环境变量覆盖：

```powershell
# Windows PowerShell
$env:SAGE_PROB_THRESHOLD="0.6"
$env:SAGE_MIN_OUT_DEGREE="8"
python run_server.py
```

```bash
# macOS / Linux
export SAGE_PROB_THRESHOLD=0.6
export SAGE_MIN_OUT_DEGREE=8
python run_server.py
```

---

## 六、接口一览

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/` | 主页面 |
| GET | `/api/health` | 健康检查（DB、uptime、模型缓存、最新模型版本、schema 版本） |
| GET | `/api/dashboard_stats` | 大屏总览指标 |
| POST | `/api/traffic` | 接收单条流量（`mock_streamer.py` 走这个接口） |
| POST | `/api/traffic/bulk` | 批量写入流量（单事务，最多 1000 条） |
| POST | `/api/predict` | 单条流在线推理（M-19）：返回原始/校准概率、风险等级与特征解释 |
| POST | `/api/generate_data` | 注入场景，body `{"scenario":"mirai\|ransomware\|exfiltration\|darpa"}` |
| POST | `/api/run_analysis` | 触发一次训练 + 推理 + 告警落库（耗时较长，前端已做等待态） |
| GET | `/api/topology` | 拓扑图节点与边 |
| GET | `/api/threat_types` | 告警按签名聚合（饼图） |
| GET | `/api/attack_chains` | 攻击链步骤（`source=ground_truth` 注入 / `inferred` 重建） |
| POST | `/api/attack_chains/reconstruct` | 按需从流量日志重建攻击链（M-22） |
| GET | `/api/logs` | 边缘侧日志流 |
| GET | `/api/node_info/{ip}` | 单设备详情（3D 全息舱用） |
| GET | `/api/dataset/{表名}` | SQL 观测页，表名 `DeviceNode`/`TrafficLog`/`ThreatAlert`/`AttackChain` |
| POST | `/api/mitigate` | 隔离设备，body `{"ip_address":"192.168.1.101"}` |

---

## 七、模型与数据说明

**数据**：`iot_graph_data/` 是从 IoT-23 数据集（Zeek `conn.log.labeled`）抽取的子图，
8771 个 IP 节点 / 15000 条连接流，恶意流 8308 条、良性流 6692 条。

> 仓库里这份 CSV 是预生成产物，**没有 `ts` 列**，因此时间特征默认关闭。
> 想启用时间特征（到达间隔 / 10 秒突发量 / 时段循环编码），用原始 conn.log 重新生成：
>
> ```bash
> python parse_iot23_to_graph.py --input conn.log.labeled --out-dir iot_graph_data
> ```

**图的语义**：这是「主机交互流量图」，不是系统级溯源图——`conn.log` 只有五元组，
没有进程 / 文件 / 套接字节点。节点是主机 IP（带内网 / 外网 / 网关角色特征），
边是一次连接流，服务语义挂在边上（端口分桶）。`analysis_result.json` 的
`graph.graph_kind` / `graph.limitations` 会如实标注这一点。
需要 host↔service 二分投影时加 `--emit-service-graph`。

**为什么监督放在「边」而不是「节点」**：这份抓包里只有 1 台被控主机
（`192.168.100.103`）向 2915 个目标横向扫描，按 IP 打标签只能得到 `1 / 8771` 的正样本，
节点分类根本训不动。数据集真正提供的标签是**每条连接流**的 `Malicious / Benign`，
所以监督放在边级，节点恶意分由出边证据聚合得到（"谁在发恶意流量，谁就是攻击者"）。

**特征**：
- **节点（14 维）**：出入度、字节均值、时长、端口发散度、TCP/UDP 占比、主机角色
  （内网 / 外网 / 网关）+ 目的端口熵、源端口熵（M-17）
- **流量级（21 维；数据带 `ts` 时 30 维）**：单流字节 / 时长 / 协议 + 12 类端口服务
  分桶 one-hot（M-06）+ 端口分段 one-hot（well-known / registered / ephemeral）与
  端口稀有度（M-17）；带 `ts` 时追加 4 维基础时间特征（到达间隔、10 秒突发、时段
  sin/cos，M-10）+ 5 维滑窗特征（60 秒源速率 / 同对速率、10s/60s 突发比、到达间隔
  变异系数、周期性，M-16）
- **归一化（M-05）**：只用训练集拟合 median/IQR，分母取 `max(IQR, std)` 防止稀疏
  列 z 值爆炸，z 限幅 ±8；原始值越界比例作为 `feature_drift` 上报
- 端口是类别量，不做 `log1p` 连续化；训练图与实时图共用 `build_graph()` 同一实现

**链路**：

```text
① 静态训练   IoT-23 图 → 有向 GraphSAGE 编码器 + 边分类头 → 真实测试集指标
             · 切分：优先按时间；无 ts 时按主机分组（源隔离优先，源唯一则按受害主机分组）
             · 早停：验证集 PR-AUC（持平则用 0.5 阈值下的验证 F1 破平），patience=20
             · 置信度校准：验证集拟合温度 T，报告测试集 ECE before/after（M-21）
             · 附加评测（同一切分）：
               - 跨主机归纳式切分 cross_host_inductive：未见主机不进训练子图（M-13）
               - 无监督/开集分支：只用正常流拟合 AE 与 OneClassSVM（M-14）
               - 基线对照：GBDT（LightGBM/HistGB）、纯 MLP、去边特征 GNN（M-15）
② 域自适应   当前场景流量图 + 攻击链派生的伪标签 → 直推式微调 40 epoch
             （这不是评测：留出集一致性只作参考，标签来自注入链，非独立真值）
③ 归纳推理   对实时库中每台设备打分：节点分 = 最强 3 条出边概率的均值（top-k 证据强度）
             · 边级可解释性：关键流（梯度显著性 top 特征）与关键邻居（M-20）
④ 告警判定   证据强度 ≥ 阈值 且 出向连接 ≥ 下限
⑤ 攻击链重建 app.py 从 traffic_logs + 告警种子按时间与端口风险重建（M-22）
             source=ground_truth 是脚本注入的评测对照；source=inferred 是重建结果
⑥ 模型版本   model_registry/manifest.json + model_<version>.pt（静态基准 + 适配版，M-18）
             /api/predict 使用最新版本做单条流在线推理（M-19）
```

同机参考指标（CPU，按受害主机分组切分，杜绝同主机泄漏）：

| 评测 | 结果 |
|------|------|
| 静态基准（测试集 3000 条流） | Acc `1.0000` / F1 `1.0000` / PR-AUC `1.0000` / MCC `1.0000` / ECE `0.0278 → 0.0163` |
| 跨主机归纳（1759 台未见主机，3000 条流） | Acc `0.9990` / F1 `0.9991` / PR-AUC `0.9999` / MCC `0.9979` |
| 基线 GBDT（LightGBM 兼容） | F1 `1.0000` / PR-AUC `1.0000` |
| 基线 纯 MLP（无图结构） | F1 `0.9988` / PR-AUC `1.0000` |
| 基线 去边特征 GNN | F1 `0.9475` / PR-AUC `0.9330` |
| 无监督开集 AE / OC-SVM | PR-AUC `0.7529` / `0.7225` |

> 说明：IoT-23 样本只有一台扫描源，加入端口熵 / 稀有度后静态指标接近上限，
> 这是数据集本身容易而非模型万能；跨主机归纳与实时留出集更接近真实泛化水平。
> 早期版本的 `F1 ≈ 0.99` 来自「按边随机切分」（同一主机跨集泄漏），已修正为
> 主机分组切分；实时场景由直推式微调适配后命中 3/3/1/3 台设备。

**异构溯源图投影（M-12）**：

```bash
python parse_iot23_to_graph.py --input conn.log.labeled --out-dir iot_graph_data --emit-hetero
# 产出 hetero_nodes.csv（host / process / socket / file）与 hetero_edges.csv
# host / socket 来自真实四元组；process / file 由端口与服务语义推断（inferred=1）
```

**多 capture 训练集（M-23，目标 ≥50 万条边）**：

```bash
python build_multi_capture_dataset.py --captures captures/*/conn.log.labeled \
    --out-dir iot_graph_data/multi --min-edges 500000 --allow-synthetic
```

真实 capture 不足时用真实模板做确定性合成（`synthetic=1`），`graph_meta.json`
如实记录 `real_edges / synthetic_edges` 比例；不传 `--allow-synthetic` 则如实报告未达标。

**模型版本与在线推理（M-18 / M-19）**：

```bash
python vm_main_remote.py --list-models    # 查看 model_registry/manifest.json
```

```bash
curl -X POST http://127.0.0.1:8001/api/predict -H "Content-Type: application/json" \
  -d '{"src_ip":"185.11.23.4","dst_ip":"192.168.1.101","dst_port":23,"proto":"tcp","duration":0.1,"orig_bytes":30,"resp_bytes":0}'
# -> prob / calibrated_prob / prediction / risk_level / explanation.top_features
```

---

## 八、端到端自检

服务启动后，另开一个终端：

```bash
python verify_system.py
```

脚本会依次跑四个场景、检查「注入后告警为 0 → 扫描后命中」的判定链路，
并验证同一场景连续分析两次不会重复累加告警。

想持续看到流量在动，可以用回放器把 CSV 逐条打进后端：

```bash
python mock_streamer.py
```

---

## 九、常见问题

**Q1：打开页面全是大屏数值 0，图表空白。**
通常是工作目录不对，在别处生成了一个空库。用 `python run_server.py` 启动，
或严格在项目根目录执行 `uvicorn`。确认仓库根目录下生成了 `iot_security.db`。

**Q2：点「激活 AI 深度防御扫描」后提示「未取得模型指标」，告警一直是 0。**
说明 `torch` / `torch_geometric` 没装上，后端降级成只做特征工程，不会产出模型结论。
按 README 第二节装好 PyTorch 即可：

```bash
python -c "import torch, torch_geometric; print(torch.__version__)"
```

**Q3：注入数据后告警数一直是 0。**
先确认是否点了「激活 AI 深度防御扫描」——注入只铺流量，告警必须由模型产出。
若已扫描仍为 0，把 `SAGE_MIN_OUT_DEGREE` 调小（例如 3），或在「本地边缘日志」
查看模型给出的逐设备证据强度。

**Q4：端口 8001 被占用。**
换端口启动：`python -m uvicorn app:app --port 8002`，
注意 `verify_system.py` 里的 `BASE` 也要同步改。

**Q5：Windows 控制台日志中文乱码。**
只是终端代码页问题（`chcp 65001` 可切换），浏览器页面与接口返回均为 UTF-8，不受影响。

**Q6：拉了新代码，旧库报 `no such column: attack_chains.source`。**
`attack_chains` 新增了 `source`/`confidence` 两列（区分注入链与模型推导链）。
旧库是 `Base.metadata.create_all()` 建的，没有 `alembic_version` 表，直接 `upgrade`
会报 `table attack_chains already exists`，所以先 stamp 再升级（保留已有数据）：

```powershell
python -m alembic current                  # 已迁移会显示 8f1c2d3a4b5c (head)，则无需再执行
python -m alembic stamp 424bcce24db7       # 仅当上一句没有输出（未纳管）时执行
python -m alembic upgrade head
```

注意：`stamp` 会把版本指针写回初始 revision，已经迁移过的库不要再执行，
否则 `upgrade` 会因列已存在而报 `duplicate column name`。

若想彻底重来，删掉 `iot_security.db` 重启即可（表会按新 schema 重建）。

---

## 十、后续开发指引

### 新增一个页面

1. `static/index.html` 的 `.sidebar` 里加一个导航项：
   `<li class="nav-item" data-target="view-xxx"><i class='bx bx-star'></i> 名称</li>`
2. 在 `.main-content` 里加一个同 id 的视图：
   `<div id="view-xxx" class="page-view"> ... </div>`
3. 需要进入即拉数据时，在 `static/main.js` 顶部的 `.nav-item` 点击回调里加一个分支：
   `else if (targetId === "view-xxx") { fetchXxx(); }`

路由只靠 `data-target` ↔ `page-view` 的 id 对应，不需要框架。

### 新增一个攻击场景

1. `generate_attack_chains.py`：在 `if scenario == ...` 里用
   `inject_chain(chain_name, steps, start_offset_min)` 描述步骤，
   `steps` 每项是 `(attacker_ip, target_ip, attack_type, step_order, dst_port, proto)`；
   同时把该场景的攻击者 IP 加进 `attackers` 集合（域自适应用它派生边标签）。
2. `app.py` 的 `generate_data()` 里把场景名加进 `valid_scenarios`。
3. `static/index.html` 的 `#scenarioSelect` 里加一个 `<option value="新场景">`。

### 换 / 扩训练数据集

把新的 `nodes.csv`（列：`ip,is_malicious`）和 `edges.csv`
（列：`src_ip,dst_ip,src_port,dst_port,proto,duration,orig_bytes,resp_bytes,label`）
放进 `iot_graph_data/` 覆盖原文件即可。
`label` 里出现 `malicious` / `attack` 视为恶意，`benign` 或 `-` 视为正常。

### 调模型

`vm_main_remote.py` 顶部的 `EPOCHS / HIDDEN / EMB_DIM / SEED` 是超参入口。
**注意**：改动 `build_node_features()` 或 `EDGE_FEATURE_NAMES` 时，
训练侧与实时推理侧是同一个函数，改动会自动同步；
但如果改了特征维度并想复用旧的 `analysis_result.json`，请直接删掉它重新跑，
否则前端读到的仍是上一轮的指标。

### 提交前须知

`iot_security.db`、`analysis_result.json`、`iot_graph_data/mock/*.csv` 都是运行期产物，
`.gitignore` 已排除。提交前执行 `git status` 确认这几项没有出现在待提交列表里。

---

## 十一、如何上传改动（日常协作）

### 0. 第一次使用前：配置身份

提交会记录作者信息，第一次克隆后先设一次（改成你自己的名字和邮箱）：

```bash
git config --global user.name  "你的名字"
git config --global user.email "你的邮箱"
```

### 1. 拿到仓库权限

仓库归属者需要在 GitHub 页面 **Settings → Collaborators → Add people** 里邀请你，
你接受邀请后即可直接 push。如果不想加协作者，就 Fork 一份到自己账号，
改完发起 Pull Request 让仓库归属者合并。

### 2. 日常流程：拉取 → 修改 → 提交 → 推送

```bash
# ① 每次动手前先同步，避免在旧代码上改出冲突
git pull --rebase origin main

# ② 改代码 / 加功能，然后看看改了哪些文件
git status
git diff

# ③ 提交（只提交需要入库的文件）
git add app.py static/main.js
git commit -m "feat: 新增设备流量趋势视图"

# ④ 推送
git push origin main
```

第一次 push 会弹出 GitHub 登录窗口（Git Credential Manager），登录一次之后
凭据会存进 Windows 凭据管理器，后续不用再输。

### 3. 推荐的分支做法（多人同时改）

直接改 `main` 只在一个人开发时省事，多人并行建议一人一个分支：

```bash
git switch -c feature/room3d-heatmap      # 从 main 拉新分支
# ... 改代码 ...
git add -A
git commit -m "feat: 3D 全舱增加设备热力图"
git push -u origin feature/room3d-heatmap
```

推送后到 GitHub 上发起 Pull Request，由仓库归属者 review 合并；
合并完成后再 `git switch main && git pull --rebase` 同步回本地。

### 4. 提交信息写法

统一用「类型: 内容」的格式，方便回溯：

| 前缀 | 用途 |
|------|------|
| `feat:` | 新功能、新场景、新页面 |
| `fix:` | 修 bug |
| `docs:` | 只改 README / 注释 |
| `refactor:` | 不改行为的重构 |
| `chore:` | 依赖、配置、忽略规则 |

### 5. 这些不要提交

`.gitignore` 已经排除了：`iot_security.db`、`analysis_result.json`、
`iot_graph_data/mock/*.csv`、`__pycache__/`、`.venv/`、`.idea/`。

除此之外还要注意：

- **不要 `git add -A` 后不检查就提交**——先 `git status` 看一眼，
  确认待提交列表里没有数据库、日志、虚拟环境。
- **不要把演示视频、PPT、数据集压缩包塞进仓库**。GitHub 单文件超过 100 MB 会直接拒绝，
  仓库也会被撑得很慢；这类材料放网盘，或在 GitHub 的 **Releases** 页面挂附件。
- **数据集的 CSV 不要整份替换提交**，如果只是抽样几行做测试，改完记得还原。

### 6. 出了冲突怎么办

`git pull --rebase` 提示 conflict 时，Git 会在冲突文件里标出 `<<<<<<<` 段落：

```bash
# 手动编辑文件解决冲突，然后
git add 冲突的文件
git rebase --continue

# 如果搞乱了想放弃这次 rebase
git rebase --abort
```

### 7. 常用回退操作

```bash
git log --oneline                 # 看历史
git restore 文件名                 # 丢弃某个文件未提交的改动
git reset --soft HEAD~1           # 撤销上一次提交，改动保留在工作区
git revert <commit>               # 撤回远端已经推送过的某次提交（推荐，不破坏历史）
```

---

## 十二、致谢

- 数据集：[IoT-23](https://www.stratosphereips.org/datasets-iot23)（Stratosphere Laboratory, CTU）
- 前端视觉：Chart.js、vis-network、Boxicons
