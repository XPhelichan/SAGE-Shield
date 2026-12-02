let tChart, dChart, typesChart;
let network = null;
let lastTrafficCount = 0;

Chart.defaults.color = "#6babc2";
Chart.defaults.font.family = "'Noto Sans SC', sans-serif";
Chart.defaults.font.weight = "700";

// ----------- TABS AND NAVIGATION ROUTING -----------
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', (e) => {
        const targetId = e.currentTarget.getAttribute('data-target');
        
        document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
        e.currentTarget.classList.add('active');

        document.querySelectorAll('.page-view').forEach(v => {
            v.classList.remove('active-view');
        });
        
        const targetView = document.getElementById(targetId);
        targetView.classList.add('active-view');

        if (targetId === "view-topology") { refreshTopology(); } 
        else if (targetId === "view-threats") { fetchThreatTypes(); fetchAttackChains(); }
        else if (targetId === "view-logs") { fetchEdgeLogs(); }
        else if (targetId === "view-room3d") { if (typeof buildRoom3D === 'function') buildRoom3D(); }
    });
});

// ----------- CHARTS INIT -----------
function initCharts() {
    // 图表库缺失时不要让整个页面挂掉：指标卡与告警表仍需正常刷新
    if (typeof Chart === 'undefined') {
        console.error('[图表] Chart.js 未加载，图表不显示，但数据仍会刷新。');
        return;
    }
    const ctxTraffic = document.getElementById('trafficChart').getContext('2d');
    const ctxDoughnut = document.getElementById('doughnutChart').getContext('2d');
    const ctxTypes = document.getElementById('threatTypesChart').getContext('2d');

    const gradient = ctxTraffic.createLinearGradient(0, 0, 0, 400);
    gradient.addColorStop(0, 'rgba(0, 243, 255, 0.6)');
    gradient.addColorStop(1, 'rgba(0, 243, 255, 0)');

    tChart = new Chart(ctxTraffic, {
        type: 'line',
        data: { labels: [], datasets: [{ label: '边缘侧网络吞吐通信（边数量 / 时间）', data: [], borderColor: '#00f3ff', backgroundColor: gradient, borderWidth: 4, tension: 0.3, fill: true, pointRadius:2 }] },
        options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, grid: { color: 'rgba(0, 243, 255, 0.1)' } }, x: { grid: { display: false } } }, animation: { duration: 600 } }
    });

    dChart = new Chart(ctxDoughnut, {
        type: 'doughnut',
        data: { labels: ['健康通行设备', '高风险锁定目标'], datasets: [{ data: [1, 0], backgroundColor: ['#00ff66', '#ff2a2a'], borderWidth: 2, borderColor: '#030a16', cutout: '75%' }] },
        options: { responsive: true, maintainAspectRatio: false }
    });
    
    typesChart = new Chart(ctxTypes, {
        type: 'pie',
        data: { labels: [], datasets: [{ data: [], backgroundColor: ['#ff2a2a', '#b517ff', '#00f3ff'], borderWidth: 2, borderColor: '#030a16' }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: { color: '#e0faff'} } } }
    });
}

// ----------- MITIGATION API LOGIC -----------
window.isolateNode = async function(btn, ip) {
    btn.innerHTML = "<i class='bx bx-loader bx-spin'></i> 处理中...";
    btn.disabled = true;
    try {
        const res = await fetch('/api/mitigate', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ ip_address: ip, action: 'T1_ISOLATE' })
        });
        const data = await res.json();
        if(data.status === 'success') {
            btn.innerHTML = "<i class='bx bx-check-shield'></i> 物理隔离成功";
            btn.style.borderColor = "var(--green)";
            btn.style.background = "rgba(0, 255, 102, 0.15)";
            btn.style.color = "var(--green)";
            btn.style.boxShadow = "inset 0 0 10px var(--green)";
            
            // Re-fetch everything immediately to visually update UI
            fetchStats();
            if(network !== null) { refreshTopology(); }
        } else {
            alert("执行隔离失败：" + data.message);
            btn.innerHTML = "<i class='bx bx-lock-alt'></i> 重试防护";
            btn.disabled = false;
        }
    } catch(err) {
        alert("系统异常：" + err);
        btn.innerHTML = "<i class='bx bx-lock-alt'></i> 重试防护";
        btn.disabled = false;
    }
}


// ----------- DASHBOARD STATS -----------
async function fetchStats() {
    const isDash = document.getElementById('view-dashboard').classList.contains('active-view');
    const isThreats = document.getElementById('view-threats').classList.contains('active-view');

    if(!isDash && !isThreats) return;

    try {
        const res = await fetch('/api/dashboard_stats');
        const data = await res.json();
        
        if (isDash) {
            document.getElementById('totalNodes').innerText = data.total_nodes;
            document.getElementById('protectedNodes').innerText = data.protected_nodes;
            document.getElementById('maliciousNodes').innerText = data.malicious_nodes;
            document.getElementById('totalTraffic').innerText = data.total_traffic;

            const badge = document.getElementById('systemStatusBadge');
            if(data.system_status === "SECURE") {
                badge.className = "badge secure"; badge.innerText = "【 边缘网关态势：正常巡航监测中 】";
            } else {
                badge.className = "badge danger"; badge.innerText = "【 严重警告：图神经网络检测到横向穿透打击 】";
            }

            // 图表对象可能因为 Chart.js 未加载而不存在，这里必须跳过而不是抛错
            if (tChart && dChart) {
                const timeLab = new Date().toLocaleTimeString('zh-CN', {hour: '2-digit', minute:'2-digit', second:'2-digit'});
                if(tChart.data.labels.length > 12) { tChart.data.labels.shift(); tChart.data.datasets[0].data.shift(); }
                tChart.data.labels.push(timeLab);
                const delta = data.total_traffic - lastTrafficCount;
                lastTrafficCount = data.total_traffic;
                tChart.data.datasets[0].data.push(delta >= 0 ? delta : data.total_traffic);
                tChart.update('none');

                dChart.data.datasets[0].data = [data.protected_nodes, data.malicious_nodes];
                dChart.update('none');
            }
        }

        if (isThreats && data.defense_intercept_rate) {
            document.getElementById('def-intercept-rate').innerText = data.defense_intercept_rate;
            document.getElementById('def-avg-latency').innerText = data.avg_response_time;
        }

        const renderTable = (tbodyId) => {
            const tbody = document.getElementById(tbodyId);
            tbody.innerHTML = '';
            if(data.recent_alerts.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" class="empty-state">雷达静默：当前网络空间干净，无活跃攻防记录。</td></tr>';
            } else {
                data.recent_alerts.forEach(alert => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td style="color: #ff2a2a; font-weight:900; letter-spacing:1px; text-shadow: 0 0 8px rgba(255,42,42,0.5);">【${alert.ip}】</td>
                        <td>${alert.time}</td>
                        <td><span style="color:#b517ff; font-weight:900;">${(alert.confidence * 100).toFixed(2)}%</span></td>
                        <td style="color: #e0faff;">${alert.desc}</td>
                        <td>
                            <button class="action-btn" onclick="isolateNode(this, '${alert.ip}')">
                                <i class='bx bx-lock-alt'></i> 下达隔离指令
                            </button>
                        </td>
                    `;
                    tbody.appendChild(tr);
                });
            }
        };

        if(isDash) renderTable('alertsTableBodyDashboard');
        if(isThreats) renderTable('alertsTableBodyThreats');

    } catch (e) {}
}

async function fetchThreatTypes() {
    try {
        const res = await fetch('/api/threat_types');
        const data = await res.json();
        typesChart.data.labels = data.labels;
        typesChart.data.datasets[0].data = data.data;
        typesChart.update();
    } catch (e) { console.log(e); }
}

async function fetchAttackChains() {
    try {
        const res = await fetch('/api/attack_chains');
        const data = await res.json();
        const container = document.getElementById('killChainContainer');
        
        if (!data.chains || data.chains.length === 0) {
            container.innerHTML = '<div class="empty-state">雷达静默，无可用长路径跨步渗透记录...</div>';
            return;
        }

        container.innerHTML = '';
        data.chains.forEach((step, idx) => {
            // If this is a new chain and not the very first item, add a heavy visual divider
            if (idx > 0 && step.step === 1) {
                const divider = document.createElement('div');
                divider.style.width = '4px';
                divider.style.height = '60px';
                divider.style.background = 'var(--purple)';
                divider.style.margin = '0 20px';
                divider.style.borderRadius = '5px';
                divider.style.boxShadow = '0 0 15px var(--purple)';
                container.appendChild(divider);
                
                // Add chain title badge
                const titleBadge = document.createElement('div');
                titleBadge.className = 'badge';
                titleBadge.style.background = 'rgba(181, 23, 255, 0.2)';
                titleBadge.style.color = 'var(--purple)';
                titleBadge.style.borderLeft = '4px solid var(--purple)';
                titleBadge.style.whiteSpace = 'nowrap';
                titleBadge.innerText = `[协议转录] ${step.chain_name}`;
                container.appendChild(titleBadge);
            } else if (idx === 0) {
                 // First item title badge
                const titleBadge = document.createElement('div');
                titleBadge.className = 'badge';
                titleBadge.style.background = 'rgba(181, 23, 255, 0.2)';
                titleBadge.style.color = 'var(--purple)';
                titleBadge.style.borderLeft = '4px solid var(--purple)';
                titleBadge.style.whiteSpace = 'nowrap';
                titleBadge.innerText = `[首发嗅探] ${step.chain_name}`;
                container.appendChild(titleBadge);
            }

            const isAttacker = true; // For visual sake in APT, almost all nodes in the chain except the end are compromised.
            const nodeDiv = document.createElement('div');
            nodeDiv.className = `chain-node malicious`;
            
            // Map icons based on types
            let icon = "<i class='bx bx-server'></i>";
            if(step.type.includes("Initial Access")) icon = "<i class='bx bx-globe'></i>";
            if(step.type.includes("Lateral")) icon = "<i class='bx bx-network-chart'></i>";
            if(step.type.includes("C2")) icon = "<i class='bx bxl-codepen'></i>";

            nodeDiv.innerHTML = `
                <div class="node-step">${step.step}</div>
                <div class="node-title">${icon} 跳板节点</div>
                <div class="node-ip">${step.attacker}</div>
                <div class="node-action"><i class='bx bx-chevrons-right'></i> ${step.type}</div>
            `;
            container.appendChild(nodeDiv);

            if (idx < data.chains.length - 1 && data.chains[idx+1].step !== 1) {
                const arrow = document.createElement('div');
                arrow.className = "chain-arrow";
                arrow.innerHTML = "<i class='bx bx-right-arrow-alt'></i>";
                container.appendChild(arrow);
            }
            
            // Append the final target if it's the last step in THIS specific chain
            const isLastInChain = (idx === data.chains.length - 1) || (data.chains[idx+1].step === 1);
            if (isLastInChain) {
                const finalArrow = document.createElement('div');
                finalArrow.className = "chain-arrow";
                finalArrow.innerHTML = "<i class='bx bx-right-arrow-alt'></i>";
                container.appendChild(finalArrow);
                
                const finalTarget = document.createElement('div');
                finalTarget.className = `chain-node`; // Assume final target isn't doing attacking yet
                finalTarget.innerHTML = `
                    <div class="node-step"><i class='bx bx-crosshair'></i></div>
                    <div class="node-title"><i class='bx bx-target-lock'></i> 被落子资产</div>
                    <div class="node-ip">${step.target}</div>
                    <div class="node-action" style="color:var(--red);"><i class='bx bx-radio-circle-marked bx-burst'></i> ${step.chain_name} 目标</div>
                `;
                container.appendChild(finalTarget);
            }
        });
    } catch (e) { console.log(e); }
}

async function refreshTopology() {
    try {
        const res = await fetch('/api/topology');
        const data = await res.json();
        const container = document.getElementById('network-canvas');
        const options = {
            nodes: { shape: 'dot', size: 16, font: { size: 12, color: '#e0faff' }, borderWidth: 2 },
            edges: { width: 1.5, color: { color: 'rgba(0, 243, 255, 0.2)', highlight: '#00f3ff'}, smooth: { type: 'continuous' } },
            groups: {
                benign: { color: { background: 'rgba(0, 255, 102, 0.2)', border: '#00ff66', highlight: { background: '#00ff66', border: '#fff' } } },
                malicious: { color: { background: 'rgba(255, 42, 42, 0.6)', border: '#ff2a2a', highlight: { background: '#ff2a2a', border: '#fff' } }, size: 25, shadow: { enabled: true, color: 'rgba(255, 42, 42, 1)', size: 15 } },
                // NEW: Quarantined isolated style group
                quarantined: { 
                    shape: 'square',
                    color: { background: 'rgba(255, 204, 0, 0.4)', border: '#ffcc00', highlight: { background: '#ffcc00', border: '#fff' } }, 
                    size: 20
                }
            },
            physics: { forceAtlas2Based: { gravitationalConstant: -60, centralGravity: 0.015, springLength: 120, springConstant: 0.08}, maxVelocity: 50, solver: 'forceAtlas2Based', timestep: 0.35, stabilization: { iterations: 150 } }
        };
        const graphData = { nodes: new vis.DataSet(data.nodes), edges: new vis.DataSet(data.edges) };
        if(network !== null) { network.destroy(); }
        network = new vis.Network(container, graphData, options);

        network.on("selectNode", async function(params) {
            if (params.nodes.length > 0) {
                const nodeId = params.nodes[0];
                try {
                    const r = await fetch(`/api/node_info/${nodeId}`);
                    const json = await r.json();
                    if (json.status === 'success') {
                        document.getElementById('insp-ip').innerText = json.ip;
                        document.getElementById('insp-type').innerText = json.type;
                        let statusHtml = "<span style='color:var(--green);'>Healthy</span>";
                        if (json.is_quarantined) statusHtml = "<span style='color:var(--yellow);'>Isolated (VLAN)</span>";
                        else if (json.is_malicious) statusHtml = "<span style='color:var(--red);'>Compromised</span>";
                        document.getElementById('insp-status').innerHTML = statusHtml;
                        document.getElementById('insp-bytes').innerText = `${(json.in_bytes/1024).toFixed(1)} KB / ${(json.out_bytes/1024).toFixed(1)} KB`;
                        document.getElementById('insp-conns').innerText = `${json.total_conns} Sessions`;
                        document.getElementById('nodeInspector').classList.add('open');
                    }
                } catch(e) {}
            }
        });
        network.on("deselectNode", function() {
            document.getElementById('nodeInspector').classList.remove('open');
        });

        // Force a canvas repaint and fit camera after rendering
        setTimeout(() => { 
            if(network) {
                network.redraw(); 
                network.fit({ animation: { duration: 800, easingFunction: 'easeInOutQuad' } });
            }
        }, 300);

    } catch (e) { console.error("Topology Error:", e); }
}

document.getElementById('loadScenarioBtn').addEventListener('click', async () => {
    const btn = document.getElementById('loadScenarioBtn');
    const select = document.getElementById('scenarioSelect');
    const scenario = select.value;
    
    btn.innerHTML = "<i class='bx bx-loader bx-spin'></i> 正在清空并注入...";
    btn.disabled = true;
    
    try {
        const resp = await fetch('/api/generate_data', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ scenario: scenario })
        });
        const res = await resp.json();
        
        if (res.status === 'success') {
            btn.innerHTML = "<i class='bx bx-check'></i> 数据注入完毕";
            btn.style.color = "var(--green)"; btn.style.borderColor = "var(--green)";
            
            // Clear terminals & tables immediately visually
            document.getElementById('modelTerminal').innerText = "[系统日志] 模拟推演沙盘已刷新。等待 AI 入侵扫描指令...";
            document.getElementById('alertsTableBodyDashboard').innerHTML = '<tr><td colspan="5" class="empty-state">雷达静默：当前网络空间干净，无活跃攻防记录。</td></tr>';
            document.getElementById('alertsTableBodyThreats').innerHTML = '<tr><td colspan="5" class="empty-state">雷达静默：当前网络空间干净，无活跃攻防记录。</td></tr>';
            
            setTimeout(() => {
                btn.innerHTML = "<i class='bx bx-cloud-download'></i> 注入上述专属数据集";
                btn.style.color = "var(--cyan)"; btn.style.borderColor = "var(--cyan)";
                btn.disabled = false;
                fetchStats();
                refreshTopology();
                fetchEdgeLogs();
            }, 1000);
        }
    } catch (e) { console.error(e); btn.disabled = false; }
});

document.getElementById('triggerAnalysisBtn').addEventListener('click', async () => {
    const btn = document.getElementById('triggerAnalysisBtn');
    btn.innerHTML = "<i class='bx bx-loader bx-spin'></i> AI 分析执行中...";
    btn.style.borderColor = "#ff2a2a"; btn.style.color = "#ff2a2a";
    
    document.querySelector('[data-target="view-model"]').click();
    const term = document.getElementById('modelTerminal');
    term.innerText = ">> BEGIN EXECUTING GRAPH NEURAL NETWORK ON EDGE NODE <<\n[!] Spawning Python 3 sub-process. Connecting to PyTorch Backend...\n\n";

    try {
        const res = await fetch('/api/run_analysis', {method: "POST"});
        const json = await res.json();
        
        if (json.metrics && json.metrics.accuracy > 0) {
            document.getElementById('met-acc').innerText = (json.metrics.accuracy * 100).toFixed(1) + '%';
            document.getElementById('met-pre').innerText = (json.metrics.precision * 100).toFixed(1) + '%';
            document.getElementById('met-rec').innerText = (json.metrics.recall * 100).toFixed(1) + '%';
            document.getElementById('met-f1').innerText = (json.metrics.f1 * 100).toFixed(1) + '%';
        }
        
        term.innerText += json.model_output;
        term.innerText += `\n>> EXECUTION FINISHED <<\n[*] AI Isolated ${json.threats_found} Malicious Targets. Threats successfully routed to blocklist.\n`;

        fetchStats();
        fetchAttackChains(); // Also refresh the kill chain immediately
    } catch (e) {
        term.innerText += `\n[FATAL ERROR]: Model disconnected or timeout exceeded: ${e}\n`;
    }
    btn.innerHTML = "<i class='bx bx-scan'></i> 激活 AI 深度防御扫描";
    btn.style.borderColor = "var(--cyan)"; btn.style.color = "var(--cyan)";
});

// Dynamic SQL Dataset Viewer
window.loadDataset = async function(tableName) {
    const head = document.getElementById('datasetHead');
    const body = document.getElementById('datasetBody');
    body.innerHTML = '<tr><td colspan="10" class="empty-state"><i class="bx bx-loader bx-spin"></i> QUERY EXECUTING...</td></tr>';
    
    try {
        const res = await fetch(`/api/dataset/${tableName}`);
        const data = await res.json();
        
        if (data.length === 0) {
            head.innerHTML = `<tr><th style="padding:15px; text-transform:uppercase;">[ SELECT * FROM ${tableName} LIMIT 100 ]</th></tr>`;
            body.innerHTML = '<tr><td colspan="10" class="empty-state">SQL Return Empty Record Set (0 rows).</td></tr>';
            return;
        }
        
        // Extract Object Keys for Data Columns
        const columns = Object.keys(data[0]);
        let headRow = "<tr>";
        columns.forEach(col => {
            headRow += `<th style="padding: 12px; border-bottom: 2px solid var(--purple); color: var(--cyan);">${col}</th>`;
        });
        headRow += "</tr>";
        head.innerHTML = headRow;
        
        // Map Rows
        let bodyContent = "";
        data.forEach(row => {
            bodyContent += "<tr style='border-bottom: 1px solid rgba(255,255,255,0.05);'>";
            columns.forEach(col => {
                let val = row[col];
                if (typeof val === 'boolean') {
                    val = val ? "<span style='color:var(--red)'>TRUE</span>" : "<span style='color:var(--green)'>FALSE</span>";
                }
                bodyContent += `<td style="padding: 10px 12px; font-family: monospace;">${val !== null ? val : 'NULL'}</td>`;
            });
            bodyContent += "</tr>";
        });
        body.innerHTML = bodyContent;
        
    } catch (e) {
        head.innerHTML = `<tr><th style="padding:15px; color:var(--red);">[ FETCH EXCEPTION: ${tableName} ]</th></tr>`;
        body.innerHTML = `<tr><td colspan="10" style="color:var(--red); padding:15px;">API Interruption: ${e.message}</td></tr>`;
    }
};

async function fetchEdgeLogs() {
    // Only fetch if view is active
    if (!document.getElementById('view-logs').classList.contains('active-view')) return;
    
    try {
        const res = await fetch('/api/logs');
        const data = await res.json();
        const tbody = document.getElementById('edgeLogsBody');
        tbody.innerHTML = '';
        
        if(data.logs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state">等待数据包接入中...</td></tr>';
            return;
        }

        data.logs.forEach(lg => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td style="color:var(--text-sec); font-family:'Orbitron',sans-serif;">${lg.time}</td>
                <td style="color:#e0faff; font-family:'Orbitron',sans-serif;">${lg.src}</td>
                <td style="color:var(--cyan); font-family:'Orbitron',sans-serif;">${lg.dst}</td>
                <td style="color:var(--purple); font-weight:900;">${lg.proto}</td>
                <td>${lg.bytes}</td>
                <td>${lg.duration}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) { console.error(e); }
}

function bootstrapDashboard() {
    // 图表初始化失败不能阻断后面的数据轮询：
    // 曾经因为没有 try/catch，Chart.js 加载失败会让整个初始化中断，
    // 页面就一直停在"系统初始化连接中"。
    try {
        initCharts();
    } catch (e) {
        console.error('[初始化] 图表初始化失败，已跳过，数据仍会刷新：', e);
    }
    fetchStats();
    setInterval(fetchStats, 2000);
    setInterval(fetchEdgeLogs, 3000); // Polling logs slightly slower
}

// 刻意不用 window.onload：它会等页面上所有资源（含外部字体）加载完毕，
// 任何一个外部资源卡住，面板就永远停在"系统初始化连接中"。
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapDashboard);
} else {
    bootstrapDashboard();
}
