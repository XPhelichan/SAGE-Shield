let tChart, dChart, typesChart;
let network = null;
let lastTrafficCount = null;
let isSwitchingScenario = false;
let currentDatasetTable = null;
const toastCooldown = new Map();

const MODEL_METRICS_STORAGE_KEY = 'sage_shield_last_model_metrics_v1';
const DEFENSE_LATENCY_STORAGE_KEY = 'sage_shield_defense_latency_ms_v1';

function loadSavedLatencySamples() {
    try {
        const raw = localStorage.getItem(DEFENSE_LATENCY_STORAGE_KEY);
        const arr = raw ? JSON.parse(raw) : [];
        return Array.isArray(arr) ? arr.filter(n => typeof n === 'number' && Number.isFinite(n) && n >= 0) : [];
    } catch (_) {
        return [];
    }
}

function recordDefenseLatency(ms) {
    if (!Number.isFinite(ms) || ms < 0) return;
    const samples = loadSavedLatencySamples();
    samples.push(ms);
    if (samples.length > 20) samples.splice(0, samples.length - 20);
    try {
        localStorage.setItem(DEFENSE_LATENCY_STORAGE_KEY, JSON.stringify(samples));
    } catch (_) {}
}

function formatAverageLatency() {
    const samples = loadSavedLatencySamples();
    if (samples.length === 0) return '--';
    const avgMs = samples.reduce((a, b) => a + b, 0) / samples.length;
    if (avgMs < 1000) return `${Math.round(avgMs)} ms`;
    return `${(avgMs / 1000).toFixed(2)} s`;
}

function renderModelMetrics(metrics) {
    if (!metrics || !(Number(metrics.accuracy) > 0)) return false;
    const setVal = (id, v) => {
        const el = document.getElementById(id);
        if (el) el.innerText = (Number(v || 0) * 100).toFixed(1) + '%';
    };
    setVal('met-acc', metrics.accuracy);
    setVal('met-pre', metrics.precision);
    setVal('met-rec', metrics.recall);
    setVal('met-f1', metrics.f1);
    return true;
}

function saveModelMetrics(metrics) {
    if (!metrics || !(Number(metrics.accuracy) > 0)) return;
    try {
        localStorage.setItem(MODEL_METRICS_STORAGE_KEY, JSON.stringify({
            accuracy: Number(metrics.accuracy),
            precision: Number(metrics.precision || 0),
            recall: Number(metrics.recall || 0),
            f1: Number(metrics.f1 || 0)
        }));
    } catch (_) {}
}

function restoreModelMetrics() {
    try {
        const raw = localStorage.getItem(MODEL_METRICS_STORAGE_KEY);
        if (!raw) return;
        renderModelMetrics(JSON.parse(raw));
    } catch (_) {}
}

function parseUtcDate(value) {
    if (!value) return null;
    if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
    const raw = String(value).trim();
    if (!raw) return null;
    if (/^\d{2}:\d{2}:\d{2}$/.test(raw)) {
        const now = new Date();
        const yyyy = now.getUTCFullYear();
        const mm = String(now.getUTCMonth() + 1).padStart(2, '0');
        const dd = String(now.getUTCDate()).padStart(2, '0');
        const d = new Date(`${yyyy}-${mm}-${dd}T${raw}Z`);
        return Number.isNaN(d.getTime()) ? null : d;
    }
    if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/.test(raw)) {
        const iso = raw.replace(' ', 'T');
        const normalized = /(Z|[+-]\d{2}:?\d{2})$/i.test(iso) ? iso : `${iso}Z`;
        const d = new Date(normalized);
        return Number.isNaN(d.getTime()) ? null : d;
    }
    return null;
}

function formatLocalDateTime(value, mode = 'datetime') {
    if (value === null || value === undefined || value === '') return '--';
    const d = parseUtcDate(value);
    if (!d) return String(value);
    if (mode === 'time') {
        return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    return `${y}-${m}-${day} ${hh}:${mm}:${ss}`;
}

function formatAlertTimestamp(ts) {
    if (!ts) return '';
    return formatLocalDateTime(ts, 'time');
}

function escapeHtml(val) {
    if (val === null || val === undefined) return '';
    return String(val)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function showToast(message, type = 'error', dedupKey = null) {
    const key = dedupKey || message;
    const now = Date.now();
    if (toastCooldown.has(key) && now - toastCooldown.get(key) < 6000) return;
    toastCooldown.set(key, now);

    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.className = 'toast-container';
        document.body.appendChild(container);
    }
    const item = document.createElement('div');
    item.className = `toast-item ${type}`;
    const icon = document.createElement('i');
    icon.className = type === 'info' ? 'bx bx-info-circle' : (type === 'warn' ? 'bx bx-error' : 'bx bxs-error-circle');
    icon.style.color = type === 'info' ? 'var(--cyan)' : (type === 'warn' ? 'var(--yellow)' : 'var(--red)');
    icon.style.fontSize = '1.2rem';
    const text = document.createElement('span');
    text.textContent = message;
    item.appendChild(icon);
    item.appendChild(text);
    container.appendChild(item);

    setTimeout(() => {
        item.style.opacity = '0';
        item.style.transition = 'opacity 0.25s';
        setTimeout(() => item.remove(), 260);
    }, 4500);
}

window.escapeHtml = escapeHtml;
window.showToast = showToast;
window.recordDefenseLatency = recordDefenseLatency;
window.parseUtcDate = parseUtcDate;
window.formatLocalDateTime = formatLocalDateTime;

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
        else if (targetId === "view-threats") { fetchStats(); fetchThreatTypes(); fetchAttackChains(); }
        else if (targetId === "view-dataset") { loadDataset(currentDatasetTable || 'DeviceNode'); }
        else if (targetId === "view-logs") { fetchEdgeLogs(); }
        else if (targetId === "view-room3d") { if (typeof buildRoom3D === 'function') buildRoom3D(); }
        else if (targetId && targetId.startsWith("view-v1-")) {
            if (typeof window.onV1ViewActivated === 'function') window.onV1ViewActivated(targetId);
        }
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
        data: {
            labels: ['健康通行设备', '已隔离设备 (VLAN)', '高风险锁定目标'],
            datasets: [{
                data: [1, 0, 0],
                backgroundColor: ['#00ff66', '#ffcc00', '#ff2a2a'],
                borderWidth: 2,
                borderColor: '#030a16',
                cutout: '75%'
            }]
        },
        options: { responsive: true, maintainAspectRatio: false }
    });

    typesChart = new Chart(ctxTypes, {
        type: 'pie',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: ['#ff2a2a', '#b517ff', '#00f3ff', '#ffcc00', '#00ff66', '#ff7b00'],
                borderWidth: 2,
                borderColor: '#030a16'
            }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: { color: '#e0faff'} } } }
    });
}

// ----------- MITIGATION API LOGIC -----------
window.isolateNode = async function(btn, ip) {
    btn.innerHTML = "<i class='bx bx-loader bx-spin'></i> 处理中...";
    btn.disabled = true;
    const t0 = performance.now();
    try {
        const res = await fetch('/api/mitigate', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ ip_address: ip, action: 'T1_ISOLATE' })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if(data.status === 'success') {
            recordDefenseLatency(performance.now() - t0);
            btn.innerHTML = "<i class='bx bx-check-shield'></i> 物理隔离成功";
            btn.style.borderColor = "var(--green)";
            btn.style.background = "rgba(0, 255, 102, 0.15)";
            btn.style.color = "var(--green)";
            btn.style.boxShadow = "inset 0 0 10px var(--green)";

            fetchStats();
            if(network !== null) { refreshTopology(); }
        } else {
            showToast(`设备 ${ip} 隔离失败：${data.message || '服务端拒绝'}`, 'error');
            btn.innerHTML = "<i class='bx bx-lock-alt'></i> 重试防护";
            btn.disabled = false;
        }
    } catch(err) {
        showToast(`设备 ${ip} 隔离异常：${err.message}`, 'error');
        btn.innerHTML = "<i class='bx bx-lock-alt'></i> 重试防护";
        btn.disabled = false;
    }
}


function renderAlertsTable(tbodyId, alerts, quarantinedSet) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    tbody.innerHTML = '';
    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">雷达静默：当前网络空间干净，无活跃攻防记录。</td></tr>';
        return;
    }
    alerts.forEach(alert => {
        const ip = String(alert.ip ?? alert.malicious_ip ?? '');
        const isQuarantined = quarantinedSet && quarantinedSet.has(ip);
        const tr = document.createElement('tr');

        const tdIp = document.createElement('td');
        tdIp.style.cssText = isQuarantined
            ? 'color: #ffcc00; font-weight:900; letter-spacing:1px;'
            : 'color: #ff2a2a; font-weight:900; letter-spacing:1px; text-shadow: 0 0 8px rgba(255,42,42,0.5);';
        tdIp.textContent = `【${ip}】`;

        const tdTime = document.createElement('td');
        tdTime.textContent = formatAlertTimestamp(alert.timestamp ?? alert.time);

        const tdConf = document.createElement('td');
        const confSpan = document.createElement('span');
        confSpan.style.cssText = 'color:#b517ff; font-weight:900;';
        confSpan.textContent = `${(Number(alert.confidence || 0) * 100).toFixed(2)}%`;
        tdConf.appendChild(confSpan);

        const tdDesc = document.createElement('td');
        tdDesc.style.color = '#e0faff';
        tdDesc.textContent = alert.desc ?? alert.description ?? '';

        const tdAct = document.createElement('td');
        const btn = document.createElement('button');
        btn.className = 'action-btn';
        if (isQuarantined) {
            btn.innerHTML = "<i class='bx bx-check-shield'></i> 已隔离 (VLAN)";
            btn.style.borderColor = 'var(--yellow)';
            btn.style.color = 'var(--yellow)';
            btn.disabled = true;
        } else {
            btn.innerHTML = "<i class='bx bx-lock-alt'></i> 下达隔离指令";
            btn.addEventListener('click', () => isolateNode(btn, ip));
        }
        tdAct.appendChild(btn);

        tr.append(tdIp, tdTime, tdConf, tdDesc, tdAct);
        tbody.appendChild(tr);
    });
}

// ----------- DASHBOARD STATS -----------
async function fetchStats() {
    const isDash = document.getElementById('view-dashboard').classList.contains('active-view');
    const isThreats = document.getElementById('view-threats').classList.contains('active-view');

    if(!isDash && !isThreats) return;

    try {
        const reqs = [
            fetch('/api/dashboard_stats'),
            fetch('/api/dataset/DeviceNode')
        ];
        if (isThreats) reqs.push(fetch('/api/dataset/ThreatAlert'));

        const responses = await Promise.all(reqs);
        if (!responses[0].ok) throw new Error(`HTTP ${responses[0].status}`);
        const data = await responses[0].json();

        let devices = null;
        if (responses[1].ok) {
            const devJson = await responses[1].json();
            if (Array.isArray(devJson)) devices = devJson;
        }

        const quarantinedSet = new Set();
        let quarantinedCount = 0;
        let maliciousCount = Number(data.malicious_nodes || 0);
        let healthyCount = Number(data.protected_nodes || 0);

        if (devices) {
            devices.forEach(d => {
                if (d.is_quarantined) {
                    quarantinedCount += 1;
                    quarantinedSet.add(d.ip_address);
                }
            });
            healthyCount = Math.max(0, Number(data.total_nodes || 0) - maliciousCount - quarantinedCount);
        }

        if (isDash) {
            document.getElementById('totalNodes').innerText = data.total_nodes;
            document.getElementById('protectedNodes').innerText = healthyCount;
            document.getElementById('maliciousNodes').innerText = maliciousCount;
            document.getElementById('totalTraffic').innerText = data.total_traffic;

            const badge = document.getElementById('systemStatusBadge');
            if(data.system_status === "SECURE") {
                badge.className = "badge secure"; badge.innerText = "【 边缘网关态势：正常巡航监测中 】";
            } else {
                badge.className = "badge danger"; badge.innerText = "【 严重警告：图神经网络检测到横向穿透打击 】";
            }

            if (tChart && dChart && !isSwitchingScenario) {
                const timeLab = new Date().toLocaleTimeString('zh-CN', {hour: '2-digit', minute:'2-digit', second:'2-digit'});
                if(tChart.data.labels.length > 12) { tChart.data.labels.shift(); tChart.data.datasets[0].data.shift(); }
                tChart.data.labels.push(timeLab);
                let delta = 0;
                if (lastTrafficCount === null || data.total_traffic < lastTrafficCount) {
                    lastTrafficCount = data.total_traffic;
                } else {
                    delta = data.total_traffic - lastTrafficCount;
                    lastTrafficCount = data.total_traffic;
                }
                tChart.data.datasets[0].data.push(delta);
                tChart.update('none');

                dChart.data.datasets[0].data = [healthyCount, quarantinedCount, maliciousCount];
                dChart.update('none');
            }
        }

        if (isThreats) {
            const affectedTotal = quarantinedCount + maliciousCount;
            const interceptRate = affectedTotal === 0
                ? '100.0%'
                : `${((quarantinedCount / affectedTotal) * 100).toFixed(1)}% (${quarantinedCount}/${affectedTotal})`;
            document.getElementById('def-intercept-rate').innerText = interceptRate;
            document.getElementById('def-avg-latency').innerText = formatAverageLatency();

            let fullAlerts = data.recent_alerts;
            if (responses[2] && responses[2].ok) {
                const alertJson = await responses[2].json();
                if (Array.isArray(alertJson)) fullAlerts = alertJson;
            }
            renderAlertsTable('alertsTableBodyThreats', fullAlerts, quarantinedSet);
        }

        if (isDash) {
            renderAlertsTable('alertsTableBodyDashboard', data.recent_alerts, quarantinedSet);
        }

    } catch (e) {
        console.error('[fetchStats]', e);
        const badge = document.getElementById('systemStatusBadge');
        if (badge) {
            badge.className = 'badge danger';
            badge.innerText = '【 后端连接异常：态势数据拉取失败 】';
        }
        showToast(`态势数据拉取失败：${e.message}`, 'error', 'fetchStats');
    }
}

async function fetchThreatTypes() {
    if (!typesChart) return;
    try {
        const res = await fetch('/api/dataset/ThreatAlert');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const alerts = await res.json();
        const counts = new Map();
        (Array.isArray(alerts) ? alerts : []).forEach(a => {
            const key = String(a.alert_type || 'GNN Anomaly').trim() || 'GNN Anomaly';
            counts.set(key, (counts.get(key) || 0) + 1);
        });
        typesChart.data.labels = Array.from(counts.keys());
        typesChart.data.datasets[0].data = Array.from(counts.values());
        typesChart.update();
    } catch (e) {
        console.error('[fetchThreatTypes]', e);
        showToast(`威胁类型统计拉取失败：${e.message}`, 'error', 'fetchThreatTypes');
    }
}

async function fetchAttackChains() {
    try {
        const res = await fetch('/api/attack_chains');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const container = document.getElementById('killChainContainer');

        if (!data.chains || data.chains.length === 0) {
            container.innerHTML = '<div class="empty-state">雷达静默，无可用长路径跨步渗透记录...</div>';
            return;
        }

        container.innerHTML = '';
        data.chains.forEach((step, idx) => {
            if (idx > 0 && step.step === 1) {
                const divider = document.createElement('div');
                divider.style.width = '4px';
                divider.style.height = '60px';
                divider.style.background = 'var(--purple)';
                divider.style.margin = '0 20px';
                divider.style.borderRadius = '5px';
                divider.style.boxShadow = '0 0 15px var(--purple)';
                container.appendChild(divider);

                const titleBadge = document.createElement('div');
                titleBadge.className = 'badge';
                titleBadge.style.background = 'rgba(181, 23, 255, 0.2)';
                titleBadge.style.color = 'var(--purple)';
                titleBadge.style.borderLeft = '4px solid var(--purple)';
                titleBadge.style.whiteSpace = 'nowrap';
                titleBadge.innerText = `[协议转录] ${step.chain_name}`;
                container.appendChild(titleBadge);
            } else if (idx === 0) {
                const titleBadge = document.createElement('div');
                titleBadge.className = 'badge';
                titleBadge.style.background = 'rgba(181, 23, 255, 0.2)';
                titleBadge.style.color = 'var(--purple)';
                titleBadge.style.borderLeft = '4px solid var(--purple)';
                titleBadge.style.whiteSpace = 'nowrap';
                titleBadge.innerText = `[首发嗅探] ${step.chain_name}`;
                container.appendChild(titleBadge);
            }

            const nodeDiv = document.createElement('div');
            nodeDiv.className = `chain-node malicious`;
            const stepType = String(step.type || '');
            let icon = "<i class='bx bx-server'></i>";
            if(stepType.includes("Initial Access")) icon = "<i class='bx bx-globe'></i>";
            if(stepType.includes("Lateral")) icon = "<i class='bx bx-network-chart'></i>";
            if(stepType.includes("C2")) icon = "<i class='bx bxl-codepen'></i>";

            nodeDiv.innerHTML = `
                <div class="node-step">${escapeHtml(step.step)}</div>
                <div class="node-title">${icon} 跳板节点</div>
                <div class="node-ip">${escapeHtml(step.attacker)}</div>
                <div class="node-action"><i class='bx bx-chevrons-right'></i> ${escapeHtml(stepType)}</div>
            `;
            container.appendChild(nodeDiv);

            if (idx < data.chains.length - 1 && data.chains[idx+1].step !== 1) {
                const arrow = document.createElement('div');
                arrow.className = "chain-arrow";
                arrow.innerHTML = "<i class='bx bx-right-arrow-alt'></i>";
                container.appendChild(arrow);
            }

            const isLastInChain = (idx === data.chains.length - 1) || (data.chains[idx+1].step === 1);
            if (isLastInChain) {
                const finalArrow = document.createElement('div');
                finalArrow.className = "chain-arrow";
                finalArrow.innerHTML = "<i class='bx bx-right-arrow-alt'></i>";
                container.appendChild(finalArrow);

                const finalTarget = document.createElement('div');
                finalTarget.className = `chain-node`;
                finalTarget.innerHTML = `
                    <div class="node-step"><i class='bx bx-crosshair'></i></div>
                    <div class="node-title"><i class='bx bx-target-lock'></i> 被落子资产</div>
                    <div class="node-ip">${escapeHtml(step.target)}</div>
                    <div class="node-action" style="color:var(--red);"><i class='bx bx-radio-circle-marked bx-burst'></i> ${escapeHtml(step.chain_name)} 目标</div>
                `;
                container.appendChild(finalTarget);
            }
        });
    } catch (e) {
        console.error('[fetchAttackChains]', e);
        showToast(`攻击链数据拉取失败：${e.message}`, 'error', 'fetchAttackChains');
    }
}

async function refreshTopology() {
    try {
        const res = await fetch('/api/topology');
        const data = await res.json();
        const container = document.getElementById('network-canvas');

        // 按有向节点对聚合重复流，避免扫描场景下同一链路叠画数十条边和满屏协议文字
        const edgeMap = new Map();
        (data.edges || []).forEach(e => {
            const key = `${e.from}->${e.to}`;
            const proto = (e.label || 'OTHER').toUpperCase();
            if (!edgeMap.has(key)) {
                edgeMap.set(key, { from: e.from, to: e.to, protos: new Set([proto]), count: 1 });
            } else {
                const agg = edgeMap.get(key);
                agg.protos.add(proto);
                agg.count += 1;
            }
        });
        const aggregatedEdges = Array.from(edgeMap.values()).map(agg => {
            const protoList = Array.from(agg.protos).join(', ');
            const hasReverse = edgeMap.has(`${agg.to}->${agg.from}`);
            return {
                from: agg.from,
                to: agg.to,
                width: Math.min(6, 1.2 + Math.log1p(agg.count) * 0.9),
                title: `${agg.from} → ${agg.to}\n协议: ${protoList} | 连接数: ${agg.count}`,
                smooth: hasReverse
                    ? { enabled: true, type: 'curvedCW', roundness: 0.18 }
                    : { enabled: true, type: 'continuous' }
            };
        });

        const options = {
            nodes: {
                shape: 'dot',
                size: 16,
                font: {
                    size: 12,
                    color: '#e0faff',
                    face: "Consolas, 'Courier New', monospace",
                    background: 'rgba(3, 10, 22, 0.82)',
                    strokeWidth: 0
                },
                borderWidth: 2
            },
            edges: {
                width: 1.5,
                arrows: { to: { enabled: true, scaleFactor: 0.55 } },
                color: { color: 'rgba(0, 243, 255, 0.35)', highlight: '#00f3ff', hover: '#00f3ff' },
                smooth: { type: 'continuous' }
            },
            interaction: {
                hover: true,
                tooltipDelay: 120
            },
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
            physics: {
                forceAtlas2Based: {
                    gravitationalConstant: -140,
                    centralGravity: 0.01,
                    springLength: 190,
                    springConstant: 0.06,
                    avoidOverlap: 0.9
                },
                maxVelocity: 40,
                solver: 'forceAtlas2Based',
                timestep: 0.35,
                stabilization: { enabled: true, iterations: 220, fit: true }
            }
        };
        const graphData = { nodes: new vis.DataSet(data.nodes), edges: new vis.DataSet(aggregatedEdges) };
        if(network !== null) { network.destroy(); }
        network = new vis.Network(container, graphData, options);

        network.once("stabilizationIterationsDone", function() {
            if (network) {
                network.setOptions({ physics: false });
                network.fit({ animation: { duration: 400, easingFunction: 'easeInOutQuad' } });
            }
        });

        network.on("selectNode", async function(params) {
            if (params.nodes.length > 0) {
                const nodeId = params.nodes[0];
                try {
                    const r = await fetch(`/api/node_info/${encodeURIComponent(nodeId)}`);
                    if (!r.ok) throw new Error(`HTTP ${r.status}`);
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
                    } else {
                        showToast(`获取节点 ${nodeId} 详情失败：${json.message || '未知错误'}`, 'warn', 'node_info');
                    }
                } catch(e) {
                    console.error('[node_info]', e);
                    showToast(`获取节点详情失败：${e.message}`, 'error', 'node_info');
                }
            }
        });
        network.on("deselectNode", function() {
            document.getElementById('nodeInspector').classList.remove('open');
        });

        // Force a canvas repaint and fit camera after rendering
        setTimeout(() => {
            if(network) {
                network.redraw();
                network.fit({ animation: { duration: 600, easingFunction: 'easeInOutQuad' } });
            }
        }, 300);

    } catch (e) {
        console.error("Topology Error:", e);
        showToast(`拓扑数据拉取失败：${e.message}`, 'error', 'topology');
    }
}

document.getElementById('loadScenarioBtn').addEventListener('click', async () => {
    const btn = document.getElementById('loadScenarioBtn');
    const select = document.getElementById('scenarioSelect');
    const scenario = select.value;

    btn.innerHTML = "<i class='bx bx-loader bx-spin'></i> 正在清空并注入...";
    btn.disabled = true;
    isSwitchingScenario = true;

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

            lastTrafficCount = null;
            if (tChart) {
                tChart.data.labels = [];
                tChart.data.datasets[0].data = [];
                tChart.update('none');
            }

            // Clear terminals & tables immediately visually
            document.getElementById('modelTerminal').innerText = "[系统日志] 模拟推演沙盘已刷新。等待 AI 入侵扫描指令...";
            document.getElementById('alertsTableBodyDashboard').innerHTML = '<tr><td colspan="5" class="empty-state">雷达静默：当前网络空间干净，无活跃攻防记录。</td></tr>';
            document.getElementById('alertsTableBodyThreats').innerHTML = '<tr><td colspan="5" class="empty-state">雷达静默：当前网络空间干净，无活跃攻防记录。</td></tr>';

            setTimeout(() => {
                btn.innerHTML = "<i class='bx bx-cloud-download'></i> 注入上述专属数据集";
                btn.style.color = "var(--cyan)"; btn.style.borderColor = "var(--cyan)";
                btn.disabled = false;
                isSwitchingScenario = false;
                fetchStats();
                refreshTopology();
                fetchEdgeLogs();
                if (document.getElementById('view-threats').classList.contains('active-view')) {
                    fetchThreatTypes();
                    fetchAttackChains();
                }
                if (document.getElementById('view-dataset').classList.contains('active-view')) {
                    loadDataset(currentDatasetTable || 'DeviceNode');
                }
                if (typeof syncDevicesWithBackend === 'function') {
                    syncDevicesWithBackend();
                }
            }, 1000);
        } else {
            isSwitchingScenario = false;
            btn.innerHTML = "<i class='bx bx-cloud-download'></i> 注入上述专属数据集";
            btn.disabled = false;
            showToast(`场景数据注入失败：${res.message || '服务端返回错误'}`, 'error');
        }
    } catch (e) {
        console.error(e);
        isSwitchingScenario = false;
        btn.innerHTML = "<i class='bx bx-cloud-download'></i> 注入上述专属数据集";
        btn.disabled = false;
        showToast(`场景数据注入请求失败：${e.message}`, 'error');
    }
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
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();

        if (json.metrics && json.metrics.accuracy > 0) {
            renderModelMetrics(json.metrics);
            saveModelMetrics(json.metrics);
        }

        term.innerText += json.model_output;
        term.innerText += `\n>> EXECUTION FINISHED <<\n[*] AI Isolated ${json.threats_found} Malicious Targets. Threats successfully routed to blocklist.\n`;

        fetchStats();
        fetchThreatTypes();
        fetchAttackChains(); // Also refresh the kill chain immediately
        if (typeof syncDevicesWithBackend === 'function') syncDevicesWithBackend();
    } catch (e) {
        term.innerText += `\n[FATAL ERROR]: Model disconnected or timeout exceeded: ${e}\n`;
        showToast(`AI 深度防御扫描执行失败：${e.message}`, 'error');
    }
    btn.innerHTML = "<i class='bx bx-scan'></i> 激活 AI 深度防御扫描";
    btn.style.borderColor = "var(--cyan)"; btn.style.color = "var(--cyan)";
});

// Dynamic SQL Dataset Viewer
window.loadDataset = async function(tableName) {
    currentDatasetTable = tableName;
    document.querySelectorAll('.dataset-tab-btn').forEach(btn => {
        btn.classList.toggle('active-tab', btn.getAttribute('data-table') === tableName);
    });
    const head = document.getElementById('datasetHead');
    const body = document.getElementById('datasetBody');
    body.innerHTML = '<tr><td colspan="10" class="empty-state"><i class="bx bx-loader bx-spin"></i> QUERY EXECUTING...</td></tr>';

    try {
        const res = await fetch(`/api/dataset/${encodeURIComponent(tableName)}`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        if (data.length === 0) {
            head.innerHTML = `<tr><th style="padding:15px; text-transform:uppercase;">[ SELECT * FROM ${escapeHtml(tableName)} LIMIT 100 ]</th></tr>`;
            body.innerHTML = '<tr><td colspan="10" class="empty-state">SQL Return Empty Record Set (0 rows).</td></tr>';
            return;
        }

        const columns = Object.keys(data[0]);
        head.innerHTML = '';
        const headTr = document.createElement('tr');
        columns.forEach(col => {
            const th = document.createElement('th');
            th.style.cssText = 'padding: 12px; border-bottom: 2px solid var(--purple); color: var(--cyan);';
            th.textContent = col;
            headTr.appendChild(th);
        });
        head.appendChild(headTr);

        body.innerHTML = '';
        data.forEach(row => {
            const tr = document.createElement('tr');
            tr.style.borderBottom = '1px solid rgba(255,255,255,0.05)';
            columns.forEach(col => {
                const td = document.createElement('td');
                td.style.cssText = 'padding: 10px 12px; font-family: monospace;';
                const val = row[col];
                if (typeof val === 'boolean') {
                    const span = document.createElement('span');
                    span.style.color = val ? 'var(--red)' : 'var(--green)';
                    span.textContent = val ? 'TRUE' : 'FALSE';
                    td.appendChild(span);
                } else if (typeof val === 'string' && /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/.test(val)) {
                    td.textContent = formatLocalDateTime(val);
                } else {
                    td.textContent = val !== null && val !== undefined ? String(val) : 'NULL';
                }
                tr.appendChild(td);
            });
            body.appendChild(tr);
        });

    } catch (e) {
        head.innerHTML = `<tr><th style="padding:15px; color:var(--red);">[ FETCH EXCEPTION: ${escapeHtml(tableName)} ]</th></tr>`;
        body.innerHTML = `<tr><td colspan="10" style="color:var(--red); padding:15px;">API Interruption: ${escapeHtml(e.message)}</td></tr>`;
        showToast(`数据集 ${tableName} 查询失败：${e.message}`, 'error', 'dataset');
    }
};

async function fetchEdgeLogs() {
    if (!document.getElementById('view-logs').classList.contains('active-view')) return;

    try {
        const res = await fetch('/api/logs');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const tbody = document.getElementById('edgeLogsBody');
        tbody.innerHTML = '';

        if(data.logs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state">等待数据包接入中...</td></tr>';
            return;
        }

        data.logs.forEach(lg => {
            const tr = document.createElement('tr');
            const specs = [
                { val: formatLocalDateTime(lg.time), cls: 'mono-cell', style: 'color:var(--text-sec);', tip: true },
                { val: lg.src, cls: 'mono-cell', style: 'color:#e0faff;', tip: true },
                { val: lg.dst, cls: 'mono-cell', style: 'color:var(--cyan);', tip: true },
                { val: lg.proto, cls: '', style: 'color:var(--purple); font-weight:900;', tip: false },
                { val: lg.bytes, cls: 'mono-cell', style: '', tip: true },
                { val: lg.duration, cls: 'mono-cell', style: '', tip: false },
            ];
            specs.forEach(s => {
                const td = document.createElement('td');
                if (s.cls) td.className = s.cls;
                if (s.style) td.style.cssText = s.style;
                const txt = s.val ?? '';
                td.textContent = txt;
                if (s.tip) td.title = String(txt);
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
    } catch (e) {
        console.error('[fetchEdgeLogs]', e);
        showToast(`边缘日志拉取失败：${e.message}`, 'error', 'fetchEdgeLogs');
    }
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
    restoreModelMetrics();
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
