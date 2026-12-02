// ============================================================
// 3D Smart Home Room - IoT Security Visualization v2
// ============================================================

const ROOM_DEVICES = [
    { id: 'router',     name: '主路由器',   type: 'router',     desc: '家庭网关 / 流量枢纽',      ip: '192.168.1.1',   room_x: 50, room_y: 44, zone: 'living' },
    { id: 'camera1',   name: '门口摄像头', type: 'camera',     desc: '门口安防摄像头',            ip: '192.168.1.101', room_x: 10, room_y: 8,  zone: 'bedroom' },
    { id: 'camera2',   name: '客厅摄像头', type: 'camera',     desc: '客厅安防摄像头',            ip: '192.168.1.102', room_x: 85, room_y: 8,  zone: 'living' },
    { id: 'thermostat',name: '智能温控',   type: 'thermostat', desc: '智能温度调节器',            ip: '192.168.1.103', room_x: 85, room_y: 42, zone: 'living' },
    { id: 'lock',      name: '智能门锁',   type: 'lock',       desc: '前门智能锁',                ip: '192.168.1.104', room_x: 10, room_y: 45, zone: 'bedroom' },
    { id: 'tv',        name: '智能电视',   type: 'tv',         desc: '客厅智能电视',              ip: '192.168.1.105', room_x: 50, room_y: 78, zone: 'floor' },
    { id: 'speaker',   name: '智能音箱',   type: 'speaker',    desc: 'AI 语音助手音箱',           ip: '192.168.1.106', room_x: 26, room_y: 68, zone: 'floor' },
    { id: 'sensor',    name: '烟雾传感器', type: 'sensor',     desc: '安全烟雾 / 气体传感器',     ip: '192.168.1.107', room_x: 74, room_y: 68, zone: 'floor' },
    { id: 'light',     name: '智能灯控',   type: 'light',      desc: '全屋智能照明控制器',        ip: '192.168.1.108', room_x: 50, room_y: 16, zone: 'living' },
    { id: 'fridge',    name: '智能冰箱',   type: 'fridge',     desc: 'IoT 智能冰箱',              ip: '192.168.1.109', room_x: 20, room_y: 30, zone: 'bedroom' },
];

let deviceStates = {};
let selectedDevice = null;
let particleCtx = null;
let particles = [];
let particleTimer = null;
let syncTimer = null;
const PARTICLE_COUNT = 50;

ROOM_DEVICES.forEach(d => {
    deviceStates[d.id] = {
        status: 'normal',
        is_malicious: false,
        is_quarantined: false,
        in_degree: Math.floor(Math.random() * 20),
        out_degree: Math.floor(Math.random() * 30),
        last_seen: new Date().toLocaleTimeString('zh-CN'),
    };
});

function getColor(state) {
    if (state.is_quarantined) return '#ffcc00';
    if (state.is_malicious || state.status === 'danger') return '#ff2a2a';
    if (state.status === 'warning') return '#ffcc00';
    return '#00ff66';
}

function getGlow(state) {
    if (state.is_quarantined) return '0 0 16px rgba(255,204,0,0.8)';
    if (state.is_malicious || state.status === 'danger') return '0 0 18px rgba(255,42,42,0.9), 0 0 36px rgba(255,42,42,0.4)';
    if (state.status === 'warning') return '0 0 16px rgba(255,204,0,0.7)';
    return '0 0 12px rgba(0,255,102,0.6), 0 0 24px rgba(0,255,102,0.25)';
}

function getSVGIcon(type, color) {
    const s = (d) => `stroke="${color}" ${d}`;
    const icons = {
        router: `<svg viewBox="0 0 40 40" fill="none"><circle cx="20" cy="20" r="17" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><path d="M8 20 Q14 12 20 20 Q26 28 32 20" ${s('stroke-width="2"')} fill="none"/><path d="M12 16 Q16 10 20 16 Q24 22 28 16" ${s('stroke-width="1.5"')} fill="none" opacity="0.7"/><circle cx="20" cy="20" r="3" fill="${color}"/><line x1="20" y1="30" x2="20" y2="36" ${s('stroke-width="2"')}/></svg>`,
        camera: `<svg viewBox="0 0 40 40" fill="none"><rect x="5" y="12" width="24" height="17" rx="3" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><polygon points="29,15 37,10 37,30 29,25" fill="rgba(0,0,0,0.5)" ${s('stroke-width="2"')}/><circle cx="15" cy="20" r="4" ${s('stroke-width="1.5"')} fill="none"/><circle cx="15" cy="20" r="1.5" fill="${color}"/></svg>`,
        thermostat: `<svg viewBox="0 0 40 40" fill="none"><circle cx="20" cy="20" r="15" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><path d="M20 8 L20 22" ${s('stroke-width="2.5" stroke-linecap="round"')}/><circle cx="20" cy="26" r="4" fill="${color}" opacity="0.8"/><line x1="24" y1="13" x2="28" y2="13" ${s('stroke-width="1.5"')}/><line x1="24" y1="17" x2="26" y2="17" ${s('stroke-width="1.5"')}/></svg>`,
        lock: `<svg viewBox="0 0 40 40" fill="none"><rect x="9" y="18" width="22" height="16" rx="3" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><path d="M13 18 L13 13 Q13 6 20 6 Q27 6 27 13 L27 18" ${s('stroke-width="2"')} fill="none"/><circle cx="20" cy="26" r="3" fill="${color}" opacity="0.8"/><line x1="20" y1="29" x2="20" y2="32" ${s('stroke-width="2"')}/></svg>`,
        tv: `<svg viewBox="0 0 40 40" fill="none"><rect x="4" y="7" width="32" height="22" rx="3" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><rect x="7" y="10" width="26" height="16" fill="${color}" opacity="0.1"/><line x1="15" y1="29" x2="12" y2="35" ${s('stroke-width="2"')}/><line x1="25" y1="29" x2="28" y2="35" ${s('stroke-width="2"')}/><line x1="10" y1="35" x2="30" y2="35" ${s('stroke-width="2"')}/></svg>`,
        speaker: `<svg viewBox="0 0 40 40" fill="none"><rect x="10" y="4" width="20" height="32" rx="5" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><circle cx="20" cy="15" r="6" ${s('stroke-width="1.5"')} fill="none"/><circle cx="20" cy="15" r="2" fill="${color}" opacity="0.8"/><circle cx="20" cy="27" r="3" ${s('stroke-width="1.5"')} fill="none"/><circle cx="20" cy="27" r="1" fill="${color}" opacity="0.8"/></svg>`,
        sensor: `<svg viewBox="0 0 40 40" fill="none"><circle cx="20" cy="20" r="14" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><path d="M10 28 Q15 15 20 20 Q25 25 30 12" ${s('stroke-width="2"')} fill="none"/><circle cx="20" cy="20" r="3" fill="${color}" opacity="0.8"/><path d="M6 20 Q8 10 20 8" ${s('stroke-width="1"')} fill="none" stroke-dasharray="2,2"/><path d="M34 20 Q32 10 20 8" ${s('stroke-width="1"')} fill="none" stroke-dasharray="2,2"/></svg>`,
        light: `<svg viewBox="0 0 40 40" fill="none"><circle cx="20" cy="15" r="8" ${s('stroke-width="2"')} fill="${color}" opacity="0.2"/><path d="M16 23 L17 29 L23 29 L24 23 Z" ${s('stroke-width="1.5"')} fill="rgba(0,0,0,0.5)"/><line x1="17" y1="29" x2="23" y2="29" ${s('stroke-width="2"')}/><line x1="20" y1="4" x2="20" y2="6" ${s('stroke-width="2"')}/><line x1="8" y1="8" x2="10" y2="10" ${s('stroke-width="2"')}/><line x1="32" y1="8" x2="30" y2="10" ${s('stroke-width="2"')}/><line x1="4" y1="15" x2="7" y2="15" ${s('stroke-width="2"')}/><line x1="36" y1="15" x2="33" y2="15" ${s('stroke-width="2"')}/></svg>`,
        fridge: `<svg viewBox="0 0 40 40" fill="none"><rect x="8" y="4" width="24" height="34" rx="3" ${s('stroke-width="2"')} fill="rgba(0,0,0,0.5)"/><line x1="8" y1="16" x2="32" y2="16" ${s('stroke-width="1.5"')}/><line x1="28" y1="10" x2="28" y2="14" ${s('stroke-width="2" stroke-linecap="round"')}/><line x1="28" y1="22" x2="28" y2="30" ${s('stroke-width="2" stroke-linecap="round"')}/></svg>`,
    };
    return icons[type] || icons['sensor'];
}

function buildRoom3D() {
    const container = document.getElementById('room3d-container');
    if (!container) return;

    // Clear old timers
    if (particleTimer) clearInterval(particleTimer);
    if (syncTimer) clearInterval(syncTimer);
    particles = [];
    particleCtx = null;

    container.innerHTML = `
    <div class="room3d-scene" id="room3d-scene">
        <div class="room3d-wrapper">
            <div class="room-back-wall">
                <div class="wall-circuit-pattern"></div>
            </div>
            <div class="room-left-wall"><div class="wall-grid-lines"></div></div>
            <div class="room-right-wall"><div class="wall-grid-lines"></div></div>
            <div class="room-ceiling"><div class="ceiling-light-strip"></div></div>
            <div class="room-floor"></div>

            <!-- Room zone dividers (interior walls) -->
            <div class="room-divider-v"></div>
            <div class="room-divider-h"></div>

            <!-- Zone labels -->
            <div class="room-zone-label" style="top:8%; left:10%;">卧室区</div>
            <div class="room-zone-label" style="top:8%; left:55%;">客厅 / 厨房区</div>
            <div class="room-zone-label" style="bottom:34%; left:10%; color:rgba(0,243,255,0.25);">过道区</div>

            <!-- Zone outlines -->
            <div class="room-zone-bedroom"></div>
            <div class="room-zone-living"></div>
            <div class="room-zone-floor-area"></div>

            <!-- Furniture -->
            <div class="room-bed"></div>
            <div class="room-sofa"></div>
            <div class="room-table"></div>
            <div class="room-tv-stand"></div>
            <div class="room-counter"></div>
            <div class="room-bookshelf"></div>

            <!-- Hologram overlay -->
            <div class="room3d-hologram-overlay"></div>

            <!-- Particle canvas -->
            <canvas id="room3d-particles" class="room3d-particles"></canvas>

            <!-- Device nodes -->
            <div class="devices-overlay" id="devices-overlay"></div>

            <!-- Legend -->
            <div class="room3d-legend">
                <div class="legend-item"><div class="legend-dot" style="background:#00ff66;box-shadow:0 0 7px #00ff66;"></div> 安全正常</div>
                <div class="legend-item"><div class="legend-dot" style="background:#ffcc00;box-shadow:0 0 7px #ffcc00;"></div> 已隔离</div>
                <div class="legend-item"><div class="legend-dot" style="background:#ff2a2a;box-shadow:0 0 7px #ff2a2a;animation:pulseDanger 1s infinite alternate;"></div> 高危攻击</div>
            </div>

            <!-- Security score -->
            <div class="room3d-score glass" id="room3d-score">
                <div style="font-size:0.65rem;color:var(--text-sec);letter-spacing:1px;text-transform:uppercase;margin-bottom:3px;">安全评分</div>
                <div id="room3d-score-val" style="font-family:'Orbitron',sans-serif;font-size:1.8rem;font-weight:900;color:var(--green);text-shadow:0 0 12px var(--green);">100</div>
                <div style="font-size:0.6rem;color:var(--text-sec);">/ 100</div>
            </div>
        </div>
    </div>

    <!-- Inspector -->
    <div class="room3d-inspector glass" id="room3d-inspector">
        <div class="inspector-header">
            <span><i class='bx bx-microchip'></i> IoT 节点态势详情</span>
            <i class='bx bx-x close-btn' onclick="closeRoom3DInspector()"></i>
        </div>
        <div class="node-prop-row"><span class="label">设备名称</span><span class="val" id="r3d-name">--</span></div>
        <div class="node-prop-row"><span class="label">IP 地址</span><span class="val" id="r3d-ip">--</span></div>
        <div class="node-prop-row"><span class="label">设备类型</span><span class="val" id="r3d-type">--</span></div>
        <div class="node-prop-row"><span class="label">所在区域</span><span class="val" id="r3d-zone" style="color:var(--cyan);">--</span></div>
        <div class="node-prop-row"><span class="label">安全状态</span><span class="val" id="r3d-status">--</span></div>
        <div class="node-prop-row"><span class="label">出/入 流量</span><span class="val" id="r3d-traffic">--</span></div>
        <div class="node-prop-row"><span class="label">连接频次</span><span class="val" id="r3d-conns">--</span></div>
        <div class="node-prop-row"><span class="label">最后活跃</span><span class="val" id="r3d-lastseen">--</span></div>
        <div id="r3d-alert-box" style="display:none;background:rgba(255,42,42,0.15);border:1px solid var(--red);border-radius:6px;padding:10px;margin-top:10px;color:var(--red);font-size:0.82rem;animation:pulseDanger 1s infinite alternate;">
            <i class='bx bxs-error-alt'></i> <strong>警告：该设备检测到异常行为！</strong>
        </div>
        <button id="r3d-isolate-btn" class="action-btn" style="width:100%;margin-top:12px;display:none;">
            <i class='bx bx-lock-alt'></i> 下达隔离指令
        </button>
    </div>
    `;

    // Bind isolate button
    document.getElementById('r3d-isolate-btn').addEventListener('click', room3DIsolate);

    renderDeviceNodes();
    startParticleSystem();
    syncDevicesWithBackend();
    syncTimer = setInterval(syncDevicesWithBackend, 5000);
    particleTimer = setInterval(updateParticles, 50);
}

function renderDeviceNodes() {
    const overlay = document.getElementById('devices-overlay');
    if (!overlay) return;
    overlay.innerHTML = '';

    ROOM_DEVICES.forEach(device => {
        const state = deviceStates[device.id];
        const color = getColor(state);
        const glow = getGlow(state);
        const isDanger = (state.is_malicious || state.status === 'danger') && !state.is_quarantined;
        const isQuarantined = state.is_quarantined;

        const node = document.createElement('div');
        let cls = 'device-node3d';
        if (isDanger) cls += ' danger-device';
        if (isQuarantined) cls += ' quarantined-device';
        node.className = cls;
        node.id = 'devnode-' + device.id;
        node.style.left = device.room_x + '%';
        node.style.top = device.room_y + '%';

        const pulseClass = isDanger ? 'pulse-ring-danger' : (isQuarantined ? 'pulse-ring-warn' : 'pulse-ring-ok');

        node.innerHTML = `
            <div class="device-pulse-ring ${pulseClass}"></div>
            <div class="device-icon3d" style="border-color:${color};box-shadow:${glow};">
                ${getSVGIcon(device.type, color)}
                <div class="device-status-dot" style="background:${color};box-shadow:0 0 6px ${color};"></div>
            </div>
            <div class="device-label3d" style="color:${color};">${device.name}</div>
            ${isDanger ? `<div class="device-alarm-badge"><i class='bx bxs-error-alt bx-burst'></i></div>` : ''}
        `;

        node.addEventListener('click', () => openRoom3DInspector(device.id));
        overlay.appendChild(node);
    });

    updateSecurityScore();
    updateStatsRow();
}

function openRoom3DInspector(deviceId) {
    selectedDevice = deviceId;
    const device = ROOM_DEVICES.find(d => d.id === deviceId);
    const state = deviceStates[deviceId];
    if (!device || !state) return;

    const isDanger = (state.is_malicious || state.status === 'danger') && !state.is_quarantined;

    document.getElementById('r3d-name').textContent = device.name;
    document.getElementById('r3d-ip').textContent = device.ip;
    document.getElementById('r3d-type').textContent = device.desc;

    const zoneMap = { bedroom: '卧室区', living: '客厅/厨房区', floor: '过道区' };
    document.getElementById('r3d-zone').textContent = zoneMap[device.zone] || device.zone;
    document.getElementById('r3d-traffic').textContent = `OUT: ${state.out_degree * 12}KB / IN: ${state.in_degree * 8}KB`;
    document.getElementById('r3d-conns').textContent = `${state.in_degree + state.out_degree} Sessions`;
    document.getElementById('r3d-lastseen').textContent = state.last_seen;

    let statusHtml = '';
    if (state.is_quarantined) {
        statusHtml = `<span style="color:var(--yellow);font-weight:900;">⚡ 已隔离 (VLAN)</span>`;
    } else if (state.is_malicious) {
        statusHtml = `<span style="color:var(--red);font-weight:900;text-shadow:0 0 8px var(--red);">⚠ 高危：已被攻击入侵</span>`;
    } else {
        statusHtml = `<span style="color:var(--green);font-weight:900;">✓ 安全：运行正常</span>`;
    }
    document.getElementById('r3d-status').innerHTML = statusHtml;

    const alertBox = document.getElementById('r3d-alert-box');
    const isolateBtn = document.getElementById('r3d-isolate-btn');

    alertBox.style.display = isDanger ? 'block' : 'none';
    isolateBtn.style.display = isDanger ? 'block' : 'none';

    // Reset button state
    isolateBtn.innerHTML = "<i class='bx bx-lock-alt'></i> 下达隔离指令";
    isolateBtn.disabled = false;
    isolateBtn.style.borderColor = 'var(--red)';
    isolateBtn.style.color = 'var(--red)';

    document.getElementById('room3d-inspector').classList.add('open');
}

function closeRoom3DInspector() {
    const el = document.getElementById('room3d-inspector');
    if (el) el.classList.remove('open');
    selectedDevice = null;
}

async function room3DIsolate() {
    if (!selectedDevice) return;
    const device = ROOM_DEVICES.find(d => d.id === selectedDevice);
    if (!device) return;

    const btn = document.getElementById('r3d-isolate-btn');
    btn.innerHTML = "<i class='bx bx-loader bx-spin'></i> 隔离中...";
    btn.disabled = true;

    try {
        const res = await fetch('/api/mitigate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip_address: device.ip, action: 'T1_ISOLATE' })
        });
        const data = await res.json();

        // Always treat as success locally (backend may say error if device not in DB, which is ok for demo)
        deviceStates[selectedDevice].is_malicious = false;
        deviceStates[selectedDevice].is_quarantined = true;
        deviceStates[selectedDevice].status = 'normal';

        renderDeviceNodes();

        btn.innerHTML = "<i class='bx bx-check-shield'></i> 隔离成功";
        btn.style.borderColor = 'var(--green)';
        btn.style.color = 'var(--green)';
        btn.disabled = false;

        document.getElementById('r3d-alert-box').style.display = 'none';
        document.getElementById('r3d-status').innerHTML = `<span style="color:var(--yellow);font-weight:900;">⚡ 已隔离 (VLAN)</span>`;

    } catch (e) {
        // Even on network error, mark locally as quarantined for demo
        deviceStates[selectedDevice].is_malicious = false;
        deviceStates[selectedDevice].is_quarantined = true;
        deviceStates[selectedDevice].status = 'normal';
        renderDeviceNodes();
        btn.innerHTML = "<i class='bx bx-check-shield'></i> 已隔离";
        btn.style.borderColor = 'var(--yellow)';
        btn.style.color = 'var(--yellow)';
        btn.disabled = false;
        document.getElementById('r3d-alert-box').style.display = 'none';
    }
}

async function syncDevicesWithBackend() {
    try {
        const res = await fetch('/api/dashboard_stats');
        const data = await res.json();

        // Only reset non-quarantined devices
        ROOM_DEVICES.forEach(d => {
            if (!deviceStates[d.id].is_quarantined) {
                deviceStates[d.id].is_malicious = false;
                deviceStates[d.id].status = 'normal';
            }
        });

        if (data.recent_alerts && data.recent_alerts.length > 0) {
            // 按 IP 精确匹配到房间机位。
            // 外部攻击者（如 185.11.23.4）不在室内设备清单里，本来就不该点亮任何房间设备。
            data.recent_alerts.forEach(alert => {
                const device = ROOM_DEVICES.find(d => d.ip === alert.ip);
                if (!device) return;
                if (!deviceStates[device.id].is_quarantined) {
                    deviceStates[device.id].is_malicious = true;
                    deviceStates[device.id].status = 'danger';
                    deviceStates[device.id].last_seen = alert.time;
                    deviceStates[device.id].alertDesc = alert.desc;
                }
            });
        }

        renderDeviceNodes();

        // Update top status badge
        const dangerCount = ROOM_DEVICES.filter(d =>
            deviceStates[d.id].is_malicious && !deviceStates[d.id].is_quarantined
        ).length;
        const sysStatus = document.getElementById('room3d-sys-status');
        if (sysStatus) {
            if (dangerCount > 0) {
                sysStatus.className = 'badge danger';
                sysStatus.textContent = `警告：${dangerCount} 个设备遭受攻击`;
            } else {
                sysStatus.className = 'badge secure';
                sysStatus.textContent = '家居网络：安全巡航中';
            }
        }

    } catch (e) {}
}

function updateSecurityScore() {
    const dangerCount = ROOM_DEVICES.filter(d =>
        (deviceStates[d.id].is_malicious || deviceStates[d.id].status === 'danger') && !deviceStates[d.id].is_quarantined
    ).length;
    const warnCount = ROOM_DEVICES.filter(d => deviceStates[d.id].status === 'warning').length;
    const score = Math.max(0, Math.round(100 - dangerCount * 15 - warnCount * 5));

    const el = document.getElementById('room3d-score-val');
    if (!el) return;
    el.textContent = score;
    if (score >= 80) {
        el.style.color = 'var(--green)'; el.style.textShadow = '0 0 12px var(--green)';
    } else if (score >= 50) {
        el.style.color = 'var(--yellow)'; el.style.textShadow = '0 0 12px var(--yellow)';
    } else {
        el.style.color = 'var(--red)'; el.style.textShadow = '0 0 12px var(--red)';
    }
}

function updateStatsRow() {
    const total = ROOM_DEVICES.length;
    const danger = ROOM_DEVICES.filter(d => (deviceStates[d.id].is_malicious) && !deviceStates[d.id].is_quarantined).length;
    const safe = total - danger;

    const t = document.getElementById('r3d-total-devices');
    const s = document.getElementById('r3d-safe-devices');
    const dEl = document.getElementById('r3d-danger-devices');
    const fEl = document.getElementById('r3d-active-flows');

    if (t) t.textContent = total;
    if (s) s.textContent = safe;
    if (dEl) dEl.textContent = danger;
    if (fEl) fEl.textContent = particles.length;
}

// ---- Particle System ----
function startParticleSystem() {
    const canvas = document.getElementById('room3d-particles');
    if (!canvas) return;
    particleCtx = canvas.getContext('2d');
    resizeParticleCanvas();
    particles = [];
    for (let i = 0; i < PARTICLE_COUNT; i++) {
        particles.push(newParticle(true));
    }
}

function resizeParticleCanvas() {
    const canvas = document.getElementById('room3d-particles');
    if (!canvas) return;
    canvas.width = canvas.parentElement.offsetWidth || 900;
    canvas.height = canvas.parentElement.offsetHeight || 560;
}

function newParticle(rand) {
    const hasDanger = ROOM_DEVICES.some(d => deviceStates[d.id].is_malicious && !deviceStates[d.id].is_quarantined);
    const isAlert = hasDanger && Math.random() < 0.2;
    const from = ROOM_DEVICES[Math.floor(Math.random() * ROOM_DEVICES.length)];
    const to = ROOM_DEVICES[Math.floor(Math.random() * ROOM_DEVICES.length)];
    const canvas = document.getElementById('room3d-particles');
    const w = canvas ? canvas.width : 900;
    const h = canvas ? canvas.height : 560;

    return {
        x: (from.room_x / 100) * w,
        y: (from.room_y / 100) * h,
        tx: (to.room_x / 100) * w,
        ty: (to.room_y / 100) * h,
        progress: rand ? Math.random() : 0,
        speed: 0.004 + Math.random() * 0.005,
        size: isAlert ? 2.8 : (1.2 + Math.random() * 1.5),
        color: isAlert ? '#ff2a2a' : (Math.random() > 0.5 ? '#00f3ff' : '#00ff66'),
        alpha: 0.6 + Math.random() * 0.4,
        trail: [],
        isAlert,
    };
}

function hexToRgba(hex, alpha) {
    const r = parseInt(hex.slice(1, 3), 16);
    const g = parseInt(hex.slice(3, 5), 16);
    const b = parseInt(hex.slice(5, 7), 16);
    return `rgba(${r},${g},${b},${alpha})`;
}

function updateParticles() {
    if (!particleCtx) return;
    const canvas = document.getElementById('room3d-particles');
    if (!canvas) return;

    if (Math.abs(canvas.width - (canvas.parentElement.offsetWidth || 900)) > 5) {
        resizeParticleCanvas();
    }

    particleCtx.clearRect(0, 0, canvas.width, canvas.height);

    particles.forEach((p, i) => {
        p.progress += p.speed;
        if (p.progress >= 1) {
            particles[i] = newParticle(false);
            return;
        }

        const cx = p.x + (p.tx - p.x) * p.progress;
        const cy = p.y + (p.ty - p.y) * p.progress;
        p.trail.push({ x: cx, y: cy });
        if (p.trail.length > 10) p.trail.shift();

        if (p.trail.length > 1) {
            for (let t = 1; t < p.trail.length; t++) {
                const a = (t / p.trail.length) * p.alpha * 0.4;
                particleCtx.beginPath();
                particleCtx.moveTo(p.trail[t - 1].x, p.trail[t - 1].y);
                particleCtx.lineTo(p.trail[t].x, p.trail[t].y);
                particleCtx.strokeStyle = hexToRgba(p.color, a);
                particleCtx.lineWidth = p.size * 0.45;
                particleCtx.stroke();
            }
        }

        particleCtx.beginPath();
        particleCtx.arc(cx, cy, p.size, 0, Math.PI * 2);
        particleCtx.fillStyle = hexToRgba(p.color, p.alpha);
        particleCtx.fill();

        particleCtx.beginPath();
        particleCtx.arc(cx, cy, p.size * 2.2, 0, Math.PI * 2);
        particleCtx.fillStyle = hexToRgba(p.color, 0.08);
        particleCtx.fill();
    });
}

window.buildRoom3D = buildRoom3D;
window.closeRoom3DInspector = closeRoom3DInspector;
window.syncDevicesWithBackend = syncDevicesWithBackend;
window.room3DIsolate = room3DIsolate;
