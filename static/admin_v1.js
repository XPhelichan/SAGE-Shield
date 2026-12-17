(function () {
    const AUTH_KEY = 'sage_v1_auth_v1';
    const HOME_KEY = 'sage_v1_current_home_id_v1';

    const state = {
        accessToken: null,
        refreshToken: null,
        user: null,
        homes: [],
        currentHomeId: null,
        members: [],
        gateways: [],
        devices: [],
        codes: [],
        approvals: [],
        alerts: [],
        notifications: [],
        auditLogs: [],
        deviceFilter: '',
        approvalStatus: 'pending',
        alertStatus: '',
        activeView: null,
        refreshPromise: null,
    };

    const LABELS = {
        mode: { personal: '个人模式', managed: '集体模式' },
        role: { owner: '所有者', admin: '管理员', member: '普通成员', platform_admin: '平台管理员' },
        policy: { auto_fallback: '倒计时自动隔离', admin_approval: '管理员审批 + 兜底隔离' },
        binding: {
            unclaimed: ['未认领', 'muted'],
            pending_confirm: ['待确认加入', 'yellow'],
            bound: ['已绑定', 'green'],
            rejected: ['已拒绝', 'red'],
        },
        source: { self_claim: '自行认领', admin_assign: '管理员分配', demo: '演示数据' },
        protection: {
            unprotected: ['未防护', 'muted'],
            protected: ['防护中', 'green'],
            pending_isolation: ['倒计时待隔离', 'yellow'],
            isolated: ['已隔离', 'red'],
            restricted: ['受限', 'purple'],
        },
        risk: { low: ['低危', 'green'], medium: ['中危', 'yellow'], high: ['高危', 'red'] },
        reqType: {
            restricted_add: '申请添加受限设备',
            restricted_remove: '申请解除设备限制',
            isolation_release: '申请解除隔离',
            isolation_approve: '中危隔离审批',
        },
        approvalStatus: {
            pending: ['待审批', 'yellow'],
            approved: ['已通过', 'green'],
            rejected: ['已驳回', 'red'],
            withdrawn: ['已撤回', 'muted'],
            expired: ['已过期', 'muted'],
        },
        execStatus: {
            not_started: ['未执行', 'muted'],
            success: ['执行成功', 'green'],
            failed: ['执行失败', 'red'],
        },
        alertStatus: {
            open: ['未处理', 'red'],
            acknowledged: ['已确认', 'yellow'],
            resolved: ['已解决', 'green'],
        },
        isoStatus: {
            pending_countdown: ['倒计时中', 'yellow'],
            active: ['隔离生效中', 'red'],
            released: ['已解除', 'green'],
            cancelled: ['已取消', 'muted'],
            rejected: ['已驳回', 'muted'],
            expired: ['已过期', 'muted'],
            failed: ['执行失败', 'red'],
        },
        codeType: { invite: '家庭邀请码', claim: '设备认领码' },
        codeStatus: {
            active: ['有效', 'green'],
            used: ['已用完', 'muted'],
            expired: ['已过期', 'red'],
            revoked: ['已作废', 'muted'],
        },
    };

    const $ = (id) => document.getElementById(id);
    const esc = (v) => (typeof window.escapeHtml === 'function' ? window.escapeHtml(v) : String(v ?? ''));
    const fmtTime = (v) => (typeof window.formatLocalDateTime === 'function' ? window.formatLocalDateTime(v) : String(v || '--'));
    const toast = (msg, type = 'info', key = null) => {
        if (typeof window.showToast === 'function') window.showToast(msg, type, key);
    };

    function tagHtml(text, tone = '') {
        return `<span class="v1-tag ${tone}">${esc(text)}</span>`;
    }

    function mapTag(mapObj, key) {
        const pair = mapObj[key];
        if (!pair) return tagHtml(key || '--', 'muted');
        return tagHtml(pair[0], pair[1]);
    }

    function getCurrentHome() {
        return state.homes.find((h) => Number(h.id) === Number(state.currentHomeId)) || null;
    }

    function isCurrentHomeAdmin() {
        if (state.user && state.user.role === 'platform_admin') return true;
        const h = getCurrentHome();
        return Boolean(h && (h.role === 'owner' || h.role === 'admin'));
    }

    function isCurrentHomeOwner() {
        if (state.user && state.user.role === 'platform_admin') return true;
        const h = getCurrentHome();
        return Boolean(h && h.role === 'owner');
    }

    function memberNameById(uid) {
        if (uid === null || uid === undefined) return '未分配';
        const m = state.members.find((item) => Number(item.user_id) === Number(uid));
        return m ? m.username : `用户#${uid}`;
    }

    function saveSession() {
        try {
            if (state.accessToken) {
                localStorage.setItem(AUTH_KEY, JSON.stringify({
                    accessToken: state.accessToken,
                    refreshToken: state.refreshToken,
                }));
            } else {
                localStorage.removeItem(AUTH_KEY);
            }
            if (state.currentHomeId) {
                localStorage.setItem(HOME_KEY, String(state.currentHomeId));
            } else {
                localStorage.removeItem(HOME_KEY);
            }
        } catch (_) {}
    }

    function loadSavedSession() {
        try {
            const raw = localStorage.getItem(AUTH_KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                state.accessToken = parsed.accessToken || null;
                state.refreshToken = parsed.refreshToken || null;
            }
            const hid = localStorage.getItem(HOME_KEY);
            if (hid && !Number.isNaN(Number(hid))) {
                state.currentHomeId = Number(hid);
            }
        } catch (_) {}
    }

    function clearSession(silent = false) {
        state.accessToken = null;
        state.refreshToken = null;
        state.user = null;
        state.homes = [];
        state.currentHomeId = null;
        state.members = [];
        state.gateways = [];
        state.devices = [];
        state.codes = [];
        state.approvals = [];
        state.alerts = [];
        state.notifications = [];
        state.auditLogs = [];
        saveSession();
        renderSessionBar();
        renderAuthGates();
        updateBadges();
        if (!silent) toast('已退出管理端账号', 'info');
    }

    async function refreshAccessToken() {
        if (!state.refreshToken) return false;
        if (state.refreshPromise) return state.refreshPromise;
        state.refreshPromise = (async () => {
            try {
                const res = await fetch('/api/v1/auth/refresh', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ refresh_token: state.refreshToken }),
                });
                if (!res.ok) return false;
                const data = await res.json();
                state.accessToken = data.access_token;
                state.refreshToken = data.refresh_token || state.refreshToken;
                saveSession();
                return true;
            } catch (_) {
                return false;
            } finally {
                state.refreshPromise = null;
            }
        })();
        return state.refreshPromise;
    }

    async function api(path, options = {}, retryAuth = true) {
        const headers = Object.assign({}, options.headers || {});
        if (options.body !== undefined && !headers['Content-Type']) {
            headers['Content-Type'] = 'application/json';
        }
        if (state.accessToken && !options.noAuth) {
            headers.Authorization = `Bearer ${state.accessToken}`;
        }
        const res = await fetch(`/api/v1${path}`, {
            method: options.method || 'GET',
            headers,
            body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        });
        if (res.status === 401 && retryAuth && !options.noAuth && state.refreshToken) {
            const refreshed = await refreshAccessToken();
            if (refreshed) return api(path, options, false);
            clearSession(true);
            throw new Error('登录状态已失效，请重新登录');
        }
        let data = null;
        try {
            data = await res.json();
        } catch (_) {}
        if (!res.ok) {
            const detail = data && data.detail
                ? (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail))
                : `HTTP ${res.status}`;
            throw new Error(detail);
        }
        return data;
    }

    // ── Modals ─────────────────────────────────────────────────
    function openAuthModal(tab = 'login') {
        switchAuthTab(tab);
        $('v1AuthModal').classList.remove('hidden');
    }

    function closeAuthModal() {
        $('v1AuthModal').classList.add('hidden');
    }

    function switchAuthTab(tab) {
        document.querySelectorAll('[data-auth-tab]').forEach((btn) => {
            btn.classList.toggle('active', btn.getAttribute('data-auth-tab') === tab);
        });
        $('v1LoginForm').classList.toggle('hidden', tab !== 'login');
        $('v1RegisterForm').classList.toggle('hidden', tab !== 'register');
    }

    function openActionModal(title, htmlContent, onMount) {
        $('v1ActionModalTitle').textContent = title;
        const body = $('v1ActionModalBody');
        body.innerHTML = htmlContent;
        $('v1ActionModal').classList.remove('hidden');
        if (typeof onMount === 'function') onMount(body);
    }

    function closeActionModal() {
        $('v1ActionModal').classList.add('hidden');
        $('v1ActionModalBody').innerHTML = '';
    }

    // ── Session & Gates Rendering ──────────────────────────────
    function renderSessionBar() {
        const homeWrap = $('v1HomeSwitchWrap');
        const userLabel = $('v1UserLabel');
        const openBtn = $('v1OpenAuthBtn');
        const logoutBtn = $('v1LogoutBtn');

        if (!state.user) {
            homeWrap.classList.add('hidden');
            userLabel.textContent = '未登录管理端';
            openBtn.classList.remove('hidden');
            logoutBtn.classList.add('hidden');
            return;
        }

        openBtn.classList.add('hidden');
        logoutBtn.classList.remove('hidden');
        const curHome = getCurrentHome();
        const roleLabel = curHome ? (LABELS.role[curHome.role] || curHome.role) : '未选家庭';
        userLabel.textContent = `${state.user.username} (${roleLabel})`;

        const select = $('v1HomeSelect');
        select.innerHTML = '';
        if (state.homes.length === 0) {
            homeWrap.classList.add('hidden');
        } else {
            homeWrap.classList.remove('hidden');
            state.homes.forEach((h) => {
                const opt = document.createElement('option');
                opt.value = String(h.id);
                opt.textContent = `#${h.id} ${h.name} (${LABELS.role[h.role] || h.role})`;
                if (Number(h.id) === Number(state.currentHomeId)) opt.selected = true;
                select.appendChild(opt);
            });
            const modeTag = $('v1HomeModeTag');
            if (curHome) {
                modeTag.textContent = LABELS.mode[curHome.mode] || curHome.mode;
                modeTag.className = `v1-tag ${curHome.mode === 'managed' ? 'purple' : 'green'}`;
            }
        }
    }

    function renderAuthGates() {
        const loggedIn = Boolean(state.user);
        document.querySelectorAll('[data-v1-gate]').forEach((gate) => {
            if (loggedIn) {
                gate.classList.add('hidden');
                gate.innerHTML = '';
            } else {
                gate.classList.remove('hidden');
                gate.innerHTML = `
                    <h3><i class='bx bx-lock-alt'></i> 请先登录 SAGE-Shield 业务管理端</h3>
                    <p>登录后可管理个人/集体家庭、模拟网关、设备认领与分配、邀请码/认领码、低/中/高危分级隔离、审批流与审计日志。</p>
                    <div class="v1-inline-actions">
                        <button class="v1-btn v1-btn-cyan" data-gate-action="open-login" type="button"><i class='bx bx-log-in'></i> 账号登录 / 注册</button>
                        <button class="v1-btn v1-btn-purple" data-gate-action="demo-admin" type="button"><i class='bx bx-crown'></i> 管理员一键演示登录</button>
                        <button class="v1-btn v1-btn-ghost" data-gate-action="demo-member" type="button"><i class='bx bx-user'></i> 普通成员一键演示登录</button>
                    </div>
                `;
            }
        });
        document.querySelectorAll('[data-v1-body]').forEach((body) => {
            body.classList.toggle('hidden', !loggedIn);
        });
    }

    function updateBadges() {
        const pendingApprovals = state.approvals.filter((a) => a.status === 'pending').length;
        const appBadge = $('navApprovalBadge');
        if (appBadge) {
            appBadge.textContent = String(pendingApprovals);
            appBadge.classList.toggle('hidden', pendingApprovals === 0);
        }
        const unreadNotifs = state.notifications.filter((n) => !n.read_at).length;
        const notifBadge = $('navNotifBadge');
        if (notifBadge) {
            notifBadge.textContent = String(unreadNotifs);
            notifBadge.classList.toggle('hidden', unreadNotifs === 0);
        }
    }

    // ── Auth Flows (F-18) ──────────────────────────────────────
    async function hydrateAuth() {
        if (!state.accessToken) {
            renderSessionBar();
            renderAuthGates();
            return;
        }
        try {
            const me = await api('/auth/me');
            state.user = me.user;
            state.homes = Array.isArray(me.homes) ? me.homes : [];
            if (state.homes.length > 0) {
                const exists = state.homes.some((h) => Number(h.id) === Number(state.currentHomeId));
                if (!exists) state.currentHomeId = state.homes[0].id;
            } else {
                state.currentHomeId = null;
            }
            saveSession();
            renderSessionBar();
            renderAuthGates();
            await refreshCurrentHomeAll();
        } catch (err) {
            clearSession(true);
            toast(err.message, 'warn', 'v1-auth-hydrate');
        }
    }

    async function handleAuthSuccess(payload, label) {
        state.accessToken = payload.access_token;
        state.refreshToken = payload.refresh_token;
        state.user = payload.user;
        saveSession();
        closeAuthModal();
        toast(`${label}成功：${payload.user.username}`, 'info');
        await hydrateAuth();
    }

    async function doDemoLogin(account) {
        try {
            const payload = await api('/auth/demo-login', {
                method: 'POST',
                body: { account },
                noAuth: true,
            });
            await handleAuthSuccess(payload, account === 'admin' ? '管理员演示登录' : '成员演示登录');
        } catch (err) {
            toast(`演示登录失败：${err.message}`, 'error');
        }
    }

    // ── Data Loaders ───────────────────────────────────────────
    async function refreshHomesList() {
        if (!state.user) return;
        const homes = await api('/homes');
        state.homes = Array.isArray(homes) ? homes : [];
        if (state.homes.length > 0 && !state.homes.some((h) => Number(h.id) === Number(state.currentHomeId))) {
            state.currentHomeId = state.homes[0].id;
        } else if (state.homes.length === 0) {
            state.currentHomeId = null;
        }
        saveSession();
        renderSessionBar();
        renderCurrentHomePanel();
    }

    async function refreshNotifications() {
        if (!state.user) return;
        try {
            const list = await api('/notifications?unread_only=false');
            state.notifications = Array.isArray(list) ? list : [];
            renderNotifications();
            updateBadges();
        } catch (err) {
            toast(`通知加载失败：${err.message}`, 'error', 'v1-notifs');
        }
    }

    async function refreshCurrentHomeAll() {
        renderCurrentHomePanel();
        if (!state.user) return;
        await refreshNotifications();

        const hid = state.currentHomeId;
        if (!hid) {
            state.members = [];
            state.gateways = [];
            state.devices = [];
            state.codes = [];
            state.approvals = [];
            state.alerts = [];
            state.auditLogs = [];
            renderMembers();
            renderCodes();
            renderGateways();
            renderDevices();
            renderApprovals();
            renderAlerts();
            renderAuditLogs();
            updateBadges();
            return;
        }

        const isAdmin = isCurrentHomeAdmin();
        const tasks = [
            api(`/homes/${hid}/members`).then((d) => { state.members = d || []; }).catch(() => { state.members = []; }),
            api(`/gateways?home_id=${hid}`).then((d) => { state.gateways = d || []; }).catch(() => { state.gateways = []; }),
            api(`/devices?home_id=${hid}${state.deviceFilter ? `&binding_status=${encodeURIComponent(state.deviceFilter)}` : ''}`)
                .then((d) => { state.devices = d || []; }).catch(() => { state.devices = []; }),
            api(`/approvals?home_id=${hid}${state.approvalStatus ? `&status=${encodeURIComponent(state.approvalStatus)}` : ''}`)
                .then((d) => { state.approvals = d || []; }).catch(() => { state.approvals = []; }),
            api(`/alerts?home_id=${hid}${state.alertStatus ? `&status=${encodeURIComponent(state.alertStatus)}` : ''}`)
                .then((d) => { state.alerts = d || []; }).catch(() => { state.alerts = []; }),
        ];

        if (isAdmin) {
            tasks.push(
                api(`/codes?home_id=${hid}`).then((d) => { state.codes = d || []; }).catch(() => { state.codes = []; }),
                api(`/audit-logs?home_id=${hid}&limit=200`).then((d) => { state.auditLogs = d || []; }).catch(() => { state.auditLogs = []; })
            );
        } else {
            state.codes = [];
            state.auditLogs = [];
        }

        await Promise.all(tasks);
        renderCurrentHomePanel();
        renderMembers();
        renderCodes();
        renderGateways();
        renderDevices();
        renderApprovals();
        renderAlerts();
        renderAuditLogs();
        updateBadges();
    }

    // ── View 8: Homes, Members & Codes (F-19, F-21) ────────────
    function renderCurrentHomePanel() {
        const card = $('v1CurrentHomeCard');
        const controls = $('v1HomeAdminControls');
        const upgradeBtn = $('v1UpgradeHomeBtn');
        const policySelect = $('v1PolicySelect');
        const codeGenWrap = $('v1CodeGeneratorWrap');
        const home = getCurrentHome();

        if (!home) {
            card.innerHTML = '<div class="empty-state" style="padding:18px;">暂无已加入的家庭，请在左侧创建或兑换邀请码加入。</div>';
            controls.classList.add('hidden');
            codeGenWrap.classList.add('hidden');
            return;
        }

        card.innerHTML = `
            <div class="v1-kv-item"><div class="k">家庭 / 组织</div><div class="v">#${home.id} ${esc(home.name)}</div></div>
            <div class="v1-kv-item"><div class="k">当前模式</div><div class="v">${tagHtml(LABELS.mode[home.mode] || home.mode, home.mode === 'managed' ? 'purple' : 'green')}</div></div>
            <div class="v1-kv-item"><div class="k">我的角色</div><div class="v">${tagHtml(LABELS.role[home.role] || home.role, isCurrentHomeAdmin() ? 'cyan' : 'muted')}</div></div>
            <div class="v1-kv-item"><div class="k">中危默认策略</div><div class="v">${esc(LABELS.policy[home.medium_risk_policy] || home.medium_risk_policy)}</div></div>
        `;

        const isAdmin = isCurrentHomeAdmin();
        controls.classList.toggle('hidden', !isAdmin);
        codeGenWrap.classList.toggle('hidden', !isAdmin);
        if (isAdmin) {
            const sig = `${home.id}:${home.medium_risk_policy || 'auto_fallback'}`;
            if (policySelect.dataset.syncedSig !== sig) {
                policySelect.value = home.medium_risk_policy || 'auto_fallback';
                policySelect.dataset.syncedSig = sig;
            }
            upgradeBtn.classList.toggle('hidden', !(home.mode === 'personal' && isCurrentHomeOwner()));
        }
    }

    function renderMembers() {
        $('v1MemberCount').textContent = `${state.members.length} 人`;
        const tbody = $('v1MembersBody');
        const assignSel = $('v1DevAssignSelect');
        const prevAssign = assignSel.value;

        assignSel.innerHTML = '<option value="">暂不分配（设为未认领 unclaimed）</option>';
        state.members.forEach((m) => {
            const opt = document.createElement('option');
            opt.value = String(m.user_id);
            opt.textContent = `分配给：${m.username} (${LABELS.role[m.role] || m.role})`;
            assignSel.appendChild(opt);
        });
        if (prevAssign && state.members.some((m) => String(m.user_id) === prevAssign)) {
            assignSel.value = prevAssign;
        }

        if (state.members.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-state">暂无成员数据</td></tr>';
            return;
        }
        tbody.innerHTML = state.members.map((m) => `
            <tr>
                <td class="mono-cell">#${m.user_id}</td>
                <td>${esc(m.username)}</td>
                <td class="mono-cell">${esc(m.phone || '--')}</td>
                <td>${tagHtml(LABELS.role[m.role] || m.role, m.role === 'member' ? 'muted' : 'cyan')}</td>
                <td class="mono-cell">${esc(fmtTime(m.joined_at))}</td>
            </tr>
        `).join('');
    }

    function renderCodes() {
        const devSel = $('v1ClaimDeviceSelect');
        const prevDev = devSel.value;
        devSel.innerHTML = '<option value="">选择设备生成认领码...</option>';
        state.devices.forEach((d) => {
            const opt = document.createElement('option');
            opt.value = d.device_id;
            opt.textContent = `${d.name} (${d.device_id})`;
            devSel.appendChild(opt);
        });
        if (prevDev && state.devices.some((d) => d.device_id === prevDev)) {
            devSel.value = prevDev;
        }

        const tbody = $('v1CodesBody');
        if (!isCurrentHomeAdmin()) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state">仅管理员可生成和查看邀请码/认领码</td></tr>';
            return;
        }
        if (state.codes.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state">尚未生成邀请码或认领码</td></tr>';
            return;
        }
        tbody.innerHTML = state.codes.map((c) => `
            <tr>
                <td class="mono-cell">
                    <strong>${esc(c.code)}</strong>
                    <button class="v1-btn-sm v1-btn-ghost" data-copy-code="${esc(c.code)}" type="button" title="复制"><i class='bx bx-copy'></i></button>
                </td>
                <td>${tagHtml(LABELS.codeType[c.code_type] || c.code_type, c.code_type === 'invite' ? 'cyan' : 'purple')}</td>
                <td class="mono-cell">${esc(c.device_id || '--')}</td>
                <td class="mono-cell">${c.used_count} / ${c.max_uses}</td>
                <td>${mapTag(LABELS.codeStatus, c.status)}</td>
                <td class="mono-cell">${esc(fmtTime(c.expires_at))}</td>
            </tr>
        `).join('');
    }

    // ── View 9: Gateways, Devices & Isolation (F-20, F-22) ─────
    function renderGateways() {
        $('v1GatewayCount').textContent = `${state.gateways.length} 台`;
        const bindForm = $('v1BindGatewayForm');
        bindForm.classList.toggle('hidden', !isCurrentHomeAdmin());
        $('v1CreateDeviceForm').classList.toggle('hidden', !isCurrentHomeAdmin());

        const tbody = $('v1GatewaysBody');
        if (state.gateways.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state">当前家庭未绑定网关</td></tr>';
            return;
        }
        tbody.innerHTML = state.gateways.map((g) => `
            <tr>
                <td><strong>${esc(g.name)}</strong></td>
                <td class="mono-cell">${esc(g.gateway_uid)}</td>
                <td>${tagHtml(g.adapter_type, g.adapter_type === 'mock' ? 'purple' : 'cyan')}</td>
                <td>${tagHtml(g.status, g.status === 'online' ? 'green' : 'red')}</td>
                <td class="mono-cell">${esc(fmtTime(g.last_seen))}</td>
                <td><button class="v1-btn-sm v1-btn-cyan" data-gw-heartbeat="${g.id}" type="button"><i class='bx bx-pulse'></i> 心跳</button></td>
            </tr>
        `).join('');
    }

    function renderDevices() {
        const tbody = $('v1DevicesBody');
        if (state.devices.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-state">当前筛选条件下暂无设备</td></tr>';
            return;
        }

        const isAdmin = isCurrentHomeAdmin();
        const home = getCurrentHome();
        const isPersonal = home && home.mode === 'personal';

        tbody.innerHTML = state.devices.map((d) => {
            const actions = [];
            if (d.binding_status === 'unclaimed' && d.protection_status !== 'restricted') {
                actions.push(`<button class="v1-btn-sm v1-btn-green" data-dev-act="claim" data-dev-id="${esc(d.device_id)}" type="button">认领</button>`);
            }
            if (d.binding_status === 'pending_confirm' && (isAdmin || Number(d.owner_user_id) === Number(state.user.id))) {
                actions.push(`<button class="v1-btn-sm v1-btn-green" data-dev-act="confirm" data-dev-id="${esc(d.device_id)}" type="button">确认加入</button>`);
            }
            if (isAdmin) {
                actions.push(`<button class="v1-btn-sm v1-btn-cyan" data-dev-act="assign" data-dev-id="${esc(d.device_id)}" type="button">分配</button>`);
                actions.push(`<button class="v1-btn-sm v1-btn-purple" data-dev-act="restrict" data-dev-id="${esc(d.device_id)}" type="button">标记受限</button>`);
                actions.push(`<button class="v1-btn-sm v1-btn-yellow" data-dev-act="risk" data-dev-id="${esc(d.device_id)}" type="button">风险事件</button>`);
            } else {
                if (d.protection_status === 'restricted' || d.restriction_type !== 'none') {
                    actions.push(`<button class="v1-btn-sm v1-btn-purple" data-dev-act="req-restrict" data-req-type="restricted_remove" data-dev-id="${esc(d.device_id)}" type="button">申请解除限制</button>`);
                } else if (d.binding_status !== 'bound') {
                    actions.push(`<button class="v1-btn-sm v1-btn-purple" data-dev-act="req-restrict" data-req-type="restricted_add" data-dev-id="${esc(d.device_id)}" type="button">申请添加</button>`);
                }
            }

            if (d.protection_status === 'pending_isolation') {
                actions.push(`<button class="v1-btn-sm v1-btn-red" data-dev-act="iso-confirm" data-dev-id="${esc(d.device_id)}" type="button">立即隔离</button>`);
                actions.push(`<button class="v1-btn-sm v1-btn-ghost" data-dev-act="iso-cancel" data-dev-id="${esc(d.device_id)}" type="button">取消倒计时</button>`);
            }
            if (d.protection_status === 'isolated') {
                if (isAdmin || isPersonal) {
                    actions.push(`<button class="v1-btn-sm v1-btn-green" data-dev-act="iso-release" data-dev-id="${esc(d.device_id)}" type="button">解除隔离</button>`);
                } else {
                    actions.push(`<button class="v1-btn-sm v1-btn-yellow" data-dev-act="iso-release-req" data-dev-id="${esc(d.device_id)}" type="button">申请解除隔离</button>`);
                }
            }
            actions.push(`<button class="v1-btn-sm v1-btn-ghost" data-dev-act="iso-history" data-dev-id="${esc(d.device_id)}" type="button">隔离记录</button>`);

            const restrictNote = d.restriction_reason ? `<div class="v1-subtext" style="color:#dca0ff;">限制原因：${esc(d.restriction_reason)}</div>` : '';

            return `
                <tr>
                    <td>
                        <strong>${esc(d.name)}</strong>
                        <div class="v1-subtext mono-cell">${esc(d.device_id)} · ${esc(d.device_type)}</div>
                    </td>
                    <td>
                        <div class="mono-cell">${esc(d.ip_address || '--')}</div>
                        <div class="v1-subtext">${esc(d.room || '未标注房间')}</div>
                    </td>
                    <td>
                        <div>${mapTag(LABELS.binding, d.binding_status)} ${tagHtml(LABELS.source[d.binding_source] || d.binding_source, 'muted')}</div>
                        <div class="v1-subtext" style="margin-top:4px;">归属：${esc(memberNameById(d.owner_user_id))}</div>
                    </td>
                    <td>
                        <div>${mapTag(LABELS.protection, d.protection_status)} ${mapTag(LABELS.risk, d.risk_level)}</div>
                        ${restrictNote}
                    </td>
                    <td><div class="v1-ops-cell">${actions.join('')}</div></td>
                </tr>
            `;
        }).join('');
    }

    // ── View 10: Approval Center (F-23) ────────────────────────
    function renderApprovals() {
        const tbody = $('v1ApprovalsBody');
        if (state.approvals.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty-state">当前条件下暂无审批单</td></tr>';
            return;
        }
        const isAdmin = isCurrentHomeAdmin();
        tbody.innerHTML = state.approvals.map((a) => {
            const ops = [];
            if (a.status === 'pending') {
                if (isAdmin) {
                    ops.push(`<button class="v1-btn-sm v1-btn-green" data-app-act="approve" data-app-id="${a.id}" type="button">通过</button>`);
                    ops.push(`<button class="v1-btn-sm v1-btn-red" data-app-act="reject" data-app-id="${a.id}" type="button">驳回</button>`);
                }
                if (state.user && Number(a.applicant_id) === Number(state.user.id)) {
                    ops.push(`<button class="v1-btn-sm v1-btn-ghost" data-app-act="withdraw" data-app-id="${a.id}" type="button">撤回</button>`);
                }
            } else {
                ops.push('<span class="v1-subtext">已归档</span>');
            }
            const extra = [];
            if (a.decision_reason) extra.push(`意见：${esc(a.decision_reason)}`);
            if (a.execution_error) extra.push(`<span style="color:#ff8e8e;">错误：${esc(a.execution_error)}</span>`);
            return `
                <tr>
                    <td class="mono-cell">#${a.id}</td>
                    <td>${tagHtml(LABELS.reqType[a.request_type] || a.request_type, 'purple')}</td>
                    <td><strong>${esc(a.device_name || '--')}</strong><div class="v1-subtext mono-cell">${esc(a.device_id || '')}</div></td>
                    <td><div>${esc(a.applicant_username || `#${a.applicant_id}`)}</div><div class="v1-subtext">${esc(a.reason || '--')}</div></td>
                    <td>
                        <div>${mapTag(LABELS.approvalStatus, a.status)} ${mapTag(LABELS.execStatus, a.execution_status)}</div>
                        ${extra.length ? `<div class="v1-subtext" style="margin-top:4px;">${extra.join(' · ')}</div>` : ''}
                    </td>
                    <td class="mono-cell">
                        <div>建：${esc(fmtTime(a.created_at))}</div>
                        ${a.decided_at ? `<div>批：${esc(fmtTime(a.decided_at))}</div>` : ''}
                    </td>
                    <td><div class="v1-ops-cell">${ops.join('')}</div></td>
                </tr>
            `;
        }).join('');
    }

    // ── View 11: Alerts, Notifications & Audit (F-24) ──────────
    function renderAlerts() {
        const tbody = $('v1AlertsBody');
        $('v1DemoInjectBtn').disabled = !isCurrentHomeAdmin();
        if (state.alerts.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-state">暂无业务告警</td></tr>';
            return;
        }
        tbody.innerHTML = state.alerts.map((a) => {
            const ops = [];
            if (a.status === 'open') {
                ops.push(`<button class="v1-btn-sm v1-btn-yellow" data-alert-act="ack" data-alert-id="${a.id}" type="button">确认</button>`);
            }
            if (a.status !== 'resolved') {
                ops.push(`<button class="v1-btn-sm v1-btn-green" data-alert-act="resolve" data-alert-id="${a.id}" type="button">解决</button>`);
            } else {
                ops.push('<span class="v1-subtext">已关闭</span>');
            }
            return `
                <tr>
                    <td>
                        <strong>${esc(a.device_name || '--')}</strong>
                        <div style="margin-top:4px;">${mapTag(LABELS.risk, a.severity)}</div>
                    </td>
                    <td>
                        <div>${esc(a.alert_type)}</div>
                        <div class="v1-subtext">${esc(a.description || '--')}</div>
                    </td>
                    <td>${mapTag(LABELS.alertStatus, a.status)}</td>
                    <td class="mono-cell">${esc(fmtTime(a.created_at))}</td>
                    <td><div class="v1-ops-cell">${ops.join('')}</div></td>
                </tr>
            `;
        }).join('');
    }

    function renderNotifications() {
        const container = $('v1NotifsList');
        if (state.notifications.length === 0) {
            container.innerHTML = '<div class="empty-state" style="padding:24px;">暂无个人通知</div>';
            return;
        }
        container.innerHTML = state.notifications.map((n) => `
            <div class="v1-notif-item ${n.read_at ? '' : 'unread'}">
                <div>
                    <div class="v1-notif-title">${esc(n.title)} ${n.read_at ? '' : tagHtml('未读', 'cyan')}</div>
                    <div class="v1-notif-body">${esc(n.body)}</div>
                    <div class="v1-notif-time">${esc(fmtTime(n.created_at))}</div>
                </div>
                ${n.read_at
                    ? '<span class="v1-subtext">已读</span>'
                    : `<button class="v1-btn-sm v1-btn-cyan" data-notif-read="${n.id}" type="button">标为已读</button>`}
            </div>
        `).join('');
    }

    function renderAuditLogs() {
        const tbody = $('v1AuditBody');
        const hint = $('v1AuditHint');
        if (!isCurrentHomeAdmin()) {
            hint.textContent = '仅家庭管理员/所有者可查看审计日志';
            tbody.innerHTML = '<tr><td colspan="5" class="empty-state">当前角色无权查看审计日志</td></tr>';
            return;
        }
        hint.textContent = `共 ${state.auditLogs.length} 条记录（本地时区显示）`;
        if (state.auditLogs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-state">暂无审计日志</td></tr>';
            return;
        }
        tbody.innerHTML = state.auditLogs.map((log) => `
            <tr>
                <td class="mono-cell">${esc(fmtTime(log.created_at))}</td>
                <td>${esc(log.actor_id ? memberNameById(log.actor_id) : log.actor_type)}</td>
                <td>${tagHtml(log.action, 'cyan')}</td>
                <td class="mono-cell">${esc(`${log.target_type || ''}#${log.target_id ?? ''}`)}</td>
                <td class="v1-subtext">${esc(log.detail || '--')}</td>
            </tr>
        `).join('');
    }

    // ── Device Action Modals ───────────────────────────────────
    function showAssignModal(device) {
        if (state.members.length === 0) {
            toast('当前家庭暂无可分配成员', 'warn');
            return;
        }
        const opts = state.members.map((m) => `<option value="${m.user_id}" ${Number(m.user_id) === Number(device.owner_user_id) ? 'selected' : ''}>${esc(m.username)} (${esc(LABELS.role[m.role] || m.role)})</option>`).join('');
        openActionModal(`分配设备：${device.name}`, `
            <form id="v1ModalAssignForm" class="v1-stack">
                <label class="v1-field"><span>选择家庭成员</span><select id="v1ModalAssignUser" class="v1-select">${opts}</select></label>
                <div class="v1-inline-actions" style="justify-content:flex-end;">
                    <button class="v1-btn v1-btn-ghost" type="button" data-close-modal>取消</button>
                    <button class="v1-btn v1-btn-cyan" type="submit">确认分配</button>
                </div>
            </form>
        `, (body) => {
            body.querySelector('#v1ModalAssignForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                try {
                    await api(`/devices/${encodeURIComponent(device.device_id)}/assign`, {
                        method: 'POST',
                        body: { user_id: Number(body.querySelector('#v1ModalAssignUser').value) },
                    });
                    closeActionModal();
                    toast(`设备 ${device.name} 已分配`, 'info');
                    await refreshCurrentHomeAll();
                } catch (err) {
                    toast(`分配失败：${err.message}`, 'error');
                }
            });
        });
    }

    function showRestrictModal(device) {
        openActionModal(`标记受限设备：${device.name}`, `
            <form id="v1ModalRestrictForm" class="v1-stack">
                <label class="v1-field"><span>限制类型</span>
                    <select id="v1ModalRestrictType" class="v1-select">
                        <option value="risk_limit">因风险限制 (risk_limit)</option>
                        <option value="type_limit">受限设备类型 (type_limit)</option>
                    </select>
                </label>
                <label class="v1-field"><span>限制原因</span><textarea id="v1ModalRestrictReason" class="v1-textarea" required placeholder="例如：发现异常高频外联，需管理员复核"></textarea></label>
                <div class="v1-inline-actions" style="justify-content:flex-end;">
                    <button class="v1-btn v1-btn-ghost" type="button" data-close-modal>取消</button>
                    <button class="v1-btn v1-btn-purple" type="submit">确认限制</button>
                </div>
            </form>
        `, (body) => {
            body.querySelector('#v1ModalRestrictForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                try {
                    await api(`/devices/${encodeURIComponent(device.device_id)}/restrict`, {
                        method: 'POST',
                        body: {
                            restriction_type: body.querySelector('#v1ModalRestrictType').value,
                            reason: body.querySelector('#v1ModalRestrictReason').value.trim(),
                        },
                    });
                    closeActionModal();
                    toast(`已限制设备 ${device.name}`, 'warn');
                    await refreshCurrentHomeAll();
                } catch (err) {
                    toast(`限制失败：${err.message}`, 'error');
                }
            });
        });
    }

    function showRiskEventModal(device) {
        openActionModal(`触发风险事件（分级隔离）：${device.name}`, `
            <form id="v1ModalRiskForm" class="v1-stack">
                <label class="v1-field"><span>风险等级</span>
                    <select id="v1ModalRiskLevel" class="v1-select">
                        <option value="low">低危 (low) — 仅告警不隔离</option>
                        <option value="medium" selected>中危 (medium) — 启动倒计时 / 审批兜底</option>
                        <option value="high">高危 (high) — 立即自动隔离</option>
                    </select>
                </label>
                <label class="v1-field"><span>中危倒计时秒数（仅中危生效，留空用后端默认 60s）</span>
                    <input id="v1ModalCountdown" class="v1-input" type="number" min="5" max="3600" placeholder="例如 30">
                </label>
                <label class="v1-field"><span>事件说明</span>
                    <textarea id="v1ModalRiskReason" class="v1-textarea" required placeholder="例如：检测到横向扫描 / C2 外联通信"></textarea>
                </label>
                <div class="v1-inline-actions" style="justify-content:flex-end;">
                    <button class="v1-btn v1-btn-ghost" type="button" data-close-modal>取消</button>
                    <button class="v1-btn v1-btn-yellow" type="submit">上报风险事件</button>
                </div>
            </form>
        `, (body) => {
            body.querySelector('#v1ModalRiskForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const level = body.querySelector('#v1ModalRiskLevel').value;
                const cdRaw = body.querySelector('#v1ModalCountdown').value.trim();
                const payload = {
                    risk_level: level,
                    reason: body.querySelector('#v1ModalRiskReason').value.trim(),
                };
                if (level === 'medium' && cdRaw) payload.countdown_seconds = Number(cdRaw);
                try {
                    const res = await api(`/devices/${encodeURIComponent(device.device_id)}/risk-events`, {
                        method: 'POST',
                        body: payload,
                    });
                    closeActionModal();
                    const actionMsg = {
                        observe: '低危告警已记录（未隔离）',
                        countdown_started: `中危倒计时已启动（截止 ${fmtTime(res.countdown_until)}）`,
                        auto_isolated: '高危设备已立即自动隔离',
                        already_isolated: '设备已处于隔离状态',
                        countdown_already_running: '设备已有正在进行的隔离倒计时',
                    }[res.action] || res.action;
                    toast(actionMsg, level === 'high' ? 'warn' : 'info');
                    await refreshCurrentHomeAll();
                } catch (err) {
                    toast(`风险事件上报失败：${err.message}`, 'error');
                }
            });
        });
    }

    async function showReleaseModal(device) {
        let latestCooldown = null;
        try {
            const recs = await api(`/devices/${encodeURIComponent(device.device_id)}/isolation-records`);
            const active = (recs || []).find((r) => r.status === 'active');
            if (active && active.cooldown_until) latestCooldown = active.cooldown_until;
        } catch (_) {}

        const isHigh = device.risk_level === 'high';
        const cooldownHint = latestCooldown ? `<div class="v1-subtext">冷却期截止：<strong>${esc(fmtTime(latestCooldown))}</strong>（未到时间服务端会拒绝解除）</div>` : '';
        const highRiskBlock = isHigh
            ? `<div class="v1-warn-box">高危隔离二次确认：该设备当前风险等级为 <strong>HIGH</strong>，解除后将恢复内网通信，请确认已完成病毒/入侵排查。</div>
               <label class="v1-check-row"><input id="v1ModalConfirmHigh" type="checkbox"> 我已排查高危威胁，确认承担风险并解除隔离</label>`
            : '';

        openActionModal(`解除设备隔离：${device.name}`, `
            <form id="v1ModalReleaseForm" class="v1-stack">
                ${cooldownHint}
                ${highRiskBlock}
                <label class="v1-field"><span>解除隔离理由</span>
                    <textarea id="v1ModalReleaseReason" class="v1-textarea" required placeholder="例如：已重置固件并排查无异常流量"></textarea>
                </label>
                <label class="v1-check-row"><input id="v1ModalConfirmRelease" type="checkbox" required> 确认恢复该设备的网络连接</label>
                <div class="v1-inline-actions" style="justify-content:flex-end;">
                    <button class="v1-btn v1-btn-ghost" type="button" data-close-modal>取消</button>
                    <button class="v1-btn v1-btn-green" type="submit">执行解除隔离</button>
                </div>
            </form>
        `, (body) => {
            body.querySelector('#v1ModalReleaseForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const confirmHigh = isHigh ? Boolean(body.querySelector('#v1ModalConfirmHigh')?.checked) : false;
                if (isHigh && !confirmHigh) {
                    toast('高危设备必须勾选二次风险确认框', 'warn');
                    return;
                }
                try {
                    await api(`/devices/${encodeURIComponent(device.device_id)}/isolation/release`, {
                        method: 'POST',
                        body: {
                            reason: body.querySelector('#v1ModalReleaseReason').value.trim(),
                            confirm: true,
                            confirm_high_risk: confirmHigh,
                        },
                    });
                    closeActionModal();
                    toast(`设备 ${device.name} 已解除隔离并恢复防护`, 'info');
                    await refreshCurrentHomeAll();
                } catch (err) {
                    toast(`解除隔离失败：${err.message}`, 'error');
                }
            });
        });
    }

    function showMemberRequestModal(device, mode, reqType = null) {
        const isRelease = mode === 'release';
        const title = isRelease
            ? `申请解除隔离：${device.name}`
            : `${LABELS.reqType[reqType] || '受限设备申请'}：${device.name}`;
        openActionModal(title, `
            <form id="v1ModalReqForm" class="v1-stack">
                <label class="v1-field"><span>申请理由（提交后等待管理员审批）</span>
                    <textarea id="v1ModalReqReason" class="v1-textarea" required placeholder="请说明设备用途或已排查原因"></textarea>
                </label>
                <div class="v1-inline-actions" style="justify-content:flex-end;">
                    <button class="v1-btn v1-btn-ghost" type="button" data-close-modal>取消</button>
                    <button class="v1-btn v1-btn-purple" type="submit">提交审批</button>
                </div>
            </form>
        `, (body) => {
            body.querySelector('#v1ModalReqForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const reason = body.querySelector('#v1ModalReqReason').value.trim();
                try {
                    if (isRelease) {
                        await api(`/devices/${encodeURIComponent(device.device_id)}/isolation/release-requests`, {
                            method: 'POST',
                            body: { reason },
                        });
                    } else {
                        await api(`/devices/${encodeURIComponent(device.device_id)}/restriction-requests`, {
                            method: 'POST',
                            body: { request_type: reqType, reason },
                        });
                    }
                    closeActionModal();
                    toast('申请已提交，等待管理员审批', 'info');
                    await refreshCurrentHomeAll();
                } catch (err) {
                    toast(`申请提交失败：${err.message}`, 'error');
                }
            });
        });
    }

    async function showIsolationHistoryModal(device) {
        try {
            const recs = await api(`/devices/${encodeURIComponent(device.device_id)}/isolation-records`);
            const rowsHtml = !recs || recs.length === 0
                ? '<tr><td colspan="5" class="empty-state">暂无隔离记录</td></tr>'
                : recs.map((r) => `
                    <tr>
                        <td class="mono-cell">#${r.id}</td>
                        <td>${tagHtml(r.trigger_type, 'purple')}</td>
                        <td>${mapTag(LABELS.isoStatus, r.status)}</td>
                        <td class="v1-subtext">${esc(r.reason || '--')}</td>
                        <td class="mono-cell">
                            <div>建：${esc(fmtTime(r.created_at))}</div>
                            ${r.countdown_until ? `<div>倒计时：${esc(fmtTime(r.countdown_until))}</div>` : ''}
                            ${r.cooldown_until ? `<div>冷却至：${esc(fmtTime(r.cooldown_until))}</div>` : ''}
                            ${r.ended_at ? `<div>结束：${esc(fmtTime(r.ended_at))}</div>` : ''}
                        </td>
                    </tr>
                `).join('');
            openActionModal(`隔离历史记录：${device.name}`, `
                <div class="v1-table-wrap">
                    <table class="v1-table">
                        <thead><tr><th>#</th><th>触发方式</th><th>状态</th><th>原因</th><th>时间节点</th></tr></thead>
                        <tbody>${rowsHtml}</tbody>
                    </table>
                </div>
            `);
        } catch (err) {
            toast(`查询隔离记录失败：${err.message}`, 'error');
        }
    }

    function showApprovalDecisionModal(approvalId, decision) {
        const isApprove = decision === 'approve';
        openActionModal(`${isApprove ? '通过' : '驳回'}审批单 #${approvalId}`, `
            <form id="v1ModalDecideForm" class="v1-stack">
                <label class="v1-field"><span>审批备注（可选）</span>
                    <textarea id="v1ModalDecideReason" class="v1-textarea" placeholder="${isApprove ? '例如：核查无误，同意执行' : '例如：仍存在风险，暂不同意'}"></textarea>
                </label>
                <div class="v1-inline-actions" style="justify-content:flex-end;">
                    <button class="v1-btn v1-btn-ghost" type="button" data-close-modal>取消</button>
                    <button class="v1-btn ${isApprove ? 'v1-btn-green' : 'v1-btn-red'}" type="submit">${isApprove ? '确认通过并执行' : '确认驳回'}</button>
                </div>
            </form>
        `, (body) => {
            body.querySelector('#v1ModalDecideForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const reason = body.querySelector('#v1ModalDecideReason').value.trim() || null;
                try {
                    const updated = await api(`/approvals/${approvalId}/${decision}`, {
                        method: 'POST',
                        body: { reason },
                    });
                    closeActionModal();
                    if (isApprove && updated.execution_status === 'failed') {
                        toast(`审批已通过但执行失败：${updated.execution_error || '请检查设备状态或冷却期'}`, 'warn');
                    } else {
                        toast(isApprove ? '审批已通过并执行成功' : '审批已驳回', 'info');
                    }
                    await refreshCurrentHomeAll();
                } catch (err) {
                    toast(`审批操作失败：${err.message}`, 'error');
                }
            });
        });
    }

    // ── Event Binding ──────────────────────────────────────────
    function bindEvents() {
        $('v1OpenAuthBtn').addEventListener('click', () => openAuthModal('login'));
        $('v1CloseAuthBtn').addEventListener('click', closeAuthModal);
        $('v1CloseActionBtn').addEventListener('click', closeActionModal);
        $('v1LogoutBtn').addEventListener('click', () => clearSession(false));
        $('v1DemoAdminBtn').addEventListener('click', () => doDemoLogin('admin'));
        $('v1DemoMemberBtn').addEventListener('click', () => doDemoLogin('member'));

        document.querySelectorAll('[data-auth-tab]').forEach((btn) => {
            btn.addEventListener('click', () => switchAuthTab(btn.getAttribute('data-auth-tab')));
        });

        $('v1AuthModal').addEventListener('click', (e) => {
            if (e.target === $('v1AuthModal')) closeAuthModal();
        });
        $('v1ActionModal').addEventListener('click', (e) => {
            if (e.target === $('v1ActionModal') || e.target.closest('[data-close-modal]')) closeActionModal();
        });

        document.addEventListener('click', (e) => {
            const gateBtn = e.target.closest('[data-gate-action]');
            if (gateBtn) {
                const act = gateBtn.getAttribute('data-gate-action');
                if (act === 'open-login') openAuthModal('login');
                else if (act === 'demo-admin') doDemoLogin('admin');
                else if (act === 'demo-member') doDemoLogin('member');
                return;
            }

            const copyBtn = e.target.closest('[data-copy-code]');
            if (copyBtn) {
                const code = copyBtn.getAttribute('data-copy-code');
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(code).then(() => toast(`已复制编码：${code}`, 'info')).catch(() => toast(code, 'info'));
                } else {
                    toast(`编码：${code}`, 'info');
                }
                return;
            }

            const hbBtn = e.target.closest('[data-gw-heartbeat]');
            if (hbBtn) {
                const gwId = hbBtn.getAttribute('data-gw-heartbeat');
                api(`/gateways/${gwId}/heartbeat`, { method: 'POST' })
                    .then(() => { toast('网关心跳上报成功', 'info'); return refreshCurrentHomeAll(); })
                    .catch((err) => toast(`心跳失败：${err.message}`, 'error'));
                return;
            }

            const devBtn = e.target.closest('[data-dev-act]');
            if (devBtn) {
                const act = devBtn.getAttribute('data-dev-act');
                const devId = devBtn.getAttribute('data-dev-id');
                const device = state.devices.find((d) => d.device_id === devId);
                if (!device) return;
                if (act === 'claim') {
                    api(`/devices/${encodeURIComponent(devId)}/claim`, { method: 'POST' })
                        .then(() => { toast(`已认领设备 ${device.name}`, 'info'); return refreshCurrentHomeAll(); })
                        .catch((err) => toast(`认领失败：${err.message}`, 'error'));
                } else if (act === 'confirm') {
                    api(`/devices/${encodeURIComponent(devId)}/confirm`, { method: 'POST' })
                        .then(() => { toast(`已确认设备 ${device.name} 加入防护`, 'info'); return refreshCurrentHomeAll(); })
                        .catch((err) => toast(`确认失败：${err.message}`, 'error'));
                } else if (act === 'assign') {
                    showAssignModal(device);
                } else if (act === 'restrict') {
                    showRestrictModal(device);
                } else if (act === 'risk') {
                    showRiskEventModal(device);
                } else if (act === 'req-restrict') {
                    showMemberRequestModal(device, 'restrict', devBtn.getAttribute('data-req-type'));
                } else if (act === 'iso-confirm') {
                    api(`/devices/${encodeURIComponent(devId)}/isolation/confirm`, { method: 'POST' })
                        .then(() => { toast(`已立即隔离 ${device.name}`, 'warn'); return refreshCurrentHomeAll(); })
                        .catch((err) => toast(`确认隔离失败：${err.message}`, 'error'));
                } else if (act === 'iso-cancel') {
                    api(`/devices/${encodeURIComponent(devId)}/isolation/cancel`, { method: 'POST' })
                        .then(() => { toast(`已取消 ${device.name} 的隔离倒计时`, 'info'); return refreshCurrentHomeAll(); })
                        .catch((err) => toast(`取消倒计时失败：${err.message}`, 'error'));
                } else if (act === 'iso-release') {
                    showReleaseModal(device);
                } else if (act === 'iso-release-req') {
                    showMemberRequestModal(device, 'release');
                } else if (act === 'iso-history') {
                    showIsolationHistoryModal(device);
                }
                return;
            }

            const appBtn = e.target.closest('[data-app-act]');
            if (appBtn) {
                const act = appBtn.getAttribute('data-app-act');
                const appId = Number(appBtn.getAttribute('data-app-id'));
                if (act === 'approve' || act === 'reject') {
                    showApprovalDecisionModal(appId, act);
                } else if (act === 'withdraw') {
                    api(`/approvals/${appId}/withdraw`, { method: 'POST' })
                        .then(() => { toast('已撤回申请', 'info'); return refreshCurrentHomeAll(); })
                        .catch((err) => toast(`撤回失败：${err.message}`, 'error'));
                }
                return;
            }

            const alertBtn = e.target.closest('[data-alert-act]');
            if (alertBtn) {
                const act = alertBtn.getAttribute('data-alert-act');
                const alertId = alertBtn.getAttribute('data-alert-id');
                api(`/alerts/${alertId}/${act}`, { method: 'POST' })
                    .then(() => { toast(act === 'ack' ? '告警已确认' : '告警已解决', 'info'); return refreshCurrentHomeAll(); })
                    .catch((err) => toast(`操作失败：${err.message}`, 'error'));
                return;
            }

            const notifBtn = e.target.closest('[data-notif-read]');
            if (notifBtn) {
                const nid = notifBtn.getAttribute('data-notif-read');
                api(`/notifications/${nid}/read`, { method: 'POST' })
                    .then(() => refreshNotifications())
                    .catch((err) => toast(`标记失败：${err.message}`, 'error'));
            }
        });

        $('v1LoginForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const payload = await api('/auth/login', {
                    method: 'POST',
                    noAuth: true,
                    body: {
                        account: $('v1LoginAccount').value.trim(),
                        password: $('v1LoginPassword').value,
                    },
                });
                $('v1LoginForm').reset();
                await handleAuthSuccess(payload, '登录');
            } catch (err) {
                toast(`登录失败：${err.message}`, 'error');
            }
        });

        $('v1RegisterForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const phone = $('v1RegPhone').value.trim();
                const payload = await api('/auth/register', {
                    method: 'POST',
                    noAuth: true,
                    body: {
                        username: $('v1RegUsername').value.trim(),
                        password: $('v1RegPassword').value,
                        phone: phone || null,
                    },
                });
                $('v1RegisterForm').reset();
                await handleAuthSuccess(payload, '注册');
            } catch (err) {
                toast(`注册失败：${err.message}`, 'error');
            }
        });

        $('v1HomeSelect').addEventListener('change', async (e) => {
            state.currentHomeId = Number(e.target.value) || null;
            saveSession();
            renderSessionBar();
            await refreshCurrentHomeAll();
        });

        $('v1CreateHomeForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const created = await api('/homes', {
                    method: 'POST',
                    body: {
                        name: $('v1NewHomeName').value.trim(),
                        mode: $('v1NewHomeMode').value,
                    },
                });
                $('v1NewHomeName').value = '';
                state.currentHomeId = created.id;
                saveSession();
                toast(`已创建${LABELS.mode[created.mode] || ''}家庭：${created.name}`, 'info');
                await refreshHomesList();
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`创建家庭失败：${err.message}`, 'error');
            }
        });

        $('v1JoinHomeForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await api('/codes/redeem', {
                    method: 'POST',
                    body: { code: $('v1RedeemCodeInput').value.trim() },
                });
                $('v1RedeemCodeInput').value = '';
                if (res.type === 'invite' && res.home) {
                    state.currentHomeId = res.home.id;
                    saveSession();
                    toast(`已加入家庭：${res.home.name}`, 'info');
                    await refreshHomesList();
                } else if (res.type === 'claim' && res.device) {
                    toast(`已认领设备：${res.device.name}`, 'info');
                }
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`兑换失败：${err.message}`, 'error');
            }
        });

        $('v1UpgradeHomeBtn').addEventListener('click', async () => {
            if (!state.currentHomeId) return;
            try {
                await api(`/homes/${state.currentHomeId}/upgrade`, { method: 'POST' });
                toast('已升级为集体模式 (managed)', 'info');
                await refreshHomesList();
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`升级失败：${err.message}`, 'error');
            }
        });

        $('v1SavePolicyBtn').addEventListener('click', async () => {
            if (!state.currentHomeId) return;
            try {
                await api(`/homes/${state.currentHomeId}/policy`, {
                    method: 'POST',
                    body: { medium_risk_policy: $('v1PolicySelect').value },
                });
                toast('中危隔离策略已更新', 'info');
                await refreshHomesList();
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`策略保存失败：${err.message}`, 'error');
            }
        });

        $('v1GenInviteForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!state.currentHomeId) return toast('请先创建或选择家庭', 'warn');
            try {
                const code = await api('/codes/invite', {
                    method: 'POST',
                    body: {
                        home_id: state.currentHomeId,
                        expires_minutes: Number($('v1InviteExpires').value) || 1440,
                        max_uses: Number($('v1InviteMaxUses').value) || 1,
                    },
                });
                toast(`邀请码已生成：${code.code}`, 'info');
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`生成邀请码失败：${err.message}`, 'error');
            }
        });

        $('v1GenClaimForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!state.currentHomeId) return toast('请先创建或选择家庭', 'warn');
            const deviceId = $('v1ClaimDeviceSelect').value;
            if (!deviceId) return toast('请先选择要生成认领码的设备', 'warn');
            try {
                const code = await api('/codes/claim', {
                    method: 'POST',
                    body: {
                        home_id: state.currentHomeId,
                        device_id: deviceId,
                        expires_minutes: Number($('v1ClaimExpires').value) || 1440,
                        max_uses: 1,
                    },
                });
                toast(`设备认领码已生成：${code.code}`, 'info');
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`生成认领码失败：${err.message}`, 'error');
            }
        });

        $('v1BindGatewayForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!state.currentHomeId) return toast('请先选择家庭', 'warn');
            const uid = $('v1GatewayUid').value.trim();
            try {
                await api('/gateways', {
                    method: 'POST',
                    body: {
                        home_id: state.currentHomeId,
                        name: $('v1GatewayName').value.trim(),
                        gateway_uid: uid || null,
                        adapter_type: 'mock',
                    },
                });
                $('v1BindGatewayForm').reset();
                toast('模拟网关绑定成功', 'info');
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`绑定网关失败：${err.message}`, 'error');
            }
        });

        $('v1DiscoverBtn').addEventListener('click', async () => {
            if (!state.currentHomeId) return toast('请先选择家庭', 'warn');
            try {
                const list = await api('/devices/discover', {
                    method: 'POST',
                    body: { home_id: state.currentHomeId },
                });
                toast(`通过模拟网关发现 ${Array.isArray(list) ? list.length : 0} 台设备`, 'info');
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`设备发现失败：${err.message}`, 'error');
            }
        });

        $('v1CreateDeviceForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!state.currentHomeId) return toast('请先选择家庭', 'warn');
            const assignVal = $('v1DevAssignSelect').value;
            const ipVal = $('v1DevIp').value.trim();
            try {
                await api('/devices', {
                    method: 'POST',
                    body: {
                        home_id: state.currentHomeId,
                        name: $('v1DevName').value.trim(),
                        device_type: $('v1DevType').value.trim() || 'Unknown',
                        room: $('v1DevRoom').value.trim(),
                        ip_address: ipVal || null,
                        binding_source: 'admin_assign',
                        assign_to_user_id: assignVal ? Number(assignVal) : null,
                    },
                });
                $('v1DevName').value = '';
                $('v1DevIp').value = '';
                toast('设备已预置录入', 'info');
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`预置设备失败：${err.message}`, 'error');
            }
        });

        document.querySelectorAll('[data-binding-filter]').forEach((chip) => {
            chip.addEventListener('click', async () => {
                document.querySelectorAll('[data-binding-filter]').forEach((c) => c.classList.remove('active'));
                chip.classList.add('active');
                state.deviceFilter = chip.getAttribute('data-binding-filter') || '';
                await refreshCurrentHomeAll();
            });
        });

        $('v1ApprovalStatusFilter').addEventListener('change', async (e) => {
            state.approvalStatus = e.target.value;
            await refreshCurrentHomeAll();
        });

        $('v1AlertStatusFilter').addEventListener('change', async (e) => {
            state.alertStatus = e.target.value;
            await refreshCurrentHomeAll();
        });

        $('v1ReadAllNotifsBtn').addEventListener('click', async () => {
            try {
                const res = await api('/notifications/read-all', { method: 'POST' });
                toast(`已将 ${res.updated || 0} 条通知标为已读`, 'info');
                await refreshNotifications();
            } catch (err) {
                toast(`操作失败：${err.message}`, 'error');
            }
        });

        $('v1DemoInjectBtn').addEventListener('click', async () => {
            if (!state.currentHomeId) return toast('请先创建或选择家庭', 'warn');
            const btn = $('v1DemoInjectBtn');
            const scenario = $('v1DemoScenarioSelect').value;
            btn.disabled = true;
            try {
                const res = await api('/admin/demo/inject', {
                    method: 'POST',
                    body: { scenario, home_id: state.currentHomeId },
                });
                toast(`演示场景 ${res.scenario} 注入成功，同步 ${res.demo_devices} 台设备到当前家庭`, 'info');
                await refreshCurrentHomeAll();
            } catch (err) {
                toast(`演示注入失败：${err.message}`, 'error');
            } finally {
                btn.disabled = !isCurrentHomeAdmin();
            }
        });

        ['v1RefreshHomesBtn', 'v1RefreshDevicesBtn', 'v1RefreshApprovalsBtn', 'v1RefreshOpsBtn'].forEach((id) => {
            $(id).addEventListener('click', () => refreshCurrentHomeAll());
        });
    }

    window.onV1ViewActivated = function (viewId) {
        state.activeView = viewId;
        if (state.user) refreshCurrentHomeAll();
    };

    function bootstrapV1() {
        loadSavedSession();
        bindEvents();
        renderSessionBar();
        renderAuthGates();
        if (state.accessToken) hydrateAuth();

        // 后台温和轮询未读通知与待审批计数
        setInterval(() => {
            if (!state.user) return;
            refreshNotifications();
            if (state.activeView && state.activeView.startsWith('view-v1-') && document.getElementById(state.activeView)?.classList.contains('active-view')) {
                refreshCurrentHomeAll();
            }
        }, 12000);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bootstrapV1);
    } else {
        bootstrapV1();
    }
})();
