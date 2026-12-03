import {
  apiDelete,
  apiGet,
  apiPost,
  apiPut,
  confirmModal,
  copyText,
  createIcon,
  escapeHtml,
  formatBytes,
  formatTime,
  renderMarkdown,
  saveShortcutLabel,
  showToast,
} from '../api.js';

const RISK_META = {
  low: { label: '低风险', cls: 'badge-muted' },
  medium: { label: '中风险', cls: 'badge-info' },
  high: { label: '高危', cls: 'badge-amber' },
  critical: { label: '极高危', cls: 'badge-danger' },
};

const BOT_ROLE_META = {
  owner: { label: '群主', cls: 'badge-amber' },
  admin: { label: '群管', cls: 'badge-accent' },
  member: { label: '普通成员', cls: 'badge-muted' },
  unknown: { label: '未知身份', cls: 'badge-muted' },
};

const LISTENING_SECTIONS = [
  {
    id: 'triggers',
    title: '核心触发与唤醒开关',
    desc: '按本群独立开关被动冒泡、热聊续接、模糊词软唤醒、戳一戳与新人进群欢迎。',
  },
  {
    id: 'gateway',
    title: '网关派发与唤醒冷却',
    desc: '控制 ws-guard 向模型派发本群潜水消息的节流间隔、退避策略及戳一戳/迎新冷却。',
  },
  {
    id: 'pacing',
    title: '主动冒泡与热聊续接节奏',
    desc: '控制 wrapper 层在本群主动插话与刚发言后热聊追问的频率上限。',
  },
];

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj ?? {}));
}

function stableJson(obj) {
  if (Array.isArray(obj)) return `[${obj.map(stableJson).join(',')}]`;
  if (obj && typeof obj === 'object') {
    const keys = Object.keys(obj).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(obj[k])}`).join(',')}}`;
  }
  return JSON.stringify(obj);
}

function flattenFiles(items, out = []) {
  for (const it of items || []) {
    if (it.is_dir && Array.isArray(it.children)) {
      flattenFiles(it.children, out);
    } else if (!it.is_dir) {
      out.push(it);
    }
  }
  return out;
}

export async function mount(container, ctx) {
  const validTabs = new Set(['global', 'groups', 'limits', 'sandbox']);
  const validGroupSubs = new Set(['listening', 'capabilities', 'limits']);
  const deepLinkGid = /^\d{5,15}$/.test(String(ctx.params?.group || '').trim())
    ? String(ctx.params.group).trim()
    : '';
  let activeTab = validTabs.has(ctx.params?.tab)
    ? ctx.params.tab
    : (deepLinkGid ? 'groups' : 'global');
  let groupSubTab = validGroupSubs.has(ctx.params?.sub) ? ctx.params.sub : 'listening';
  let deepLinkApplied = false;

  // Permissions state
  let permData = null;
  let baseGlobal = {};
  let draftGlobal = {};
  let baseLimits = {};
  let draftLimits = {};
  let globalQuery = '';
  let globalFilter = 'all'; // 'all' | 'enabled' | 'high'

  // Group override state
  let selectedGid = '';
  let groupQuery = '';
  let groupCapQuery = '';
  let baseGroupEnabled = true;
  let draftGroupEnabled = true;
  let baseGroupLabel = '';
  let draftGroupLabel = '';
  let baseGroupAdmins = [];
  let draftGroupAdmins = [];
  let baseGroupOverrides = {};
  let draftGroupOverrides = {};
  let baseGroupLimits = {};
  let draftGroupLimits = {};
  let baseGroupListening = {};
  let draftGroupListening = {};

  // Simulator state
  let evalCap = '';
  let evalRole = 'member';
  let evalScope = 'dm';
  let evalResult = null;

  // Sandbox & workspace file browser state
  let wsData = null;
  let fileRoot = 'workspace'; // 'workspace' | 'chat-sandbox' | 'backup'
  let fileQuery = '';
  let selectedFile = null; // { root, path }
  let fileContent = null;
  let loadingFile = false;
  let mdViewMode = 'rendered'; // 'rendered' | 'source'
  let wrapLines = true;
  let expandedBackups = new Set();

  let saving = false;
  let loadSeq = 0;
  let fileLoadSeq = 0;
  let evalSeq = 0;
  let destroyed = false;

  container.innerHTML = `
    <div class="stack" style="gap:28px;">
      <div class="page-tabs-row" id="perm-top-bar"></div>
      <div id="perm-body">
        <div class="loading-skeleton" style="height:280px;border-radius:12px;"></div>
      </div>
      <div id="perm-sticky-root"></div>
    </div>
  `;

  function isGlobalDirty() {
    return stableJson(baseGlobal) !== stableJson(draftGlobal);
  }

  function isLimitsDirty() {
    return stableJson(baseLimits) !== stableJson(draftLimits);
  }

  function isGroupDirty() {
    if (!selectedGid) return false;
    return (
      Boolean(baseGroupEnabled) !== Boolean(draftGroupEnabled) ||
      String(baseGroupLabel || '') !== String(draftGroupLabel || '') ||
      stableJson(baseGroupAdmins) !== stableJson(draftGroupAdmins) ||
      stableJson(baseGroupOverrides) !== stableJson(draftGroupOverrides) ||
      stableJson(baseGroupLimits) !== stableJson(draftGroupLimits) ||
      stableJson(baseGroupListening) !== stableJson(draftGroupListening)
    );
  }

  function getGroupObj(gid) {
    return (permData?.groups || []).find((g) => String(g.group_id) === String(gid)) || null;
  }

  function ensureGroupEntry(gid) {
    const clean = String(gid || '').trim();
    if (!clean) return null;
    let grp = getGroupObj(clean);
    if (!grp && permData) {
      permData.groups = permData.groups || [];
      grp = {
        group_id: clean,
        group_name: `QQ 群 ${clean}`,
        label: '',
        member_count: 0,
        bot_role: 'unknown',
        enabled: true,
        whitelist_blocked: Boolean(permData.whitelist?.enabled && !(permData.whitelist?.group_ids || []).includes(clean)),
        admins: [],
        override_count: 0,
        overrides: {},
        limits: {},
        effective_limits: deepClone(permData.policy?.limits || {}),
        listening: {},
        effective_listening: deepClone(permData.global_listening || {}),
      };
      permData.groups.unshift(grp);
    }
    return grp;
  }

  function loadGroupDraft(gid) {
    selectedGid = String(gid || '');
    const grp = getGroupObj(selectedGid);
    baseGroupEnabled = grp ? grp.enabled !== false : true;
    draftGroupEnabled = baseGroupEnabled;
    baseGroupLabel = String(grp?.label || '');
    draftGroupLabel = baseGroupLabel;
    baseGroupAdmins = deepClone(Array.isArray(grp?.admins) ? grp.admins : []);
    draftGroupAdmins = deepClone(baseGroupAdmins);
    baseGroupOverrides = deepClone(grp?.overrides || {});
    draftGroupOverrides = deepClone(baseGroupOverrides);
    baseGroupLimits = deepClone(grp?.limits || {});
    draftGroupLimits = deepClone(baseGroupLimits);
    baseGroupListening = deepClone(grp?.listening || {});
    draftGroupListening = deepClone(baseGroupListening);
  }

  function countDraftCustomRules() {
    return (
      Object.keys(draftGroupOverrides).length +
      Object.keys(draftGroupLimits).length +
      Object.keys(draftGroupListening).length +
      (draftGroupEnabled ? 0 : 1) +
      (draftGroupAdmins.length > 0 ? 1 : 0)
    );
  }

  function effectiveListeningMap() {
    const glob = permData?.global_listening || {};
    const out = { ...glob };
    for (const [k, v] of Object.entries(draftGroupListening || {})) {
      if (v !== undefined && v !== null) out[k] = v;
    }
    return out;
  }

  function buildListeningSummary(eff) {
    const winMins = Math.max(1, Math.round(Number(eff.ambient_window_secs ?? 600) / 60));
    const ambMax = Number(eff.ambient_max_per_window ?? 4);
    const acMax = Number(eff.active_conv_max_per_window ?? 4);
    const pokeCd = Number(eff.poke_wakeup_cooldown_secs ?? 15);
    const ambPart = eff.ambient_listen
      ? `主动潜水冒泡已开启 · 每 ${winMins} 分钟最多冒泡 ${ambMax === 0 ? '不限' : ambMax} 次（间隔 ≥${eff.ambient_min_gap_secs ?? 45}s）`
      : '主动潜水冒泡已关闭';
    const acPart = eff.active_conv_followup
      ? `热聊 ${eff.active_conv_window_secs ?? 60}s 内续聊 ${acMax === 0 ? '不限次' : `≤${acMax} 次`}`
      : '热聊不续聊';
    const softPart = `软呼${eff.soft_call_wakeup ? '已开' : '已关'}`;
    const pokePart = eff.poke_listen
      ? `戳一戳已开（${pokeCd === 0 ? '无冷却' : `冷却 ${pokeCd}s`}）`
      : '戳一戳已关';
    const joinPart = `迎新${eff.join_welcome ? '已开' : '已关'}`;
    return `本群当前：${ambPart} · ${acPart} · ${softPart} · ${pokePart} · ${joinPart}`;
  }

  function resolveGroupEffectiveRule(cap, rawOverride) {
    const globalRule = baseGlobal[cap.id] || cap.default || { enabled: false, roles: {} };
    const globalRoles = globalRule.roles || {};
    const base = {
      ...globalRule,
      enabled: Boolean(globalRule.enabled),
      roles: {
        admin: Boolean(globalRoles.admin),
        member: Boolean(globalRoles.member),
        autonomous: Boolean(globalRoles.autonomous),
      },
    };
    if (!rawOverride || typeof rawOverride !== 'object') return base;
    const merged = { ...base, ...rawOverride };
    if (rawOverride.enabled === undefined || rawOverride.enabled === null) {
      merged.enabled = base.enabled;
    } else {
      merged.enabled = Boolean(rawOverride.enabled);
    }
    const ovRoles = rawOverride.roles && typeof rawOverride.roles === 'object' ? rawOverride.roles : {};
    merged.roles = {
      admin: ovRoles.admin !== undefined && ovRoles.admin !== null ? Boolean(ovRoles.admin) : base.roles.admin,
      member: ovRoles.member !== undefined && ovRoles.member !== null ? Boolean(ovRoles.member) : base.roles.member,
      autonomous: ovRoles.autonomous !== undefined && ovRoles.autonomous !== null ? Boolean(ovRoles.autonomous) : base.roles.autonomous,
    };
    return merged;
  }

  function renderTopBar() {
    const bar = container.querySelector('#perm-top-bar');
    if (!bar) return;

    const sum = permData?.summary || {};
    const sandboxClean = wsData ? wsData.sandbox_clean !== false : true;
    const groupsCount = (permData?.groups || []).length;

    bar.innerHTML = `
      <div class="page-tabs" id="perm-tabs">
        <button type="button" class="page-tab ${activeTab === 'global' ? 'active' : ''}" data-ptab="global">
          全局能力 ${isGlobalDirty() ? '<span class="dirty-dot"></span>' : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'groups' ? 'active' : ''}" data-ptab="groups">
          分群独立管理 <span class="count">${sum.override_groups ?? 0}/${groupsCount}</span>
          ${isGroupDirty() ? '<span class="dirty-dot"></span>' : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'limits' ? 'active' : ''}" data-ptab="limits">
          限额与试算 ${isLimitsDirty() ? '<span class="dirty-dot"></span>' : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'sandbox' ? 'active' : ''}" data-ptab="sandbox">
          沙盒与文件 ${!sandboxClean ? '<span class="dirty-dot"></span>' : ''}
        </button>
      </div>

      <div class="metric-strip hide-xs" style="padding-bottom:12px;">
        <span class="metric-chip">已启用 <strong>${sum.enabled_global ?? '--'}/${sum.total_capabilities ?? 20}</strong></span>
        <span class="metric-sep"></span>
        <span class="metric-chip">高危开启 <strong class="${(sum.high_risk_enabled || 0) > 2 ? 'text-amber' : ''}">${sum.high_risk_enabled ?? 0}</strong></span>
        <span class="metric-sep"></span>
        <span class="metric-chip">沙盒 <strong class="${sandboxClean ? '' : 'text-danger'}">${sandboxClean ? '洁净' : '有异常文件'}</strong></span>
      </div>
    `;

    bar.querySelectorAll('[data-ptab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (saving) return;
        activeTab = btn.dataset.ptab;
        renderTopBar();
        renderBody();
        renderStickyBar();
      });
    });
  }

  function renderStickyBar() {
    const root = container.querySelector('#perm-sticky-root');
    if (!root) return;

    const gDirty = isGlobalDirty() || isLimitsDirty();
    const grpDirty = isGroupDirty();
    if (!gDirty && !grpDirty) {
      root.innerHTML = '';
      return;
    }

    const focusGroup = grpDirty && (activeTab === 'groups' || !gDirty);
    const label = focusGroup
      ? `群 ${selectedGid} 的独立权限与监听配置未保存`
      : '全局权限或安全限额未保存';

    root.innerHTML = `
      <div class="sticky-action-bar">
        <div class="row-between wrap">
          <div class="row-sm wrap">
            <span class="dirty-dot"></span>
            <span class="font-semibold text-sm">${escapeHtml(label)}</span>
            <span class="text-xs text-muted">保存后写入 bot_permissions.json，秒级热生效</span>
          </div>
          <div class="row-sm">
            <button type="button" class="btn btn-ghost btn-sm" id="perm-revert-btn" ${saving ? 'disabled' : ''}>放弃</button>
            <button type="button" class="btn btn-primary btn-sm" id="perm-save-btn" ${saving ? 'disabled' : ''}>
              保存并生效 <span style="opacity:0.6;">${saveShortcutLabel()}</span>
            </button>
          </div>
        </div>
      </div>
    `;

    root.querySelector('#perm-revert-btn')?.addEventListener('click', () => {
      if (focusGroup) {
        loadGroupDraft(selectedGid);
      } else {
        draftGlobal = deepClone(baseGlobal);
        draftLimits = deepClone(baseLimits);
      }
      renderTopBar();
      renderBody();
      renderStickyBar();
    });

    root.querySelector('#perm-save-btn')?.addEventListener('click', () => {
      if (focusGroup) saveGroupOverrides();
      else saveGlobalAndLimits();
    });
  }

  async function saveGlobalAndLimits() {
    if (saving) return;
    const payload = {
      global: deepClone(draftGlobal),
      limits: deepClone(draftLimits),
    };
    saving = true;
    renderGroupList();
    renderStickyBar();
    try {
      const res = await apiPut('/api/permissions', payload);
      if (destroyed) return;
      loadSeq += 1;
      applyPermResponse(res, { resetGlobal: true, resetLimits: true, resetGroup: false });
      showToast('权限与限额已保存并热生效', 'success');
    } catch (err) {
      if (!destroyed) showToast(`保存失败: ${err.message}`, 'error');
    } finally {
      saving = false;
      if (!destroyed) {
        renderTopBar();
        renderBody();
        renderStickyBar();
      }
    }
  }

  async function saveGroupOverrides() {
    if (saving || !selectedGid) return;
    const targetGid = selectedGid;
    const payload = {
      label: String(draftGroupLabel || '').trim(),
      enabled: Boolean(draftGroupEnabled),
      admins: deepClone(draftGroupAdmins),
      overrides: deepClone(draftGroupOverrides),
      limits: deepClone(draftGroupLimits),
      listening: deepClone(draftGroupListening),
    };
    saving = true;
    renderGroupList();
    renderStickyBar();
    const clearBtn = container.querySelector('#perm-clear-grp-btn');
    if (clearBtn) clearBtn.disabled = true;
    const addGrpBtn = container.querySelector('#perm-add-grp-btn');
    if (addGrpBtn) addGrpBtn.disabled = true;
    try {
      const res = await apiPut(`/api/permissions/groups/${encodeURIComponent(targetGid)}`, payload);
      if (destroyed) return;
      loadSeq += 1;
      applyPermResponse(res, { resetGlobal: false, resetLimits: false, resetGroup: selectedGid === targetGid });
      showToast(`群 ${targetGid} 的独立权限与冒泡监听设置已热生效`, 'success');
    } catch (err) {
      if (!destroyed) showToast(`保存失败: ${err.message}`, 'error');
    } finally {
      saving = false;
      if (!destroyed) {
        renderTopBar();
        renderBody();
        renderStickyBar();
      }
    }
  }

  async function confirmRiskyToggle(cap, field, newVal, isGroup = false) {
    if (!newVal) return true;
    if (field === 'enabled' && cap.risk === 'critical' && !(cap.id === 'admin_dm_local_tools' && !isGroup)) {
      return confirmModal({
        title: `确认开启极高危能力「${cap.label}」？`,
        message: `${cap.desc || ''}\n建议仅对管理员开放，切勿对普通群友放行。`,
        confirmText: '确认开启',
        danger: true,
      });
    }
    if ((field === 'member' || field === 'autonomous') && (cap.risk === 'high' || cap.risk === 'critical')) {
      return confirmModal({
        title: `确认对「${field === 'member' ? '普通群友' : '机器人自主'}」开放高危能力？`,
        message: `能力：${cap.label}（${RISK_META[cap.risk]?.label || cap.risk}）\n开放给非管理员可能引发误操作或刷屏风险。`,
        confirmText: '仍要开放',
        danger: true,
      });
    }
    return true;
  }

  // ---------- Tab 1: Global Capabilities ----------
  async function handleResetDefault() {
    if (saving) return;
    const ok = await confirmModal({
      title: '恢复权限出厂默认？',
      message: '全部全局权限、单群覆写（含分群冒泡监听、群管与限额）都会重置为出厂默认值。',
      confirmText: '恢复默认',
      danger: true,
    });
    if (!ok || destroyed || saving) return;
    saving = true;
    renderStickyBar();
    try {
      const res = await apiPost('/api/permissions/reset', { keep_groups: false });
      if (destroyed) return;
      loadSeq += 1;
      applyPermResponse(res, { resetGlobal: true, resetLimits: true, resetGroup: true });
      showToast('已恢复出厂默认权限', 'success');
    } catch (err) {
      if (!destroyed) showToast(`重置失败：${err.message}`, 'error');
    } finally {
      saving = false;
      if (!destroyed) {
        renderTopBar();
        renderBody();
        renderStickyBar();
      }
    }
  }

  const permActionsEl = ctx.setActions(`
    <button type="button" class="btn btn-ghost" id="perm-reset-default">${createIcon('rotateCcw', 15)}恢复出厂默认</button>
  `);
  permActionsEl?.querySelector('#perm-reset-default')?.addEventListener('click', handleResetDefault);

  function renderGlobalTab(body) {
    const templates = permData?.templates || [];
    body.innerHTML = `
      <div class="stack-lg">
        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">权限模板</h2>
              <p class="section-desc">一键切换全局默认策略，单群覆写与安全限额会保留。</p>
            </div>
          </div>
          <div class="perm-tpl-strip">
            ${templates.map((t) => `
              <button type="button" class="perm-tpl-btn" data-perm-tpl="${escapeHtml(t.id)}" title="${escapeHtml(t.desc || '')}">
                <div class="row-between" style="width:100%;">
                  <span class="font-semibold" style="font-size:14px;">${escapeHtml(t.name)}</span>
                  ${t.badge ? `<span class="badge badge-sm">${escapeHtml(t.badge)}</span>` : ''}
                </div>
                <span class="text-sm text-muted" style="width:100%;line-height:1.5;">${escapeHtml(t.desc || '')}</span>
              </button>
            `).join('')}
          </div>
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">能力矩阵</h2>
              <p class="section-desc">先打开总开关，再按角色分别授权。高危能力切换时会二次确认。</p>
            </div>
            <div class="row-sm wrap">
              <div class="filter-pills" id="perm-global-pills">
                <button type="button" class="pill-btn ${globalFilter === 'all' ? 'active' : ''}" data-gflt="all">全部</button>
                <button type="button" class="pill-btn ${globalFilter === 'enabled' ? 'active' : ''}" data-gflt="enabled">已开启</button>
                <button type="button" class="pill-btn ${globalFilter === 'high' ? 'active' : ''}" data-gflt="high">高危</button>
              </div>
              <div class="search-box" style="width:220px;">
                <span class="search-icon">${createIcon('search', 14)}</span>
                <input type="text" id="perm-global-search" value="${escapeHtml(globalQuery)}" placeholder="搜索能力" autocomplete="off" />
              </div>
            </div>
          </div>
        </section>

        <div id="perm-global-matrix" class="stack-lg" style="margin-top:-16px;"></div>
      </div>
    `;

    body.querySelectorAll('[data-perm-tpl]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (saving) return;
        const tplId = btn.dataset.permTpl;
        const tpl = templates.find((t) => t.id === tplId);
        const ok = await confirmModal({
          title: `套用模板「${tpl?.name || tplId}」？`,
          message: `${tpl?.desc || ''}\n将覆盖全局默认策略（保留单群覆写与限额），立即热生效。`,
          confirmText: '确认套用',
        });
        if (!ok || destroyed || saving) return;
        saving = true;
        renderStickyBar();
        try {
          const res = await apiPost('/api/permissions/template', { template_id: tplId, keep_groups: true, keep_limits: true });
          if (destroyed) return;
          loadSeq += 1;
          applyPermResponse(res, { resetGlobal: true, resetLimits: false, resetGroup: false });
          showToast(`已套用「${tpl?.name || tplId}」`, 'success');
        } catch (err) {
          if (!destroyed) showToast(`套用失败: ${err.message}`, 'error');
        } finally {
          saving = false;
          if (!destroyed) {
            renderTopBar();
            renderGlobalMatrix();
            renderStickyBar();
          }
        }
      });
    });

    body.querySelector('#perm-global-search')?.addEventListener('input', (e) => {
      globalQuery = e.target.value;
      renderGlobalMatrix();
    });
    body.querySelectorAll('#perm-global-pills [data-gflt]').forEach((btn) => {
      btn.addEventListener('click', () => {
        globalFilter = btn.dataset.gflt;
        body.querySelectorAll('#perm-global-pills [data-gflt]').forEach((b) => b.classList.toggle('active', b.dataset.gflt === globalFilter));
        renderGlobalMatrix();
      });
    });

    renderGlobalMatrix();
  }

  function renderGlobalMatrix() {
    const slot = container.querySelector('#perm-global-matrix');
    if (!slot || !permData) return;

    const catalog = permData.catalog || [];
    const categories = permData.categories || [];
    const envFlags = permData.env_flags || {};
    const pluginStatus = permData.plugin_status || {};
    const q = globalQuery.trim().toLowerCase();

    const envHintFor = (capId) => {
      if (capId === 'repeat_follow' && envFlags.REPEAT_ENABLED === false) return 'bot.env REPEAT_ENABLED=0';
      if (capId === 'forward_long_msg' && envFlags.FORWARD_LONG_MSG_GROUP === false && envFlags.FORWARD_LONG_MSG_DM === false) return 'bot.env 合并转发未开';
      if (capId === 'admin_dm_local_tools' && envFlags.ADMIN_DM_TURBO === false) return 'bot.env ADMIN_DM_TURBO=0';
      return '';
    };

    const cardsHtml = categories.map((cat) => {
      const caps = catalog.filter((c) => {
        if (c.category !== cat.id) return false;
        const rule = draftGlobal[c.id] || c.default || { enabled: false, roles: {} };
        if (globalFilter === 'enabled' && !rule.enabled) return false;
        if (globalFilter === 'high' && c.risk !== 'high' && c.risk !== 'critical') return false;
        if (q) {
          const hay = `${c.label} ${c.id} ${c.desc || ''} ${cat.title}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      if (!caps.length) return '';

      const enabledCnt = caps.filter((c) => (draftGlobal[c.id]?.enabled ?? c.default?.enabled)).length;
      return `
        <section class="section" style="gap:10px;">
          <div class="section-head">
            <div>
              <h3 class="section-title" style="font-size:14.5px;">${escapeHtml(cat.title)}</h3>
              ${cat.desc ? `<p class="section-desc">${escapeHtml(cat.desc)}</p>` : ''}
            </div>
            <span class="text-sm text-muted tabular">${enabledCnt}/${caps.length} 已开启</span>
          </div>
          <div class="card table-wrap">
            <table class="data-table perm-matrix-table">
              <thead>
                <tr>
                  <th>能力与说明</th>
                  <th class="center">总开关</th>
                  <th class="center">管理员</th>
                  <th class="center">普通群友</th>
                  <th class="center">机器人自主</th>
                </tr>
              </thead>
              <tbody>
                ${caps.map((cap) => {
                  const rule = draftGlobal[cap.id] || { enabled: false, roles: { admin: false, member: false, autonomous: false } };
                  const roles = rule.roles || {};
                  const locks = cap.role_locks || {};
                  const risk = RISK_META[cap.risk] || RISK_META.low;
                  const metaNotes = [];
                  if (cap.requires_group_admin) metaNotes.push('需机器人为群管');
                  if (cap.group_only) metaNotes.push('仅群聊');
                  if (cap.dm_admin_only) metaNotes.push('仅管理员私聊');
                  const envHint = envHintFor(cap.id);
                  const ps = pluginStatus[cap.id];
                  const pluginDisabled = Boolean(ps && ps.enabled === false);

                  const roleCell = (rKey) => {
                    const locked = locks[rKey] !== undefined && locks[rKey] !== null;
                    const checked = locked ? Boolean(locks[rKey]) : Boolean(roles[rKey]);
                    const disabled = !rule.enabled || locked;
                    return `
                      <td class="center">
                        <label class="switch switch-sm" title="${locked ? '安全策略已锁定' : ''}">
                          <input type="checkbox" data-gcap="${escapeHtml(cap.id)}" data-gfield="${rKey}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''} />
                          <span class="switch-track"></span>
                        </label>
                      </td>
                    `;
                  };

                  return `
                    <tr>
                      <td>
                        <div class="row-sm wrap">
                          <span class="font-semibold">${escapeHtml(cap.label)}</span>
                          ${cap.risk !== 'low' ? `<span class="badge badge-sm ${risk.cls}">${risk.label}</span>` : ''}
                          ${pluginDisabled ? `<button type="button" class="badge badge-sm badge-danger" data-goto-plugin="${escapeHtml(ps.plugin_id)}" style="cursor:pointer;border:none;" title="前往插件页开启「${escapeHtml(ps.plugin_name || ps.plugin_id)}」">插件已关闭</button>` : ''}
                          ${envHint ? `<button type="button" class="badge badge-sm badge-amber" data-goto-settings style="cursor:pointer;border:none;" title="前往行为配置开启">${escapeHtml(envHint)}</button>` : ''}
                        </div>
                        <div class="text-xs text-muted mt-4">
                          ${escapeHtml(cap.desc || '')}${metaNotes.length ? ` · ${metaNotes.join(' / ')}` : ''}
                        </div>
                        ${pluginDisabled ? `
                          <div class="text-xs text-danger mt-4">
                            对应插件「${escapeHtml(ps.plugin_name || ps.plugin_id)}」已关闭，此权限当前不会生效 ·
                            <button type="button" class="link-btn text-xs" data-goto-plugin="${escapeHtml(ps.plugin_id)}" style="color:var(--accent);">前往插件管理开启 →</button>
                          </div>
                        ` : ''}
                      </td>
                      <td class="center">
                        <label class="switch switch-sm">
                          <input type="checkbox" data-gcap="${escapeHtml(cap.id)}" data-gfield="enabled" ${rule.enabled ? 'checked' : ''} />
                          <span class="switch-track"></span>
                        </label>
                      </td>
                      ${roleCell('admin')}
                      ${roleCell('member')}
                      ${roleCell('autonomous')}
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
        </section>
      `;
    }).join('');

    slot.innerHTML = cardsHtml || `<div class="card"><div class="empty-state"><div class="text-sm text-muted">没有匹配的权限能力</div></div></div>`;

    slot.querySelectorAll('[data-goto-settings]').forEach((btn) => {
      btn.addEventListener('click', () => ctx.navigate('settings'));
    });

    slot.querySelectorAll('[data-goto-plugin]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const pid = btn.dataset.gotoPlugin;
        ctx.navigate('plugins', pid ? { plugin: pid } : {});
      });
    });

    slot.querySelectorAll('[data-gcap]').forEach((cb) => {
      cb.addEventListener('change', async () => {
        const capId = cb.dataset.gcap;
        const field = cb.dataset.gfield;
        const cap = catalog.find((c) => c.id === capId);
        const nextVal = cb.checked;
        if (cap && !(await confirmRiskyToggle(cap, field, nextVal, false))) {
          cb.checked = !nextVal;
          return;
        }
        if (!draftGlobal[capId]) draftGlobal[capId] = { enabled: false, roles: { admin: false, member: false, autonomous: false } };
        if (field === 'enabled') draftGlobal[capId].enabled = nextVal;
        else {
          if (!draftGlobal[capId].roles) draftGlobal[capId].roles = {};
          draftGlobal[capId].roles[field] = nextVal;
        }
        renderTopBar();
        renderGlobalMatrix();
        renderStickyBar();
      });
    });
  }

  // ---------- Tab 2: Per-Group Independent Management ----------
  function renderGroupsTab(body) {
    body.innerHTML = `
      <div class="split-layout split-viewport-with-bar">
        <aside class="list-pane">
          <div class="pane-header">
            <div class="search-box">
              <span class="search-icon">${createIcon('search', 13)}</span>
              <input type="text" id="perm-grp-search" value="${escapeHtml(groupQuery)}" placeholder="搜索群名或群号" autocomplete="off" />
            </div>
            <div class="row-sm">
              <input type="text" class="input input-sm mono flex-1" id="perm-add-gid" placeholder="添加群号" />
              <button type="button" class="btn btn-secondary btn-sm" id="perm-add-grp-btn">${createIcon('plus', 14)}添加</button>
            </div>
          </div>
          <div class="pane-scroll" id="perm-grp-list"></div>
        </aside>

        <section class="detail-pane" id="perm-grp-detail"></section>
      </div>
    `;

    body.querySelector('#perm-grp-search')?.addEventListener('input', (e) => {
      groupQuery = e.target.value;
      renderGroupList();
    });

    body.querySelector('#perm-add-grp-btn')?.addEventListener('click', async () => {
      if (saving) return;
      const gid = (body.querySelector('#perm-add-gid')?.value || '').trim();
      if (!/^\d{5,15}$/.test(gid)) {
        showToast('请输入 5~15 位纯数字 QQ 群号', 'warning');
        return;
      }
      ensureGroupEntry(gid);
      body.querySelector('#perm-add-gid').value = '';
      await switchGroup(gid);
    });

    if (!selectedGid && (permData?.groups || []).length) {
      loadGroupDraft(permData.groups[0].group_id);
    }
    renderGroupList();
    renderGroupDetail();
  }

  async function switchGroup(gid) {
    if (saving || destroyed) return;
    const next = String(gid);
    if (next === selectedGid) return;
    if (isGroupDirty()) {
      const ok = await confirmModal({
        title: '当前群有未保存的独立配置改动',
        message: '切换群将放弃当前未保存的修改，是否继续？',
        confirmText: '放弃并切换',
        danger: true,
      });
      if (!ok || destroyed || saving) return;
    }
    loadGroupDraft(next);
    renderTopBar();
    renderGroupList();
    renderGroupDetail();
    renderStickyBar();
  }

  function renderGroupList() {
    const listEl = container.querySelector('#perm-grp-list');
    if (!listEl || !permData) return;
    const q = groupQuery.trim().toLowerCase();
    const groups = (permData.groups || []).filter((g) => {
      if (!q) return true;
      return `${g.group_name || ''} ${g.label || ''} ${g.group_id || ''}`.toLowerCase().includes(q);
    });
    if (!groups.length) {
      listEl.innerHTML = `<div class="empty-state"><div class="text-sm text-muted">暂无匹配群聊</div></div>`;
      return;
    }
    listEl.innerHTML = groups.map((g) => {
      const gid = String(g.group_id);
      const isCur = gid === selectedGid;
      const active = isCur ? ' active' : '';
      const role = BOT_ROLE_META[g.bot_role] || BOT_ROLE_META.unknown;
      const isEnabled = isCur ? draftGroupEnabled : (g.enabled !== false);
      const customCnt = isCur ? countDraftCustomRules() : Number(g.override_count ?? Object.keys(g.overrides || {}).length);
      const ambOn = isCur
        ? Boolean(effectiveListeningMap().ambient_listen)
        : Boolean((g.effective_listening || permData.global_listening || {}).ambient_listen);

      let statusTag = '';
      if (!isEnabled) {
        statusTag = '<span class="badge badge-sm badge-danger">已停用</span>';
      } else if (g.whitelist_blocked) {
        statusTag = '<span class="badge badge-sm badge-amber">白名单外</span>';
      } else {
        statusTag = `<span class="badge badge-sm ${ambOn ? 'badge-success' : 'badge-muted'}">${ambOn ? '冒泡开' : '仅点名'}</span>`;
      }

      const displayName = isCur ? (draftGroupLabel || g.group_name || gid) : (g.label || g.group_name || gid);
      return `
        <button type="button" class="list-item${active}" data-sel-gid="${escapeHtml(gid)}" ${saving ? 'disabled' : ''}>
          <div class="flex-1" style="min-width:0;">
            <div class="row-between" style="gap:6px;">
              <span class="font-semibold truncate">${escapeHtml(displayName)}</span>
              ${statusTag}
            </div>
            <div class="row-between mt-4 text-xs text-muted">
              <span class="mono">${escapeHtml(gid)}${g.member_count ? ` · ${g.member_count}人` : ''}</span>
              <span class="row-sm" style="gap:4px;">
                ${customCnt > 0 ? `<span class="text-accent">${customCnt} 项独立</span>` : ''}
                <span class="badge badge-sm ${role.cls}">${role.label}</span>
              </span>
            </div>
          </div>
        </button>
      `;
    }).join('');

    listEl.querySelectorAll('[data-sel-gid]').forEach((btn) => {
      btn.addEventListener('click', () => switchGroup(btn.dataset.selGid));
    });
  }

  function renderGroupCapabilitiesRows(tbody, pane) {
    const catalog = (permData.catalog || []).filter((c) => !c.dm_admin_only);
    const pluginStatus = permData.plugin_status || {};
    const q = groupCapQuery.trim().toLowerCase();
    const filtered = catalog.filter((cap) => {
      if (!q) return true;
      return `${cap.label} ${cap.id} ${cap.desc || ''}`.toLowerCase().includes(q);
    });
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state" style="padding:24px;"><div class="text-sm text-muted">没有匹配的能力</div></div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((cap) => {
      const hasOv = Object.prototype.hasOwnProperty.call(draftGroupOverrides, cap.id);
      const eff = resolveGroupEffectiveRule(cap, hasOv ? draftGroupOverrides[cap.id] : null);
      const roles = eff.roles || {};
      const locks = cap.role_locks || {};
      const risk = RISK_META[cap.risk] || RISK_META.low;
      const ps = pluginStatus[cap.id];
      const pluginDisabled = Boolean(ps && ps.enabled === false);

      const roleCell = (rKey) => {
        const locked = locks[rKey] !== undefined && locks[rKey] !== null;
        const checked = locked ? Boolean(locks[rKey]) : Boolean(roles[rKey]);
        return `
          <td class="center">
            <label class="switch switch-sm">
              <input type="checkbox" data-ovcap="${escapeHtml(cap.id)}" data-ovfield="${rKey}" ${checked ? 'checked' : ''} ${!eff.enabled || locked ? 'disabled' : ''} />
              <span class="switch-track"></span>
            </label>
          </td>
        `;
      };

      return `
        <tr>
          <td>
            <div class="row-sm wrap">
              <span class="font-semibold">${escapeHtml(cap.label)}</span>
              ${cap.risk !== 'low' ? `<span class="badge badge-sm ${risk.cls}">${risk.label}</span>` : ''}
              ${pluginDisabled ? `<button type="button" class="badge badge-sm badge-danger" data-goto-plugin="${escapeHtml(ps.plugin_id)}" style="cursor:pointer;border:none;" title="前往插件页开启「${escapeHtml(ps.plugin_name || ps.plugin_id)}」">插件已关闭</button>` : ''}
            </div>
            ${pluginDisabled ? `
              <div class="text-xs text-danger mt-4">
                对应插件「${escapeHtml(ps.plugin_name || ps.plugin_id)}」已关闭，此权限当前不会生效 ·
                <button type="button" class="link-btn text-xs" data-goto-plugin="${escapeHtml(ps.plugin_id)}" style="color:var(--accent);">前往插件管理 →</button>
              </div>
            ` : ''}
          </td>
          <td>
            ${hasOv
              ? `<button type="button" class="btn btn-ghost btn-xs text-accent" data-reset-ov="${escapeHtml(cap.id)}" title="点击恢复继承全局">独立 · 还原</button>`
              : '<span class="text-xs text-muted">继承全局</span>'}
          </td>
          <td class="center">
            <label class="switch switch-sm">
              <input type="checkbox" data-ovcap="${escapeHtml(cap.id)}" data-ovfield="enabled" ${eff.enabled ? 'checked' : ''} />
              <span class="switch-track"></span>
            </label>
          </td>
          ${roleCell('admin')}
          ${roleCell('member')}
          ${roleCell('autonomous')}
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('[data-goto-plugin]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const pid = btn.dataset.gotoPlugin;
        ctx.navigate('plugins', pid ? { plugin: pid } : {});
      });
    });

    tbody.querySelectorAll('[data-reset-ov]').forEach((btn) => {
      btn.addEventListener('click', () => {
        delete draftGroupOverrides[btn.dataset.resetOv];
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    });

    tbody.querySelectorAll('[data-ovcap]').forEach((cb) => {
      cb.addEventListener('change', async () => {
        const capId = cb.dataset.ovcap;
        const field = cb.dataset.ovfield;
        const cap = (permData.catalog || []).find((c) => c.id === capId);
        const nextVal = cb.checked;
        if (cap && !(await confirmRiskyToggle(cap, field, nextVal, true))) {
          cb.checked = !nextVal;
          return;
        }
        if (!draftGroupOverrides[capId]) {
          draftGroupOverrides[capId] = resolveGroupEffectiveRule(
            cap || { id: capId, default: { enabled: false, roles: { admin: false, member: false, autonomous: false } } },
            null,
          );
        }
        if (field === 'enabled') draftGroupOverrides[capId].enabled = nextVal;
        else {
          if (!draftGroupOverrides[capId].roles || typeof draftGroupOverrides[capId].roles !== 'object') {
            draftGroupOverrides[capId].roles = {};
          }
          draftGroupOverrides[capId].roles[field] = nextVal;
        }
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    });
  }

  function renderGroupListeningPane(scrollEl) {
    const presets = permData.listening_presets || [];
    const specs = permData.listening_specs || [];
    const globalVals = permData.global_listening || {};
    const eff = effectiveListeningMap();

    const formatGlobalHint = (spec) => {
      const gv = globalVals[spec.key];
      if (spec.type === 'bool') {
        return `全局当前：${gv ? '开' : '关'}`;
      }
      if (Number(gv) === 0 && spec.zero_label) {
        return `全局当前：${spec.zero_label}`;
      }
      return `全局当前：${gv ?? spec.default} ${spec.unit || ''}`.trim();
    };

    scrollEl.innerHTML = `
      <div class="stack-lg" style="padding:16px 20px 28px;">
        <section class="stack-xs">
          <div class="row-between wrap">
            <div>
              <div class="font-semibold text-sm">单群监听预设</div>
              <div class="text-xs text-muted">一键切换本群冒泡与唤醒策略（仅写入草稿，点击底部保存条热生效）</div>
            </div>
          </div>
          <div class="perm-listen-presets">
            ${presets.map((p) => {
              const isAct = stableJson(draftGroupListening) === stableJson(p.listening || {});
              return `
                <button type="button" class="perm-tpl-btn${isAct ? ' is-active' : ''}" data-glst-preset="${escapeHtml(p.id)}" title="${escapeHtml(p.desc || '')}">
                  <div class="row-between" style="width:100%;">
                    <span class="font-semibold" style="font-size:13.5px;">${escapeHtml(p.name)}</span>
                    ${p.badge ? `<span class="badge badge-sm">${escapeHtml(p.badge)}</span>` : ''}
                  </div>
                  <span class="text-xs text-muted" style="line-height:1.45;">${escapeHtml(p.desc || '')}</span>
                </button>
              `;
            }).join('')}
          </div>
        </section>

        <div class="alert-banner alert-info" id="perm-grp-listen-summary">
          <span class="text-xs">${escapeHtml(buildListeningSummary(eff))}</span>
        </div>

        ${LISTENING_SECTIONS.map((sec) => {
          const secSpecs = specs.filter((s) => s.section === sec.id);
          if (!secSpecs.length) return '';
          return `
            <section class="card">
              <div class="card-header">
                <div>
                  <h3 class="card-title">${escapeHtml(sec.title)}</h3>
                  <p class="card-subtitle">${escapeHtml(sec.desc)}</p>
                </div>
              </div>
              <div class="setting-list">
                ${secSpecs.map((spec) => {
                  const hasOv = Object.prototype.hasOwnProperty.call(draftGroupListening, spec.key);
                  const val = hasOv ? draftGroupListening[spec.key] : (globalVals[spec.key] ?? spec.default);
                  const statusHtml = hasOv
                    ? `<button type="button" class="btn btn-ghost btn-xs text-accent" data-reset-glst="${escapeHtml(spec.key)}" title="恢复继承全局">独立 · 还原</button>`
                    : '<span class="text-xs text-muted">继承全局</span>';

                  let ctrlHtml = '';
                  if (spec.type === 'bool') {
                    ctrlHtml = `
                      <label class="switch switch-sm">
                        <input type="checkbox" data-glst-bool="${escapeHtml(spec.key)}" ${val ? 'checked' : ''} />
                        <span class="switch-track"></span>
                      </label>
                    `;
                  } else {
                    const isZero = Number(val) === 0;
                    ctrlHtml = `
                      ${spec.zero_label ? `<button type="button" class="pill-btn ${isZero ? 'active' : ''}" data-glst-zero="${escapeHtml(spec.key)}">${escapeHtml(spec.zero_label)}</button>` : ''}
                      <input type="number" class="input input-sm mono" data-glst-num="${escapeHtml(spec.key)}" min="${spec.min ?? 0}" max="${spec.max ?? 999999}" value="${escapeHtml(val)}" style="width:88px;text-align:right;" />
                      ${spec.unit ? `<span class="unit-label">${escapeHtml(spec.unit)}</span>` : ''}
                    `;
                  }

                  return `
                    <div class="setting-row${hasOv ? ' is-dirty' : ''}" data-glst-row="${escapeHtml(spec.key)}">
                      <div class="setting-info">
                        <div class="setting-title-line">
                          <span class="setting-label">${escapeHtml(spec.label)}</span>
                          <span class="setting-key">${escapeHtml(spec.key)}</span>
                          <span id="perm-glst-status-${escapeHtml(spec.key)}">${statusHtml}</span>
                        </div>
                        <div class="setting-desc">${escapeHtml(spec.desc || '')}</div>
                        <div class="text-xs text-muted mt-4">${escapeHtml(formatGlobalHint(spec))}</div>
                      </div>
                      <div class="setting-control" style="min-width:170px;">
                        ${ctrlHtml}
                      </div>
                    </div>
                  `;
                }).join('')}
              </div>
            </section>
          `;
        }).join('')}
      </div>
    `;

    const bindResetGlst = (btn) => {
      btn?.addEventListener('click', () => {
        delete draftGroupListening[btn.dataset.resetGlst];
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    };

    const syncListeningInPlace = (key) => {
      const hasOv = Object.prototype.hasOwnProperty.call(draftGroupListening, key);
      const row = scrollEl.querySelector(`[data-glst-row="${CSS.escape(key)}"]`);
      if (row) row.classList.toggle('is-dirty', hasOv);
      const statusSlot = scrollEl.querySelector(`#perm-glst-status-${CSS.escape(key)}`);
      if (statusSlot) {
        statusSlot.innerHTML = hasOv
          ? `<button type="button" class="btn btn-ghost btn-xs text-accent" data-reset-glst="${escapeHtml(key)}" title="恢复继承全局">独立 · 还原</button>`
          : '<span class="text-xs text-muted">继承全局</span>';
        bindResetGlst(statusSlot.querySelector('[data-reset-glst]'));
      }
      const zeroBtn = scrollEl.querySelector(`[data-glst-zero="${CSS.escape(key)}"]`);
      if (zeroBtn) {
        const effVal = effectiveListeningMap()[key];
        zeroBtn.classList.toggle('active', Number(effVal) === 0);
      }
      const sumEl = scrollEl.querySelector('#perm-grp-listen-summary span');
      if (sumEl) sumEl.textContent = buildListeningSummary(effectiveListeningMap());
      const subBadge = container.querySelector('[data-gsub="listening"] .count');
      if (subBadge) subBadge.textContent = String(Object.keys(draftGroupListening).length);
      renderTopBar();
      renderGroupList();
      renderStickyBar();
    };

    scrollEl.querySelectorAll('[data-glst-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const pid = btn.dataset.glstPreset;
        const preset = presets.find((p) => p.id === pid);
        if (!preset) return;
        draftGroupListening = deepClone(preset.listening || {});
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    });

    scrollEl.querySelectorAll('[data-reset-glst]').forEach((btn) => bindResetGlst(btn));

    scrollEl.querySelectorAll('[data-glst-bool]').forEach((cb) => {
      cb.addEventListener('change', () => {
        draftGroupListening[cb.dataset.glstBool] = Boolean(cb.checked);
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    });

    scrollEl.querySelectorAll('[data-glst-zero]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.glstZero;
        const spec = specs.find((s) => s.key === key);
        const effVal = Number(effectiveListeningMap()[key] ?? spec?.default ?? 0);
        const gv = Number(globalVals[key] ?? spec?.default ?? 10);
        const nextVal = effVal === 0 ? (gv > 0 ? gv : Number(spec?.default || 10)) : 0;
        draftGroupListening[key] = nextVal;
        const inp = scrollEl.querySelector(`[data-glst-num="${CSS.escape(key)}"]`);
        if (inp) inp.value = String(nextVal);
        syncListeningInPlace(key);
      });
    });

    scrollEl.querySelectorAll('[data-glst-num]').forEach((inp) => {
      inp.addEventListener('input', () => {
        const key = inp.dataset.glstNum;
        const spec = specs.find((s) => s.key === key);
        if (inp.value === '') {
          delete draftGroupListening[key];
        } else {
          const parsed = Number(inp.value);
          if (Number.isFinite(parsed)) {
            const clamped = Math.max(spec?.min ?? 0, Math.min(spec?.max ?? 999999, Math.trunc(parsed)));
            draftGroupListening[key] = clamped;
          }
        }
        syncListeningInPlace(key);
      });
    });
  }

  function renderGroupLimitsAndAdminsPane(scrollEl) {
    const specs = permData.group_limit_specs || [];
    const globalLimits = permData.policy?.limits || {};

    scrollEl.innerHTML = `
      <div class="stack-lg" style="padding:16px 20px 28px;">
        <section class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">本群专属管理员</h3>
              <p class="card-subtitle">为当前群聊单独指定管理员 QQ 号（5~15 位数字）</p>
            </div>
            <span class="text-xs text-muted tabular">${draftGroupAdmins.length} 人</span>
          </div>
          <div class="card-body stack">
            <div class="alert-banner alert-info text-xs">
              <span>在此添加的 QQ 号<strong>仅在当前群聊内</strong>享有「管理员」触发角色（可使用本群对管理员开放的群管/动作能力），绝不会获得管理员私聊的本地文件读写或命令执行权限。全局管理员（ADMIN_QQ_IDS）默认在所有群生效，无需重复添加。</span>
            </div>
            <div class="chip-editor" id="perm-grp-admins-editor">
              ${draftGroupAdmins.map((qq, idx) => `
                <span class="chip mono">${escapeHtml(qq)} <button type="button" class="chip-remove" data-del-gadmin="${idx}">×</button></span>
              `).join('')}
              <input type="text" id="perm-grp-admin-input" placeholder="输入 5~15 位 QQ 号按回车添加..." inputmode="numeric" />
            </div>
            <div class="row-sm">
              <button type="button" class="btn btn-secondary btn-sm" id="perm-grp-admin-add">${createIcon('plus', 13)}添加群管理员</button>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">本群安全限额覆写</h3>
              <p class="card-subtitle">单独调整本群的单轮动作数、@人数上限、发图张数、禁言时长与戳一戳冷却（本地图片目录仅支持全局设置）</p>
            </div>
          </div>
          <div class="setting-list">
            ${specs.map((spec) => {
              const hasOv = Object.prototype.hasOwnProperty.call(draftGroupLimits, spec.key);
              const val = hasOv ? draftGroupLimits[spec.key] : (globalLimits[spec.key] ?? '');
              const statusHtml = hasOv
                ? `<button type="button" class="btn btn-ghost btn-xs text-accent" data-reset-glim="${escapeHtml(spec.key)}" title="恢复继承全局">独立 · 还原</button>`
                : '<span class="text-xs text-muted">继承全局</span>';

              return `
                <div class="setting-row${hasOv ? ' is-dirty' : ''}" data-glim-row="${escapeHtml(spec.key)}">
                  <div class="setting-info">
                    <div class="setting-title-line">
                      <span class="setting-label">${escapeHtml(spec.label)}</span>
                      <span class="setting-key">${escapeHtml(spec.key)}</span>
                      <span id="perm-glim-status-${escapeHtml(spec.key)}">${statusHtml}</span>
                    </div>
                    <div class="setting-desc">${escapeHtml(spec.desc || '')}</div>
                    <div class="text-xs text-muted mt-4">全局默认：${escapeHtml(globalLimits[spec.key] ?? '--')} ${escapeHtml(spec.unit || '')}</div>
                  </div>
                  <div class="setting-control" style="min-width:150px;">
                    <input type="number" class="input input-sm mono" data-glim-num="${escapeHtml(spec.key)}" min="${spec.min ?? 0}" max="${spec.max ?? 9999999}" value="${escapeHtml(val)}" style="width:96px;text-align:right;" />
                    ${spec.unit ? `<span class="unit-label">${escapeHtml(spec.unit)}</span>` : ''}
                  </div>
                </div>
              `;
            }).join('')}
          </div>
        </section>
      </div>
    `;

    const addGroupAdmin = () => {
      const inp = scrollEl.querySelector('#perm-grp-admin-input');
      const val = String(inp?.value || '').trim();
      if (!val) return;
      if (!/^\d{5,15}$/.test(val)) {
        showToast('请输入 5~15 位纯数字 QQ 号', 'warning');
        return;
      }
      if (draftGroupAdmins.includes(val)) {
        showToast(`QQ ${val} 已在本群管理员列表中`, 'info');
        if (inp) inp.value = '';
        return;
      }
      draftGroupAdmins = [...draftGroupAdmins, val];
      renderTopBar();
      renderGroupList();
      renderGroupDetail();
      renderStickyBar();
    };

    const adminInp = scrollEl.querySelector('#perm-grp-admin-input');
    scrollEl.querySelector('#perm-grp-admins-editor')?.addEventListener('click', () => adminInp?.focus());
    adminInp?.addEventListener('keydown', (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === 'Enter' || e.key === ',' || e.key === '，') {
        e.preventDefault();
        addGroupAdmin();
      }
    });
    scrollEl.querySelector('#perm-grp-admin-add')?.addEventListener('click', addGroupAdmin);
    scrollEl.querySelectorAll('[data-del-gadmin]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const idx = Number(btn.dataset.delGadmin);
        const next = [...draftGroupAdmins];
        next.splice(idx, 1);
        draftGroupAdmins = next;
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    });

    const bindResetGlim = (btn) => {
      btn?.addEventListener('click', () => {
        delete draftGroupLimits[btn.dataset.resetGlim];
        renderTopBar();
        renderGroupList();
        renderGroupDetail();
        renderStickyBar();
      });
    };

    scrollEl.querySelectorAll('[data-reset-glim]').forEach((btn) => bindResetGlim(btn));

    scrollEl.querySelectorAll('[data-glim-num]').forEach((inp) => {
      inp.addEventListener('input', () => {
        const key = inp.dataset.glimNum;
        const spec = specs.find((s) => s.key === key);
        if (inp.value === '') {
          delete draftGroupLimits[key];
        } else {
          const parsed = Number(inp.value);
          if (Number.isFinite(parsed)) {
            const clamped = Math.max(spec?.min ?? 0, Math.min(spec?.max ?? 9999999, Math.trunc(parsed)));
            draftGroupLimits[key] = clamped;
          }
        }
        const hasOv = Object.prototype.hasOwnProperty.call(draftGroupLimits, key);
        const row = scrollEl.querySelector(`[data-glim-row="${CSS.escape(key)}"]`);
        if (row) row.classList.toggle('is-dirty', hasOv);
        const statusSlot = scrollEl.querySelector(`#perm-glim-status-${CSS.escape(key)}`);
        if (statusSlot) {
          statusSlot.innerHTML = hasOv
            ? `<button type="button" class="btn btn-ghost btn-xs text-accent" data-reset-glim="${escapeHtml(key)}" title="恢复继承全局">独立 · 还原</button>`
            : '<span class="text-xs text-muted">继承全局</span>';
          bindResetGlim(statusSlot.querySelector('[data-reset-glim]'));
        }
        const subBadge = container.querySelector('[data-gsub="limits"] .count');
        if (subBadge) subBadge.textContent = String(draftGroupAdmins.length + Object.keys(draftGroupLimits).length);
        renderTopBar();
        renderGroupList();
        renderStickyBar();
      });
    });
  }

  function renderGroupDetail() {
    const pane = container.querySelector('#perm-grp-detail');
    if (!pane || !permData) return;
    const grp = getGroupObj(selectedGid);
    if (!grp) {
      pane.innerHTML = `<div class="empty-state" style="height:100%;"><div class="empty-state-title">选择一个 QQ 群独立配置权限与冒泡监听</div></div>`;
      return;
    }

    const role = BOT_ROLE_META[grp.bot_role] || BOT_ROLE_META.unknown;
    const customCnt = countDraftCustomRules();
    const hasPersistedGroupEntry =
      !baseGroupEnabled ||
      Boolean(String(baseGroupLabel || '').trim()) ||
      baseGroupAdmins.length > 0 ||
      Object.keys(baseGroupOverrides).length > 0 ||
      Object.keys(baseGroupLimits).length > 0 ||
      Object.keys(baseGroupListening).length > 0;
    const grpPlaceholder = grp.group_name || `QQ 群 ${selectedGid}`;
    const listenOvCnt = Object.keys(draftGroupListening).length;
    const capOvCnt = Object.keys(draftGroupOverrides).length;
    const adminLimitCnt = draftGroupAdmins.length + Object.keys(draftGroupLimits).length;

    pane.innerHTML = `
      <div class="pane-header" style="gap:10px;">
        <div class="row-between wrap">
          <div class="row-sm wrap">
            <input type="text" class="input input-sm font-semibold" id="perm-grp-label-input" value="${escapeHtml(draftGroupLabel)}" placeholder="${escapeHtml(grpPlaceholder)}" style="width:200px;" title="自定义群备注名称（留空默认显示 ${escapeHtml(grpPlaceholder)}）" />
            <span class="mono text-xs text-muted">${escapeHtml(selectedGid)}</span>
            <span class="badge badge-sm ${role.cls}">${role.label}</span>
            <span class="text-xs text-muted" id="perm-grp-custom-count">${customCnt} 项独立配置</span>
          </div>
          <div class="row-sm wrap">
            <label class="row-sm" style="cursor:pointer;gap:6px;" title="关闭后将静默忽略本群消息、戳一戳与新人欢迎">
              <span class="switch switch-sm">
                <input type="checkbox" id="perm-grp-enabled-cb" ${draftGroupEnabled ? 'checked' : ''} />
                <span class="switch-track"></span>
              </span>
              <span class="text-xs font-semibold ${draftGroupEnabled ? 'text-secondary' : 'text-danger'}" id="perm-grp-enabled-text">${draftGroupEnabled ? '启用本群响应' : '本群已静默停用'}</span>
            </label>
            <button type="button" class="btn btn-danger btn-xs" id="perm-clear-grp-btn" ${customCnt === 0 && !hasPersistedGroupEntry ? 'disabled' : ''}>
              恢复全部默认
            </button>
          </div>
        </div>

        ${!draftGroupEnabled ? `
          <div class="alert-banner alert-danger" style="padding:8px 12px;">
            <span class="text-xs">本群响应总开关已关闭，机器人将静默忽略本群的发言、戳一戳与进群欢迎（不影响其他群聊与私聊）。</span>
          </div>
        ` : ''}
        ${grp.whitelist_blocked ? `
          <div class="alert-banner alert-warning" style="padding:8px 12px;">
            <span class="text-xs">全局群聊白名单（GROUP_WHITELIST_ENABLED=1）当前未放行此群，消息仍会被网关拦截。</span>
            <button type="button" class="btn btn-secondary btn-xs" id="perm-goto-napcat-wl">前往 QQ 连接放行白名单 →</button>
          </div>
        ` : ''}
        ${permData.env_flags?.require_mention ? `
          <div class="alert-banner alert-warning" style="padding:8px 12px;">
            <span class="text-xs">config.toml 当前开启了严格仅 @ 模式（require_mention = true），无人 @ 时消息不会送达网关。</span>
            <button type="button" class="btn btn-secondary btn-xs" id="perm-goto-settings-listen">前往行为配置 →</button>
          </div>
        ` : ''}
        ${grp.bot_role === 'member' ? `
          <div class="alert-banner" style="padding:8px 12px;">
            <span class="text-xs text-secondary">机器人在此群当前为普通成员，需要群管权限的能力（撤回他人、禁言、踢人、改名片、设精华、@全体）即使开启也无法由 QQ 执行。</span>
          </div>
        ` : ''}

        <div class="tabs" id="perm-grp-subtabs">
          <button type="button" class="tab-btn ${groupSubTab === 'listening' ? 'active' : ''}" data-gsub="listening">
            冒泡与监听 <span class="count">${listenOvCnt}</span>
          </button>
          <button type="button" class="tab-btn ${groupSubTab === 'capabilities' ? 'active' : ''}" data-gsub="capabilities">
            能力权限 <span class="count">${capOvCnt}</span>
          </button>
          <button type="button" class="tab-btn ${groupSubTab === 'limits' ? 'active' : ''}" data-gsub="limits">
            群管与安全限额 <span class="count">${adminLimitCnt}</span>
          </button>
        </div>
      </div>

      <div class="pane-scroll" id="perm-grp-subbody" style="padding:0;"></div>
    `;

    pane.querySelector('#perm-grp-label-input')?.addEventListener('input', (e) => {
      draftGroupLabel = e.target.value;
      renderTopBar();
      renderGroupList();
      renderStickyBar();
    });

    pane.querySelector('#perm-grp-enabled-cb')?.addEventListener('change', (e) => {
      draftGroupEnabled = Boolean(e.target.checked);
      renderTopBar();
      renderGroupList();
      renderGroupDetail();
      renderStickyBar();
    });

    pane.querySelector('#perm-goto-napcat-wl')?.addEventListener('click', () => {
      ctx.navigate('napcat', { tab: 'contacts' });
    });

    pane.querySelector('#perm-goto-settings-listen')?.addEventListener('click', () => {
      ctx.navigate('settings', { tab: 'listening' });
    });

    pane.querySelectorAll('[data-gsub]').forEach((btn) => {
      btn.addEventListener('click', () => {
        groupSubTab = btn.dataset.gsub;
        renderGroupDetail();
      });
    });

    pane.querySelector('#perm-clear-grp-btn')?.addEventListener('click', async () => {
      if (saving || !selectedGid) return;
      const targetGid = selectedGid;
      const ok = await confirmModal({
        title: `恢复群 ${targetGid} 全部默认设置？`,
        message: '清空后该群的能力权限、冒泡监听、专属群管、安全限额与停用状态都将恢复继承全局。',
        confirmText: '确认恢复',
        danger: true,
      });
      if (!ok || destroyed || saving || selectedGid !== targetGid) return;
      saving = true;
      renderGroupList();
      renderStickyBar();
      try {
        const res = await apiDelete(`/api/permissions/groups/${encodeURIComponent(targetGid)}`);
        if (destroyed) return;
        loadSeq += 1;
        applyPermResponse(res, { resetGlobal: false, resetLimits: false, resetGroup: selectedGid === targetGid });
        showToast(`已恢复群 ${targetGid} 全部默认配置`, 'success');
      } catch (err) {
        if (!destroyed) showToast(`操作失败: ${err.message}`, 'error');
      } finally {
        saving = false;
        if (!destroyed) {
          renderTopBar();
          renderGroupList();
          renderGroupDetail();
          renderStickyBar();
        }
      }
    });

    const subBody = pane.querySelector('#perm-grp-subbody');
    if (!subBody) return;
    if (groupSubTab === 'listening') {
      renderGroupListeningPane(subBody);
    } else if (groupSubTab === 'limits') {
      renderGroupLimitsAndAdminsPane(subBody);
    } else {
      const templates = permData.templates || [];
      subBody.innerHTML = `
        <div style="padding:14px 16px;border-bottom:1px solid var(--border-subtle);" class="stack">
          <div class="row-between wrap">
            <div class="text-xs text-muted">快速套用模板到本群（仅修改草稿，可再微调后保存）：</div>
            <div class="search-box" style="width:200px;">
              <span class="search-icon">${createIcon('search', 13)}</span>
              <input type="text" id="perm-grp-cap-search" value="${escapeHtml(groupCapQuery)}" placeholder="筛选能力" autocomplete="off" />
            </div>
          </div>
          <div class="row-sm wrap">
            ${templates.map((t) => `
              <button type="button" class="btn btn-secondary btn-xs" data-grp-cap-tpl="${escapeHtml(t.id)}" title="${escapeHtml(t.desc || '')}">
                套用「${escapeHtml(t.name)}」
              </button>
            `).join('')}
          </div>
        </div>
        <table class="data-table perm-matrix-table">
          <thead>
            <tr>
              <th>能力</th>
              <th style="width:96px;">状态</th>
              <th class="center">总开关</th>
              <th class="center">管理员</th>
              <th class="center">普通群友</th>
              <th class="center">机器人自主</th>
            </tr>
          </thead>
          <tbody id="perm-grp-cap-tbody"></tbody>
        </table>
      `;

      subBody.querySelectorAll('[data-grp-cap-tpl]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const tpl = templates.find((t) => t.id === btn.dataset.grpCapTpl);
          if (!tpl || !tpl.global) return;
          const nextOv = {};
          for (const cap of (permData.catalog || [])) {
            if (cap.dm_admin_only) continue;
            if (tpl.global[cap.id]) {
              nextOv[cap.id] = deepClone(tpl.global[cap.id]);
            }
          }
          draftGroupOverrides = nextOv;
          renderTopBar();
          renderGroupList();
          renderGroupDetail();
          renderStickyBar();
        });
      });

      const tbody = subBody.querySelector('#perm-grp-cap-tbody');
      renderGroupCapabilitiesRows(tbody, pane);

      subBody.querySelector('#perm-grp-cap-search')?.addEventListener('input', (e) => {
        groupCapQuery = e.target.value;
        renderGroupCapabilitiesRows(tbody, pane);
      });
    }
  }

  // ---------- Tab 3: Safety Limits & Simulator ----------
  function renderLimitsTab(body) {
    const specs = permData?.limit_specs || [];
    const catalog = permData?.catalog || [];
    const groups = permData?.groups || [];
    if (!evalCap && catalog.length) evalCap = catalog[0].id;
    const dirs = Array.isArray(draftLimits.allowed_local_image_dirs) ? draftLimits.allowed_local_image_dirs : [];
    const hasUnsaved = isGlobalDirty() || isLimitsDirty() || isGroupDirty();
    const evalGrpObj = evalScope !== 'dm' ? groups.find((g) => String(g.group_id) === String(evalScope)) : null;

    body.innerHTML = `
      <div class="grid-2">
        <section class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">安全限额</h3>
              <p class="card-subtitle">限制单轮动作、@人数、发图张数、禁言时长与本地图片白名单目录</p>
            </div>
          </div>
          <div class="setting-list">
            ${specs.map((sp) => {
              if (sp.key === 'allowed_local_image_dirs' || sp.type === 'list' || sp.type === 'tags') {
                return `
                  <div class="setting-row setting-row-stack">
                    <div class="setting-info">
                      <div class="setting-title-line">
                        <span class="setting-label">${escapeHtml(sp.label)}</span>
                        <span class="setting-key">${escapeHtml(sp.key)}</span>
                      </div>
                      <div class="setting-desc">${escapeHtml(sp.desc || '')}</div>
                    </div>
                    <div class="chip-editor" id="perm-dirs-editor">
                      ${dirs.map((d, idx) => `
                        <span class="chip mono">${escapeHtml(d)} <button type="button" class="chip-remove" data-dir-del="${idx}">×</button></span>
                      `).join('')}
                      <input type="text" id="perm-dirs-input" placeholder="输入相对目录（如 workspace）按回车添加..." />
                    </div>
                  </div>
                `;
              }
              return `
                <div class="setting-row">
                  <div class="setting-info">
                    <div class="setting-title-line">
                      <span class="setting-label">${escapeHtml(sp.label)}</span>
                      <span class="setting-key">${escapeHtml(sp.key)}</span>
                    </div>
                    <div class="setting-desc">${escapeHtml(sp.desc || '')}</div>
                  </div>
                  <div class="setting-control" style="min-width:130px;">
                    <input type="number" class="input input-sm mono" data-lim-key="${escapeHtml(sp.key)}" min="${sp.min ?? 0}" max="${sp.max ?? 9999999}" value="${escapeHtml(draftLimits[sp.key] ?? '')}" style="width:96px;text-align:right;" />
                    ${sp.unit ? `<span class="unit-label">${escapeHtml(sp.unit)}</span>` : ''}
                  </div>
                </div>
              `;
            }).join('')}
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">权限试算</h3>
              <p class="card-subtitle">模拟任意角色与场景下，当前已保存策略是否放行</p>
            </div>
          </div>
          <div class="card-body stack">
            ${hasUnsaved ? `<div class="alert-banner alert-warning text-xs">试算基于已保存的策略，你还有未保存的草稿，保存后再试算才能看到最新效果。</div>` : ''}
            ${evalGrpObj && evalGrpObj.enabled === false ? `<div class="alert-banner alert-danger text-xs">群 ${escapeHtml(evalGrpObj.group_id)} 当前已关闭本群响应总开关（enabled=false），所有群内能力都会被拦截。</div>` : ''}
            <div class="stack-xs">
              <label class="text-xs text-muted">目标能力</label>
              <select class="select" id="perm-eval-cap">
                ${catalog.map((c) => `<option value="${escapeHtml(c.id)}" ${c.id === evalCap ? 'selected' : ''}>${escapeHtml(c.label)} (${escapeHtml(c.id)})</option>`).join('')}
              </select>
            </div>
            <div class="grid-2">
              <div class="stack-xs">
                <label class="text-xs text-muted">触发身份</label>
                <select class="select" id="perm-eval-role">
                  <option value="admin" ${evalRole === 'admin' ? 'selected' : ''}>管理员 (admin)</option>
                  <option value="member" ${evalRole === 'member' ? 'selected' : ''}>普通群友 (member)</option>
                  <option value="autonomous" ${evalRole === 'autonomous' ? 'selected' : ''}>机器人自主 (autonomous)</option>
                </select>
              </div>
              <div class="stack-xs">
                <label class="text-xs text-muted">发生场景</label>
                <select class="select" id="perm-eval-scope">
                  <option value="dm" ${evalScope === 'dm' ? 'selected' : ''}>私聊 (DM)</option>
                  ${groups.map((g) => `<option value="${escapeHtml(g.group_id)}" ${String(evalScope) === String(g.group_id) ? 'selected' : ''}>群聊：${escapeHtml(g.label || g.group_name || g.group_id)}${g.enabled === false ? ' [已停用]' : ''}</option>`).join('')}
                </select>
              </div>
            </div>
            <button type="button" class="btn btn-primary btn-sm" id="perm-run-eval">立即试算</button>
            <div id="perm-eval-result"></div>
          </div>
        </section>
      </div>
    `;

    body.querySelectorAll('[data-lim-key]').forEach((inp) => {
      inp.addEventListener('input', () => {
        draftLimits[inp.dataset.limKey] = inp.value === '' ? '' : Number(inp.value);
        renderTopBar();
        renderStickyBar();
      });
    });

    const dirsInp = body.querySelector('#perm-dirs-input');
    body.querySelector('#perm-dirs-editor')?.addEventListener('click', () => dirsInp?.focus());
    body.querySelectorAll('[data-dir-del]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (dirs.length <= 1) {
          showToast('至少需要保留 1 个允许的本地图片目录', 'warning');
          return;
        }
        const next = [...dirs];
        next.splice(Number(btn.dataset.dirDel), 1);
        draftLimits.allowed_local_image_dirs = next;
        renderTopBar();
        renderLimitsTab(body);
        renderStickyBar();
      });
    });
    dirsInp?.addEventListener('keydown', (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === 'Enter' || e.key === ',' || e.key === '，') {
        e.preventDefault();
        const v = dirsInp.value.trim();
        if (!v) return;
        if (v.includes('..') || v.includes(':') || v.startsWith('/')) {
          showToast('目录必须是相对路径且不能包含 .. 或 :', 'warning');
          return;
        }
        if (!dirs.includes(v)) {
          draftLimits.allowed_local_image_dirs = [...dirs, v];
          renderTopBar();
          renderLimitsTab(body);
          renderStickyBar();
        }
      }
    });

    const runEval = async () => {
      const resBox = body.querySelector('#perm-eval-result');
      if (!resBox || !evalCap) return;
      const seq = ++evalSeq;
      try {
        const res = await apiPost('/api/permissions/evaluate', {
          capability: evalCap,
          actor_role: evalRole,
          is_dm: evalScope === 'dm',
          group_id: evalScope === 'dm' ? '' : evalScope,
        });
        if (destroyed || seq !== evalSeq) return;
        evalResult = res;
        const ok = Boolean(res?.allowed);
        resBox.innerHTML = `
          <div class="alert-banner ${ok ? 'alert-success' : 'alert-danger'}">
            <div class="stack-xs">
              <div class="row-sm">
                <span class="badge badge-sm ${ok ? 'badge-success' : 'badge-danger'}">${ok ? '允许执行' : '拒绝拦截'}</span>
                <span class="font-semibold">${escapeHtml(res?.reason || (ok ? '策略放行' : '策略禁止'))}</span>
              </div>
              ${res?.source ? `<div class="text-xs text-muted">判定来源：${escapeHtml(res.source)}</div>` : ''}
            </div>
          </div>
        `;
      } catch (err) {
        if (!destroyed && seq === evalSeq) showToast(`试算失败: ${err.message}`, 'error');
      }
    };

    body.querySelector('#perm-eval-cap')?.addEventListener('change', (e) => { evalCap = e.target.value; runEval(); });
    body.querySelector('#perm-eval-role')?.addEventListener('change', (e) => { evalRole = e.target.value; runEval(); });
    body.querySelector('#perm-eval-scope')?.addEventListener('change', (e) => { evalScope = e.target.value; renderLimitsTab(body); });
    body.querySelector('#perm-run-eval')?.addEventListener('click', runEval);
    runEval();
  }

  // ---------- Tab 4: Sandbox Isolation & Read-Only File Browser ----------
  function renderSandboxTab(body) {
    if (!wsData) {
      body.innerHTML = `<div class="loading-skeleton" style="height:260px;border-radius:12px;"></div>`;
      return;
    }

    const clean = wsData.sandbox_clean !== false;
    const extras = wsData.sandbox_extra_files || [];
    const isoRows = Array.isArray(wsData.permissions) && wsData.permissions.length
      ? wsData.permissions
      : [
          { scope: '管理员私聊', workdir: 'workspace/', local_tools: '允许（读写文件、执行命令）', approval: wsData.admin_dm_turbo ? 'Turbo 自动放行' : '逐条确认', privileged: true, turbo: wsData.admin_dm_turbo },
          { scope: '群聊（含管理员在群里）', workdir: 'chat-sandbox/', local_tools: '禁止本地工具（仅允许只读联网搜索）', approval: '包装层静默拦截', privileged: false },
          { scope: '普通用户私聊', workdir: 'chat-sandbox/', local_tools: '禁止本地工具（仅允许只读联网搜索）', approval: '包装层静默拦截', privileged: false },
        ];

    const wsCount = flattenFiles(wsData.workspace_files).length;
    const sbCount = flattenFiles(wsData.sandbox_files).length;
    const bkCount = (wsData.backups || []).length;

    body.innerHTML = `
      <div class="stack">
        <section class="card">
          <div class="card-header wrap">
            <div>
              <h3 class="card-title">会话目录隔离</h3>
              <p class="card-subtitle"><span class="status-dot ${clean ? 'online' : 'offline'}" style="width:6px;height:6px;margin-right:6px;"></span>${clean ? 'chat-sandbox 洁净，仅含受控人设与精简 Agent 文件' : `chat-sandbox 中有 ${extras.length} 个多余文件`}</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" id="perm-sync-sandbox">${createIcon('repeat', 14)}同步人设到沙盒</button>
          </div>
          ${!clean ? `
            <div style="padding:10px 16px 0;">
              <div class="alert-banner alert-danger text-xs">chat-sandbox 发现多余文件：${escapeHtml(extras.join('、'))}</div>
            </div>
          ` : ''}
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>会话类型</th>
                  <th>工作目录</th>
                  <th>本地文件 / 命令权限</th>
                  <th>放行策略</th>
                </tr>
              </thead>
              <tbody>
                ${isoRows.map((r) => `
                  <tr>
                    <td>
                      <span class="font-semibold">${escapeHtml(r.scope)}</span>
                      <span class="text-xs text-muted" style="margin-left:8px;">${r.privileged ? '特权工作区' : '只读沙盒'}</span>
                    </td>
                    <td class="mono text-xs">${escapeHtml(r.workdir)}</td>
                    <td class="text-sm ${r.privileged ? '' : 'text-secondary'}">${escapeHtml(r.local_tools)}</td>
                    <td class="text-xs text-secondary">${escapeHtml(r.approval)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
          <div class="row wrap text-xs text-muted mono" style="padding:10px 20px;border-top:1px solid var(--border-subtle);">
            <span>workspace: ${escapeHtml(wsData.workspace_dir || '')}</span>
            <span>·</span>
            <span>chat-sandbox: ${escapeHtml(wsData.sandbox_dir || '')}</span>
          </div>
        </section>

        <div class="split-layout" style="height:560px;">
          <aside class="list-pane">
            <div class="pane-header">
              <div class="tabs" style="width:100%;" id="ws-root-tabs">
                <button type="button" class="tab-btn flex-1 ${fileRoot === 'workspace' ? 'active' : ''}" data-froot="workspace">workspace (${wsCount})</button>
                <button type="button" class="tab-btn flex-1 ${fileRoot === 'chat-sandbox' ? 'active' : ''}" data-froot="chat-sandbox">sandbox (${sbCount})</button>
                <button type="button" class="tab-btn flex-1 ${fileRoot === 'backup' ? 'active' : ''}" data-froot="backup">backup (${bkCount})</button>
              </div>
              <div class="search-box">
                <span class="search-icon">${createIcon('search', 13)}</span>
                <input type="text" id="ws-file-search" value="${escapeHtml(fileQuery)}" placeholder="过滤文件名或路径" autocomplete="off" />
              </div>
            </div>
            <div class="pane-scroll" id="ws-file-list"></div>
          </aside>

          <section class="detail-pane" id="ws-file-viewer"></section>
        </div>
      </div>
    `;

    body.querySelector('#perm-sync-sandbox')?.addEventListener('click', async () => {
      try {
        await apiPost('/api/control/sync-sandbox', {});
        showToast('已同步 workspace/GEMINI.md 到 chat-sandbox', 'success');
        wsData = await apiGet('/api/workspace');
        ctx.refreshGlobalStatus?.({ silent: true });
        renderTopBar();
        renderSandboxTab(body);
      } catch (err) {
        showToast(`同步失败: ${err.message}`, 'error');
      }
    });

    body.querySelectorAll('#ws-root-tabs [data-froot]').forEach((btn) => {
      btn.addEventListener('click', () => {
        fileRoot = btn.dataset.froot;
        body.querySelectorAll('#ws-root-tabs [data-froot]').forEach((b) => b.classList.toggle('active', b.dataset.froot === fileRoot));
        renderFileList();
      });
    });

    body.querySelector('#ws-file-search')?.addEventListener('input', (e) => {
      fileQuery = e.target.value;
      renderFileList();
    });

    if (expandedBackups.size === 0 && (wsData.backups || []).length > 0) {
      expandedBackups.add(wsData.backups[0].name);
    }

    renderFileList();
    renderFileViewer();
  }

  function renderFileList() {
    const listEl = container.querySelector('#ws-file-list');
    if (!listEl || !wsData) return;
    const q = fileQuery.trim().toLowerCase();

    if (fileRoot === 'backup') {
      const backups = wsData.backups || [];
      const html = backups.map((bk) => {
        const files = (bk.files || []).filter((f) => !q || `${bk.name}/${f.rel_path || f.name}`.toLowerCase().includes(q));
        if (q && !files.length) return '';
        const open = q || expandedBackups.has(bk.name);
        return `
          <div style="margin-bottom:6px;">
            <button type="button" class="list-item" data-bk-toggle="${escapeHtml(bk.name)}" style="padding:6px 8px;">
              ${createIcon(open ? 'chevronDown' : 'chevronRight', 13)}
              <span class="font-semibold text-xs truncate flex-1">${escapeHtml(bk.name)}</span>
              <span class="text-xs text-muted">${files.length}</span>
            </button>
            ${open ? `
              <div style="padding-left:14px;">
                ${files.map((f) => {
                  const rel = f.rel_path || `${bk.name}/${f.name}`;
                  const active = selectedFile && selectedFile.root === 'backup' && selectedFile.path === rel ? ' active' : '';
                  return `
                    <button type="button" class="list-item${active}" data-open-root="backup" data-open-path="${escapeHtml(rel)}" style="padding:6px 8px;">
                      ${createIcon('file', 13)}
                      <span class="text-xs truncate flex-1">${escapeHtml(f.name)}</span>
                      <span class="text-xs text-muted">${formatBytes(f.size)}</span>
                    </button>
                  `;
                }).join('')}
              </div>
            ` : ''}
          </div>
        `;
      }).join('');
      listEl.innerHTML = html || `<div class="empty-state"><div class="text-xs text-muted">无匹配备份文件</div></div>`;
    } else {
      const rawFiles = fileRoot === 'workspace' ? wsData.workspace_files : wsData.sandbox_files;
      const files = flattenFiles(rawFiles).filter((f) => !q || `${f.rel_path || f.name}`.toLowerCase().includes(q));
      listEl.innerHTML = files.length
        ? files.map((f) => {
            const rel = f.rel_path || f.name;
            const active = selectedFile && selectedFile.root === fileRoot && selectedFile.path === rel ? ' active' : '';
            return `
              <button type="button" class="list-item${active}" data-open-root="${escapeHtml(fileRoot)}" data-open-path="${escapeHtml(rel)}">
                ${createIcon('file', 14)}
                <div class="flex-1" style="min-width:0;">
                  <div class="text-sm font-semibold truncate">${escapeHtml(rel)}</div>
                  <div class="text-xs text-muted">${escapeHtml(formatBytes(f.size))} · ${escapeHtml(formatTime(f.mtime))}</div>
                </div>
              </button>
            `;
          }).join('')
        : `<div class="empty-state"><div class="text-xs text-muted">目录为空或无匹配文件</div></div>`;
    }

    listEl.querySelectorAll('[data-bk-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const name = btn.dataset.bkToggle;
        if (expandedBackups.has(name)) expandedBackups.delete(name);
        else expandedBackups.add(name);
        renderFileList();
      });
    });

    listEl.querySelectorAll('[data-open-path]').forEach((btn) => {
      btn.addEventListener('click', () => openFile(btn.dataset.openRoot, btn.dataset.openPath));
    });
  }

  async function openFile(root, path) {
    const seq = ++fileLoadSeq;
    selectedFile = { root, path };
    loadingFile = true;
    fileContent = null;
    renderFileList();
    renderFileViewer();
    try {
      const res = await apiGet(`/api/workspace/file?root=${encodeURIComponent(root)}&path=${encodeURIComponent(path)}`);
      if (destroyed || seq !== fileLoadSeq) return;
      fileContent = res;
    } catch (err) {
      if (destroyed || seq !== fileLoadSeq) return;
      fileContent = { error: err.message };
    } finally {
      if (!destroyed && seq === fileLoadSeq) {
        loadingFile = false;
        renderFileViewer();
      }
    }
  }

  function renderFileViewer() {
    const viewer = container.querySelector('#ws-file-viewer');
    if (!viewer) return;
    if (!selectedFile) {
      viewer.innerHTML = `<div class="empty-state" style="height:100%;"><div class="empty-state-icon">${createIcon('folder', 20)}</div><div class="empty-state-title">选择左侧文件只读预览</div></div>`;
      return;
    }
    if (loadingFile) {
      viewer.innerHTML = `<div style="padding:18px;"><div class="loading-skeleton" style="height:180px;border-radius:10px;"></div></div>`;
      return;
    }
    if (!fileContent || fileContent.error) {
      viewer.innerHTML = `<div class="empty-state" style="height:100%;"><div class="text-sm text-danger">${escapeHtml(fileContent?.error || '读取失败')}</div></div>`;
      return;
    }

    const isMd = /\.md$/i.test(selectedFile.path);
    const isGemini = selectedFile.path === 'GEMINI.md' && (selectedFile.root === 'workspace' || selectedFile.root === 'chat-sandbox');

    let bodyHtml = '';
    if (fileContent.binary) {
      bodyHtml = `
        <div class="empty-state" style="height:100%;">
          <div class="empty-state-icon">${createIcon('file', 22)}</div>
          <div class="empty-state-title">${escapeHtml(fileContent.name || selectedFile.path)}</div>
          <div class="text-sm text-muted">二进制文件（${formatBytes(fileContent.size)}），不支持纯文本预览。</div>
        </div>
      `;
    } else if (isMd && mdViewMode === 'rendered') {
      bodyHtml = `<div class="md-preview" style="padding:16px 20px;">${renderMarkdown(fileContent.content || '')}</div>`;
    } else {
      const lines = String(fileContent.content || '').split('\n');
      bodyHtml = `
        <table class="file-code-table${wrapLines ? ' wrap-on' : ''}">
          <tbody>
            ${lines.map((line, i) => `<tr><td class="ln">${i + 1}</td><td class="code">${escapeHtml(line)}</td></tr>`).join('')}
          </tbody>
        </table>
      `;
    }

    viewer.innerHTML = `
      <div class="pane-header">
        <div class="row-between wrap">
          <div class="row-sm wrap">
            <span class="font-semibold mono text-xs">${escapeHtml(selectedFile.root)}/${escapeHtml(selectedFile.path)}</span>
            <span class="text-xs text-muted">${formatBytes(fileContent.size)}</span>
            ${fileContent.truncated ? '<span class="badge badge-sm badge-amber">已截断</span>' : ''}
            ${fileContent.redacted ? '<span class="badge badge-sm badge-info">已脱敏</span>' : ''}
          </div>
          <div class="row-sm wrap">
            ${isGemini ? `<button type="button" class="btn btn-primary btn-xs" id="ws-edit-persona">${createIcon('edit', 12)}去人设页编辑</button>` : ''}
            ${!fileContent.binary && isMd ? `
              <div class="tabs">
                <button type="button" class="tab-btn ${mdViewMode === 'rendered' ? 'active' : ''}" data-mdm="rendered" style="height:24px;padding:0 8px;font-size:11.5px;">渲染</button>
                <button type="button" class="tab-btn ${mdViewMode === 'source' ? 'active' : ''}" data-mdm="source" style="height:24px;padding:0 8px;font-size:11.5px;">源码</button>
              </div>
            ` : ''}
            ${!fileContent.binary && (!isMd || mdViewMode === 'source') ? `
              <button type="button" class="pill-btn ${wrapLines ? 'active' : ''}" id="ws-wrap-btn">自动换行</button>
            ` : ''}
            ${!fileContent.binary ? `<button type="button" class="btn btn-secondary btn-xs" id="ws-copy-file">${createIcon('copy', 12)} 复制</button>` : ''}
          </div>
        </div>
      </div>
      <div class="pane-scroll" style="padding:0;">${bodyHtml}</div>
    `;

    viewer.querySelector('#ws-edit-persona')?.addEventListener('click', () => ctx.navigate('persona'));
    viewer.querySelectorAll('[data-mdm]').forEach((b) => {
      b.addEventListener('click', () => { mdViewMode = b.dataset.mdm; renderFileViewer(); });
    });
    viewer.querySelector('#ws-wrap-btn')?.addEventListener('click', () => { wrapLines = !wrapLines; renderFileViewer(); });
    viewer.querySelector('#ws-copy-file')?.addEventListener('click', () => copyText(fileContent.content || '', '已复制文件内容'));
  }

  function renderBody() {
    const body = container.querySelector('#perm-body');
    if (!body || !permData) return;
    if (activeTab === 'global') renderGlobalTab(body);
    else if (activeTab === 'groups') renderGroupsTab(body);
    else if (activeTab === 'limits') renderLimitsTab(body);
    else if (activeTab === 'sandbox') renderSandboxTab(body);
  }

  function applyPermResponse(data, { resetGlobal = true, resetLimits = true, resetGroup = true } = {}) {
    const globalWasDirty = isGlobalDirty();
    const limitsWasDirty = isLimitsDirty();
    const groupWasDirty = isGroupDirty();
    const prevSelectedGrp = selectedGid ? getGroupObj(selectedGid) : null;

    permData = data;
    if (selectedGid && !resetGroup && groupWasDirty && prevSelectedGrp && !getGroupObj(selectedGid)) {
      permData.groups = [prevSelectedGrp, ...(permData.groups || [])];
    }

    if (resetGlobal || !globalWasDirty) {
      baseGlobal = deepClone(data?.policy?.global || {});
      draftGlobal = deepClone(data?.policy?.global || {});
    }
    if (resetLimits || !limitsWasDirty) {
      baseLimits = deepClone(data?.policy?.limits || {});
      draftLimits = deepClone(data?.policy?.limits || {});
    }
    if (selectedGid && (resetGroup || !groupWasDirty)) {
      loadGroupDraft(selectedGid);
    }
  }

  async function loadAll(forceGroups = false) {
    const seq = ++loadSeq;
    try {
      const [pData, wData] = await Promise.all([
        apiGet(forceGroups ? '/api/permissions?refresh=1' : '/api/permissions'),
        apiGet('/api/workspace').catch(() => null),
      ]);
      if (destroyed || seq !== loadSeq) return;
      applyPermResponse(pData);
      if (!deepLinkApplied && deepLinkGid) {
        deepLinkApplied = true;
        ensureGroupEntry(deepLinkGid);
        loadGroupDraft(deepLinkGid);
      }
      wsData = wData;
      renderTopBar();
      renderBody();
      renderStickyBar();
    } catch (err) {
      if (destroyed || seq !== loadSeq) return;
      container.querySelector('#perm-body').innerHTML = `
        <div class="card"><div class="empty-state">
          <div class="empty-state-title">加载权限与沙盒失败</div>
          <div class="text-sm text-muted">${escapeHtml(err.message)}</div>
          <button type="button" class="btn btn-primary btn-sm mt-8" id="perm-retry">重试</button>
        </div></div>
      `;
      container.querySelector('#perm-retry')?.addEventListener('click', () => loadAll(true));
    }
  }

  const onKeyDown = (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
      const gDirty = isGlobalDirty() || isLimitsDirty();
      const grpDirty = isGroupDirty();
      if (grpDirty && (activeTab === 'groups' || !gDirty)) {
        e.preventDefault();
        saveGroupOverrides();
      } else if (gDirty) {
        e.preventDefault();
        saveGlobalAndLimits();
      }
    }
  };
  document.addEventListener('keydown', onKeyDown);

  await loadAll(false);

  return {
    cleanup() {
      destroyed = true;
      document.removeEventListener('keydown', onKeyDown);
    },
    async refresh() {
      await loadAll(true);
    },
  };
}
