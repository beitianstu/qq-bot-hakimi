import {
  apiGet,
  apiPost,
  confirmModal,
  copyText,
  createIcon,
  escapeHtml,
  formatBytes,
  formatDuration,
  formatRelativeTime,
  formatTime,
  formatTokens,
  formatTokensExact,
  showToast,
} from '../api.js';

const TABS = [
  { id: 'doctor', label: '环境体检' },
  { id: 'sessions_runtime', label: '会话与换会话状态' },
  { id: 'worker_jobs', label: '后台任务队列' },
  { id: 'agy_home', label: '独立目录与锁版' },
];

const JOB_STATUS_FILTERS = [
  { val: '', label: '全部状态' },
  { val: 'pending', label: '待处理' },
  { val: 'running', label: '执行中' },
  { val: 'done', label: '已完成' },
  { val: 'failed', label: '失败 / DLQ' },
];

const JOB_STATUS_META = {
  pending: { label: '待处理', cls: 'badge-info' },
  running: { label: '执行中', cls: 'badge-accent' },
  done: { label: '已完成', cls: 'badge-success' },
  failed: { label: '失败', cls: 'badge-danger' },
};

const RESTORE_ACTION_META = {
  copy: { label: '新增复制', cls: 'badge-success' },
  replace: { label: '无损覆盖', cls: 'badge-info' },
  conflict: { label: '两侧均有改动', cls: 'badge-amber' },
};

function statusIconName(status) {
  if (status === 'ok') return 'check';
  if (status === 'warn' || status === 'fail') return 'alert';
  return 'info';
}

function statusBadge(status) {
  const map = {
    ok: { label: '通过', cls: 'badge-success' },
    warn: { label: '提示', cls: 'badge-amber' },
    fail: { label: '未就绪', cls: 'badge-danger' },
    info: { label: '状态', cls: 'badge-info' },
  };
  const m = map[status] || map.info;
  return `<span class="badge badge-sm ${m.cls}">${m.label}</span>`;
}

function sumCounterMatches(counters, patterns) {
  if (!counters || typeof counters !== 'object') return 0;
  let total = 0;
  for (const [k, v] of Object.entries(counters)) {
    const lk = String(k || '').toLowerCase();
    if (patterns.some((p) => lk === p || lk.startsWith(`${p}:`) || lk.startsWith(`${p}_`) || lk.includes(p))) {
      total += Number(v || 0);
    }
  }
  return total;
}

function summarizeObservabilityCounters(counters) {
  const map = counters && typeof counters === 'object' ? counters : {};
  return {
    ambientChecks: sumCounterMatches(map, ['ambient_check', 'ambient_dispatch', 'ambient_look']),
    followupDispatches: sumCounterMatches(map, ['followup_dispatch', 'active_conv_dispatch', 'followup_turn']),
    nonMentionReplies: sumCounterMatches(map, ['non_mention_repl', 'ambient_repl', 'unmentioned_repl']),
    dailyLimitSkips: sumCounterMatches(map, ['daily_limit_skip', 'ambient_daily_limit', 'daily_cap_skip']),
    queueDrops: sumCounterMatches(map, ['queue_drop']),
  };
}

export async function mount(container, ctx) {
  const validTabs = new Set(TABS.map((t) => t.id));
  let activeTab = validTabs.has(ctx.params?.tab) ? ctx.params.tab : 'doctor';
  let jobStatusFilter = '';

  let doctorData = null;
  let runtimeData = null;
  let jobsData = null;
  let loadingDoctor = false;
  let loadingRuntime = false;
  let loadingJobs = false;
  let doctorErr = '';
  let runtimeErr = '';
  let jobsErr = '';
  let busyOp = '';
  let pinResult = null;
  let loadSeq = 0;
  let destroyed = false;

  container.innerHTML = `
    <div class="stack" style="gap:24px;">
      <div class="page-tabs-row" id="rt-top-bar"></div>
      <div id="rt-body">
        <div class="loading-skeleton" style="height:300px;border-radius:12px;"></div>
      </div>
    </div>
  `;

  function renderHeaderActions() {
    const dis = busyOp || loadingDoctor || loadingRuntime ? 'disabled' : '';
    const el = ctx.setActions(`
      <button type="button" class="btn btn-ghost" id="rt-goto-settings">
        ${createIcon('sliders', 15)}调整运行参数
      </button>
      <button type="button" class="btn btn-secondary" id="rt-rerun-doctor" ${dis}>
        <span class="${loadingDoctor ? 'spin' : ''}">${createIcon('refresh', 14)}</span>重新体检
      </button>
    `);
    el?.querySelector('#rt-goto-settings')?.addEventListener('click', () => {
      const targetTab = activeTab === 'sessions_runtime' ? 'reasoning' : 'architecture';
      ctx.navigate('settings', { tab: targetTab });
    });
    el?.querySelector('#rt-rerun-doctor')?.addEventListener('click', () => {
      loadAll({ forceDoctor: true });
    });
  }

  function renderTopBar() {
    const bar = container.querySelector('#rt-top-bar');
    if (!bar) return;

    const failCnt = Number(doctorData?.fail_count || 0);
    const warnCnt = Number(doctorData?.warn_count || 0);
    const sessList = Array.isArray(runtimeData?.sessions_runtime) ? runtimeData.sessions_runtime : [];
    const dueCnt = sessList.filter((s) => Boolean(s.rollover_due)).length;
    const budgetExhausted = Boolean(runtimeData?.memory_budget?.exhausted);
    const jobsSum = jobsData?.summary || {};
    const jobsFailed = Number(jobsSum.failed || 0);
    const jobsActive = Number(jobsSum.pending || 0) + Number(jobsSum.running || 0);

    bar.innerHTML = `
      <div class="page-tabs" id="rt-tabs">
        <button type="button" class="page-tab ${activeTab === 'doctor' ? 'active' : ''}" data-rt-tab="doctor">
          环境体检
          ${failCnt > 0
            ? `<span class="count text-danger">${failCnt} 异常</span>`
            : warnCnt > 0
              ? `<span class="count text-amber">${warnCnt} 提示</span>`
              : doctorData ? `<span class="count">${doctorData.pass_count}/${doctorData.total_count}</span>` : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'sessions_runtime' ? 'active' : ''}" data-rt-tab="sessions_runtime">
          会话与换会话状态
          ${budgetExhausted
            ? '<span class="count text-amber">预算满</span>'
            : dueCnt > 0
              ? `<span class="count text-accent">${dueCnt} 待换</span>`
              : sessList.length > 0 ? `<span class="count">${sessList.length}</span>` : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'worker_jobs' ? 'active' : ''}" data-rt-tab="worker_jobs">
          后台任务队列
          ${jobsFailed > 0
            ? `<span class="count text-danger">${jobsFailed} 失败</span>`
            : jobsActive > 0
              ? `<span class="count">${jobsActive} 待跑</span>`
              : Number(jobsSum.done || 0) > 0 ? `<span class="count">${Number(jobsSum.done)}</span>` : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'agy_home' ? 'active' : ''}" data-rt-tab="agy_home">
          独立目录与锁版
          ${runtimeData?.agy_home?.enabled ? '<span class="count">已隔离</span>' : ''}
        </button>
      </div>
      <div class="metric-strip hide-xs" style="padding-bottom:12px;">
        <span class="metric-chip">Prompt <strong>${escapeHtml(runtimeData?.prompt_mode || '--')}</strong></span>
        <span class="metric-sep"></span>
        <span class="metric-chip">记忆通道 <strong>${escapeHtml(runtimeData?.memory_agy_transport || '--')}</strong></span>
        <span class="metric-sep"></span>
        <span class="metric-chip">换会话阈值 <strong>${escapeHtml(String(runtimeData?.rollover?.rollover_turns ?? 30))} 轮</strong></span>
      </div>
    `;

    bar.querySelectorAll('[data-rt-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset.rtTab;
        if (next === activeTab) return;
        activeTab = next;
        renderTopBar();
        renderHeaderActions();
        renderBody();
      });
    });
  }

  function renderDoctorTab() {
    if (loadingDoctor && !doctorData) {
      return '<div class="loading-skeleton" style="height:320px;border-radius:12px;"></div>';
    }
    if (doctorErr && !doctorData) {
      return `
        <div class="card"><div class="empty-state">
          <div class="empty-state-icon">${createIcon('alert', 20)}</div>
          <div class="empty-state-title">环境体检失败</div>
          <div class="text-sm text-muted">${escapeHtml(doctorErr)}</div>
          <button type="button" class="btn btn-primary btn-sm mt-8" id="rt-retry-btn">重试</button>
        </div></div>
      `;
    }
    const d = doctorData || {};
    const checks = Array.isArray(d.checks) ? d.checks : [];
    const steps = Array.isArray(d.next_steps) ? d.next_steps : [];

    return `
      <div class="stack-lg">
        <section class="kpi-strip">
          <div class="kpi">
            <span class="kpi-label">体检结论</span>
            <span class="kpi-value" style="font-size:22px;color:${d.ok ? 'var(--success)' : 'var(--danger)'};">${d.ok ? '核心全部就绪' : '存在未就绪项'}</span>
            <span class="kpi-sub">检查于 ${escapeHtml(formatTime(d.checked_at))}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">通过项</span>
            <span class="kpi-value">${escapeHtml(String(d.pass_count ?? 0))}<span class="kpi-unit">/ ${escapeHtml(String(d.total_count ?? checks.length))}</span></span>
            <span class="kpi-sub">等价于 bot_runner.py doctor</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">警告提示</span>
            <span class="kpi-value ${Number(d.warn_count || 0) > 0 ? 'text-amber' : ''}">${escapeHtml(String(d.warn_count ?? 0))}</span>
            <span class="kpi-sub">不影响启动，建议关注</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">核心异常</span>
            <span class="kpi-value ${Number(d.fail_count || 0) > 0 ? 'text-danger' : ''}">${escapeHtml(String(d.fail_count ?? 0))}</span>
            <span class="kpi-sub">需修复后才能正常启动</span>
          </div>
        </section>

        ${steps.length ? `
          <div class="alert-banner alert-warning" style="align-items:flex-start;">
            <div class="stack-xs flex-1">
              <div class="row-sm font-semibold">
                <span class="text-amber">${createIcon('alert', 15)}</span>
                <span>建议下一步</span>
              </div>
              <ol style="margin:4px 0 0 18px;padding:0;font-size:13px;color:var(--text-secondary);">
                ${steps.map((s) => `<li style="margin-bottom:3px;">${escapeHtml(s)}</li>`).join('')}
              </ol>
            </div>
          </div>
        ` : ''}

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">9 项环境与运行检查</h2>
              <p class="section-desc">覆盖 Python、Pillow、Antigravity CLI、Native 引擎与数据库、配置校验、沙盒同步、NapCat、守护进程与独立目录。</p>
            </div>
          </div>
          <div class="card diag-list">
            ${checks.map((c) => `
              <div class="diag-row">
                <div class="diag-main">
                  <span class="diag-icon ${escapeHtml(c.status || 'info')}">${createIcon(statusIconName(c.status), 14)}</span>
                  <div class="diag-text">
                    <div class="diag-title">
                      <span>${escapeHtml(String(c.index || ''))}. ${escapeHtml(c.title || '')}</span>
                      ${statusBadge(c.status)}
                    </div>
                    <div class="diag-detail mono">${escapeHtml(c.detail || '')}</div>
                  </div>
                </div>
                ${c.action_route && c.action_label ? `
                  <button type="button" class="btn btn-ghost btn-sm" data-diag-nav="${escapeHtml(c.action_route)}" data-diag-tab="${escapeHtml(c.action_tab || '')}">
                    ${escapeHtml(c.action_label)} ${createIcon('arrowRight', 13)}
                  </button>
                ` : ''}
              </div>
            `).join('')}
          </div>
        </section>
      </div>
    `;
  }

  function renderSessionsRuntimeTab() {
    if (loadingRuntime && !runtimeData) {
      return '<div class="loading-skeleton" style="height:320px;border-radius:12px;"></div>';
    }
    if (runtimeErr && !runtimeData) {
      return `
        <div class="card"><div class="empty-state">
          <div class="empty-state-icon">${createIcon('alert', 20)}</div>
          <div class="empty-state-title">读取运行状态失败</div>
          <div class="text-sm text-muted">${escapeHtml(runtimeErr)}</div>
          <button type="button" class="btn btn-primary btn-sm mt-8" id="rt-retry-btn">重试</button>
        </div></div>
      `;
    }

    const roll = runtimeData?.rollover || {};
    const sessions = Array.isArray(runtimeData?.sessions_runtime) ? runtimeData.sessions_runtime : [];
    const budget = runtimeData?.memory_budget || {};
    const counters = runtimeData?.event_counters_today || {};
    const obs = summarizeObservabilityCounters(counters);
    const rawCounterEntries = Object.entries(counters)
      .filter(([, v]) => Number(v || 0) > 0)
      .sort((a, b) => Number(b[1] || 0) - Number(a[1] || 0));

    const budgetEnabled = Boolean(budget.enabled);
    const budgetTotal = Number(budget.budget || 0);
    const budgetUsed = Number(budget.used_today || 0);
    const budgetRem = budget.remaining != null ? Number(budget.remaining) : null;
    const budgetPct = budgetEnabled && budgetTotal > 0 ? Math.min(100, (budgetUsed / budgetTotal) * 100) : 0;
    const budgetExhausted = Boolean(budget.exhausted);
    const idleSecs = Number(roll.rollover_idle_secs ?? 3600);
    const idleLabel = idleSecs > 0 ? `${Math.round(idleSecs / 60)} 分钟` : '已关闭';

    return `
      <div class="stack-lg">
        ${budgetExhausted ? `
          <div class="alert-banner alert-warning" id="rt-memory-budget-banner">
            <div class="row-sm flex-1">
              <span class="text-amber">${createIcon('alert', 16)}</span>
              <span><strong>${escapeHtml(budget.banner_text || `今日记忆预算已用完，将在 ${budget.reset_time_local || '00:01'} 重置`)}</strong>（已用 ${escapeHtml(formatTokens(budgetUsed))} / ${escapeHtml(formatTokens(budgetTotal))}）</span>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-diag-nav="settings" data-diag-tab="memory_cfg">调整预算 →</button>
          </div>
        ` : ''}

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">真实换会话阈值（实时生效）</h2>
              <p class="section-desc">直接来自 ${runtimeData?.core_online ? 'hakimi-core 实时状态' : 'bot.env / 默认值（hakimi-core 未运行）'}，修改后下一轮生效无需重启。</p>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" data-diag-nav="settings" data-diag-tab="reasoning">调整换会话参数 ${createIcon('arrowRight', 13)}</button>
          </div>
          <div class="kpi-strip">
            <div class="kpi">
              <span class="kpi-label">摘要触发条件</span>
              <span class="kpi-value" style="font-size:20px;">${escapeHtml(String(roll.rollover_turns ?? 30))} <span class="kpi-unit">轮</span> / ${escapeHtml(formatTokens(roll.rollover_ctx ?? 40000))}</span>
              <span class="kpi-sub">ROLLOVER_TURNS / ROLLOVER_CTX</span>
            </div>
            <div class="kpi">
              <span class="kpi-label">强制换会话兜底</span>
              <span class="kpi-value" style="font-size:20px;">${escapeHtml(String(roll.rollover_force_turns ?? 40))} <span class="kpi-unit">轮</span> / ${escapeHtml(formatTokens(roll.rollover_force_ctx ?? 55000))}</span>
              <span class="kpi-sub">ROLLOVER_FORCE_TURNS / FORCE_CTX</span>
            </div>
            <div class="kpi">
              <span class="kpi-label">冷场后台摘要</span>
              <span class="kpi-value" style="font-size:20px;">${escapeHtml(idleLabel)}</span>
              <span class="kpi-sub">ROLLOVER_IDLE_SECS=${escapeHtml(String(idleSecs))}s</span>
            </div>
            <div class="kpi">
              <span class="kpi-label">交接摘要字数上限</span>
              <span class="kpi-value" style="font-size:20px;">${escapeHtml(String(roll.rollover_summary_max_chars ?? 1000))}<span class="kpi-unit">字</span></span>
              <span class="kpi-sub">ROLLOVER_SUMMARY_MAX_CHARS</span>
            </div>
          </div>
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">活跃会话换会话状态（${sessions.length}）</h2>
              <p class="section-desc">展示各会话当前轮数、距离换会话余量、最近上下文占比、待消费交接摘要字数与活跃时间。</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" id="rt-refresh-runtime-btn" ${loadingRuntime ? 'disabled' : ''}>
              <span class="${loadingRuntime ? 'spin' : ''}">${createIcon('refresh', 13)}</span>刷新状态
            </button>
          </div>
          ${sessions.length ? `
            <div class="card table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>会话</th>
                    <th style="width:110px;text-align:right;">轮数 / 余量</th>
                    <th style="width:150px;text-align:right;">上下文 / 占比</th>
                    <th style="width:100px;text-align:right;">摘要字数</th>
                    <th style="width:92px;">状态</th>
                    <th style="width:120px;text-align:right;">最近活跃</th>
                  </tr>
                </thead>
                <tbody>
                  ${sessions.map((s) => {
                    const ck = String(s.chat_key || '');
                    const turns = Number(s.turns_since_rollover || 0);
                    const rem = Number(s.turns_remaining ?? 0);
                    const ctxUsed = Number(s.context_used || 0);
                    const ctxPct = Number(s.context_pct || 0);
                    const sumChars = Number(s.pending_summary_chars || 0);
                    const due = Boolean(s.rollover_due);
                    const lastTs = Number(s.last_active_ts || s.updated_at || 0);
                    const lastIso = lastTs > 0 ? new Date(lastTs * 1000).toISOString() : '';
                    return `
                      <tr>
                        <td>
                          <button type="button" class="link-btn mono text-xs" style="color:var(--text);" data-jump-session="${escapeHtml(ck)}">
                            ${ck.startsWith('g:') ? '<span class="badge badge-sm">群</span> ' : '<span class="badge badge-sm">私</span> '}
                            ${escapeHtml(ck || '--')}
                          </button>
                        </td>
                        <td class="tabular text-sm" style="text-align:right;">
                          <strong>${turns}</strong> <span class="text-muted text-xs">/ 剩 ${rem}</span>
                        </td>
                        <td class="tabular text-sm" style="text-align:right;" title="${escapeHtml(formatTokensExact(ctxUsed))} tokens">
                          ${ctxUsed > 0 ? `${escapeHtml(formatTokens(ctxUsed))} <span class="text-xs ${ctxPct >= 80 ? 'text-amber' : 'text-muted'}">(${ctxPct.toFixed(1)}%)</span>` : '<span class="text-muted">--</span>'}
                        </td>
                        <td class="tabular text-xs" style="text-align:right;">
                          ${sumChars > 0 ? `<span class="badge badge-sm badge-info">${sumChars} 字</span>` : '<span class="text-muted">--</span>'}
                        </td>
                        <td>
                          ${due ? '<span class="badge badge-sm badge-amber">待切换</span>' : '<span class="badge badge-sm badge-success">正常</span>'}
                        </td>
                        <td class="text-xs text-muted" style="text-align:right;">${lastIso ? escapeHtml(formatRelativeTime(lastIso)) : '--'}</td>
                      </tr>
                    `;
                  }).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="card"><div class="empty-state" style="padding:36px 12px;"><div class="text-sm text-muted">暂无活跃会话记录</div></div></div>'}
        </section>

        <div class="grid-2">
          <section class="card card-body stack-sm">
            <div class="row-between wrap">
              <div>
                <h3 class="card-title">今日长期记忆预算</h3>
                <div class="text-xs text-muted">memory_extract + memory_sleep 累计 Token · 本机 ${escapeHtml(budget.reset_time_local || '00:01')} 重置</div>
              </div>
              <span class="badge ${budgetExhausted ? 'badge-danger' : budgetEnabled ? 'badge-success' : 'badge-muted'}">
                ${budgetExhausted ? '已用完' : budgetEnabled ? '正常' : '无限制'}
              </span>
            </div>
            <div class="row-between" style="align-items:baseline;">
              <span class="kpi-value" style="font-size:26px;" title="${escapeHtml(formatTokensExact(budgetUsed))} tokens">${escapeHtml(formatTokens(budgetUsed))}</span>
              <span class="text-sm text-muted">
                ${budgetEnabled
                  ? `上限 ${escapeHtml(formatTokens(budgetTotal))} · 剩余 ${escapeHtml(formatTokens(budgetRem ?? 0))}`
                  : 'MEMORY_DAILY_TOKEN_BUDGET=0（不限制）'}
              </span>
            </div>
            ${budgetEnabled ? `
              <div class="progress-bar">
                <div class="progress-fill" style="width:${budgetPct.toFixed(1)}%;background:${budgetExhausted ? 'var(--danger)' : budgetPct >= 80 ? 'var(--amber)' : 'var(--accent)'};"></div>
              </div>
            ` : ''}
            ${budgetExhausted ? `<div class="text-xs text-danger font-semibold">${escapeHtml(budget.banner_text || '')}</div>` : ''}
          </section>

          <section class="card card-body stack-sm">
            <div class="row-between wrap">
              <div>
                <h3 class="card-title">今日不 @ 调度与队列观测</h3>
                <div class="text-xs text-muted">来自 runtime.db:event_counters（按本机日期统计）</div>
              </div>
            </div>
            <div class="kv-list">
              <div class="kv"><span>潜水定时检查次数</span><strong class="tabular">${obs.ambientChecks.toLocaleString()}</strong></div>
              <div class="kv"><span>续聊派发次数</span><strong class="tabular">${obs.followupDispatches.toLocaleString()}</strong></div>
              <div class="kv"><span>不 @ 回合实际回复</span><strong class="tabular">${obs.nonMentionReplies.toLocaleString()}</strong></div>
              <div class="kv"><span>每日上限跳过次数</span><strong class="tabular ${obs.dailyLimitSkips > 0 ? 'text-amber' : ''}">${obs.dailyLimitSkips.toLocaleString()}</strong></div>
              <div class="kv"><span>排队丢弃（queue_drop）</span><strong class="tabular ${obs.queueDrops > 0 ? 'text-danger' : ''}">${obs.queueDrops.toLocaleString()}</strong></div>
            </div>
            ${rawCounterEntries.length ? `
              <div class="row-sm wrap mt-4">
                ${rawCounterEntries.slice(0, 10).map(([k, v]) => `
                  <span class="badge badge-sm mono">${escapeHtml(k)}: ${escapeHtml(String(v))}</span>
                `).join('')}
              </div>
            ` : ''}
          </section>
        </div>
      </div>
    `;
  }

  function renderAgyHomeTab() {
    if (loadingRuntime && !runtimeData) {
      return '<div class="loading-skeleton" style="height:300px;border-radius:12px;"></div>';
    }
    const ah = runtimeData?.agy_home || {};
    const rows = Array.isArray(ah.restore_preview) ? ah.restore_preview : [];
    const dis = busyOp ? 'disabled' : '';

    return `
      <div class="stack-lg">
        ${!ah.valid && ah.configured ? `
          <div class="alert-banner alert-danger">
            <div class="row-sm">
              <span class="text-danger">${createIcon('alert', 16)}</span>
              <span>BOT_AGY_HOME 配置无效：${escapeHtml(ah.error || '')}</span>
            </div>
            <button type="button" class="btn btn-primary btn-sm" data-diag-nav="settings" data-diag-tab="architecture">去修改配置</button>
          </div>
        ` : ''}

        <section class="kpi-strip">
          <div class="kpi">
            <span class="kpi-label">独立目录状态</span>
            <span class="kpi-value" style="font-size:22px;color:${ah.enabled ? 'var(--success)' : 'var(--text-muted)'};">${ah.enabled ? '已启用隔离' : '未启用'}</span>
            <span class="kpi-sub mono truncate" title="${escapeHtml(ah.display_path || '~/.gemini')}">${escapeHtml(ah.enabled ? (ah.display_path || '') : '当前与宿主共用 ~/.gemini')}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">独立目录会话库</span>
            <span class="kpi-value">${escapeHtml(String(ah.bot_conv_count ?? 0))}</span>
            <span class="kpi-sub">宿主 ~/.gemini 共 ${escapeHtml(String(ah.default_conv_count ?? 0))} 个</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">settings.json</span>
            <span class="kpi-value" style="font-size:22px;">${ah.enabled ? (ah.settings_exists ? '已就绪' : '待初始化') : '--'}</span>
            <span class="kpi-sub">${ah.enabled ? '决定默认模型与偏好' : '启用后自动从宿主复制'}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">agy 版本固定</span>
            <span class="kpi-value" style="font-size:22px;color:${ah.agy_pinned ? 'var(--success)' : 'var(--text-secondary)'};">${ah.agy_pinned ? '已锁版' : '未锁版'}</span>
            <span class="kpi-sub mono truncate" title="${escapeHtml(ah.agy_bin_display || '')}">${escapeHtml(ah.agy_bin_display || '--')}</span>
          </div>
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">目录初始化与 agy 锁版（pin-agy）</h2>
              <p class="section-desc">隔离后机器人会话不再污染个人 ~/.gemini，也不继承宿主全局 MCP 与永久授权；锁版可防止 brew upgrade 误伤机器人。</p>
            </div>
            <div class="row-sm wrap">
              <button type="button" class="btn btn-secondary btn-sm" id="rt-ensure-home-btn" ${dis || !ah.enabled ? 'disabled' : ''}>
                ${createIcon('folder', 14)}${busyOp === 'ensure' ? '初始化中…' : '初始化 / 检查目录'}
              </button>
              <button type="button" class="btn btn-primary btn-sm" id="rt-pin-agy-btn" ${dis || !ah.enabled ? 'disabled' : ''}>
                ${createIcon('lock', 14)}${busyOp === 'pin' ? '正在复制固定…' : '固定当前 agy 版本 (pin-agy)'}
              </button>
            </div>
          </div>

          ${!ah.enabled ? `
            <div class="alert-banner">
              <div class="text-sm text-secondary">当前未配置 <code class="mono">BOT_AGY_HOME</code>。建议先在「行为配置 → 精简与隔离」将其设为 <code class="mono">~/.gemini-hajimi</code>，再回来初始化或锁版。</div>
              <button type="button" class="btn btn-secondary btn-sm" data-diag-nav="settings" data-diag-tab="architecture">去设置 BOT_AGY_HOME →</button>
            </div>
          ` : ''}

          ${pinResult ? `
            <div class="card card-body stack-sm">
              <div class="row-between wrap">
                <span class="font-semibold text-sm text-success">${createIcon('checkCircle', 15)} 固定版本执行完成</span>
                <span class="text-xs text-muted">出于安全策略，pin-agy 不会自动修改 bot.env 中的 AGY_BIN</span>
              </div>
              ${pinResult.suggested_env_line ? `
                <div class="cmd-box">
                  <code>${escapeHtml(pinResult.suggested_env_line)}</code>
                  <button type="button" class="btn btn-secondary btn-xs" id="rt-copy-pin-env">${createIcon('copy', 12)} 复制配置行</button>
                </div>
              ` : ''}
              <pre class="code-block" style="max-height:220px;">${escapeHtml(pinResult.output || '')}</pre>
            </div>
          ` : ''}

          ${ah.enabled && ah.pinned_launcher_exists && !ah.agy_pinned ? `
            <div class="alert-banner alert-info">
              <div class="text-sm">检测到独立目录中已存在锁版启动脚本 <code class="mono">${escapeHtml(ah.pinned_launcher_display)}</code>，但 <code class="mono">bot.env</code> 中的 <code class="mono">AGY_BIN</code> 尚未指向它。</div>
              <button type="button" class="btn btn-secondary btn-sm" id="rt-copy-launcher-line">${createIcon('copy', 13)} 复制 AGY_BIN 行</button>
            </div>
          ` : ''}
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">会话回迁预览（agy_home.py restore）</h2>
              <p class="section-desc">只读预览：若将来清空 BOT_AGY_HOME 回退到 ~/.gemini，以下机器人活跃会话会被无损搬回（回迁前需先停止机器人）。</p>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" id="rt-copy-restore-cmd">${createIcon('copy', 13)} 复制回迁命令</button>
          </div>
          <div class="cmd-box">
            <code>python3 agy_home.py restore --apply</code>
            <span class="text-xs text-muted">仅在停止机器人后于本地终端执行</span>
          </div>
          ${ah.restore_error ? `
            <div class="alert-banner text-sm text-muted">当前无法生成回迁预览：${escapeHtml(ah.restore_error)}</div>
          ` : rows.length ? `
            <div class="card table-wrap">
              <table class="data-table">
                <thead>
                  <tr><th>会话 UUID</th><th style="width:90px;">角色</th><th style="width:120px;">策略</th><th style="width:110px;text-align:right;">独立目录</th><th style="width:110px;text-align:right;">宿主目录</th></tr>
                </thead>
                <tbody>
                  ${rows.map((r) => {
                    const am = RESTORE_ACTION_META[r.action] || { label: r.action || '--', cls: 'badge-muted' };
                    return `
                      <tr>
                        <td class="mono text-xs">${escapeHtml(r.id || '')}</td>
                        <td><span class="badge badge-sm">${r.role === 'current' ? '当前' : '历史'}</span></td>
                        <td><span class="badge badge-sm ${am.cls}">${escapeHtml(am.label)}</span></td>
                        <td class="tabular text-xs" style="text-align:right;">${formatBytes(r.home_bytes)}</td>
                        <td class="tabular text-xs text-muted" style="text-align:right;">${r.default_bytes != null ? formatBytes(r.default_bytes) : '不存在'}</td>
                      </tr>
                    `;
                  }).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="card"><div class="empty-state" style="padding:28px;"><div class="text-sm text-muted">独立目录中暂无待回迁的引用会话</div></div></div>'}
        </section>
      </div>
    `;
  }

  function renderWorkerJobsTab() {
    if (loadingJobs && !jobsData) {
      return '<div class="loading-skeleton" style="height:300px;border-radius:12px;"></div>';
    }
    if (jobsErr && !jobsData) {
      return `
        <div class="card"><div class="empty-state">
          <div class="empty-state-icon">${createIcon('alert', 20)}</div>
          <div class="empty-state-title">拉取后台任务队列失败</div>
          <div class="text-sm text-muted">${escapeHtml(jobsErr)}</div>
          <button type="button" class="btn btn-primary btn-sm mt-8" id="rt-jobs-refresh-btn">重试</button>
        </div></div>
      `;
    }
    const sum = jobsData?.summary || {};
    const jobs = Array.isArray(jobsData?.jobs) ? jobsData.jobs : [];
    const src = String(jobsData?.source || 'runtime-db');
    const pending = Number(sum.pending || 0);
    const running = Number(sum.running || 0);
    const done = Number(sum.done || 0);
    const failed = Number(sum.failed || 0);

    const summarizeJobDetail = (job) => {
      const res = job?.result && typeof job.result === 'object' ? job.result : null;
      const payload = job?.payload && typeof job.payload === 'object' ? job.payload : null;
      const parts = [];
      if (payload?.chat_key) parts.push(`会话 ${payload.chat_key}`);
      if (payload?.source) parts.push(`触发 ${payload.source}`);
      if (res?.error) parts.push(`错误: ${res.error}`);
      else if (res?.reason) parts.push(`结果: ${res.reason}`);
      else if (res?.consolidated === true) parts.push('已提炼记忆');
      else if (job?.dedup_key) parts.push(job.dedup_key);
      return parts.join(' · ') || '--';
    };

    return `
      <div class="stack-lg">
        <section class="kpi-strip">
          <div class="kpi">
            <span class="kpi-label">待处理</span>
            <span class="kpi-value ${pending > 0 ? 'text-accent' : ''}">${pending.toLocaleString()}</span>
            <span class="kpi-sub">排队等待 hakimi-worker 领取</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">执行中</span>
            <span class="kpi-value ${running > 0 ? 'text-accent' : ''}">${running.toLocaleString()}</span>
            <span class="kpi-sub">fast / slow 双通道并发</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">已完成</span>
            <span class="kpi-value text-success">${done.toLocaleString()}</span>
            <span class="kpi-sub">来源：${escapeHtml(src)}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">失败 / DLQ</span>
            <span class="kpi-value ${failed > 0 ? 'text-danger' : ''}">${failed.toLocaleString()}</span>
            <span class="kpi-sub">超过重试上限的死信任务</span>
          </div>
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">hakimi-worker 后台任务记录</h2>
              <p class="section-desc">展示记忆提炼、换会话摘要、Sleep 夜间维护与表情包标注等异步任务状态（来自 runtime.db:worker_jobs）。</p>
            </div>
            <div class="row-sm wrap">
              <div class="filter-pills">
                ${JOB_STATUS_FILTERS.map((f) => `
                  <button type="button" class="pill-btn ${jobStatusFilter === f.val ? 'active' : ''}" data-job-status="${escapeHtml(f.val)}">${escapeHtml(f.label)}</button>
                `).join('')}
              </div>
              <button type="button" class="btn btn-secondary btn-sm" id="rt-jobs-refresh-btn" ${loadingJobs ? 'disabled' : ''}>
                <span class="${loadingJobs ? 'spin' : ''}">${createIcon('refresh', 13)}</span>刷新
              </button>
            </div>
          </div>

          ${jobs.length ? `
            <div class="card table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th style="width:72px;">ID</th>
                    <th style="width:160px;">任务类型</th>
                    <th style="width:92px;">状态</th>
                    <th>详情 / 摘要</th>
                    <th style="width:76px;text-align:right;">重试</th>
                    <th style="width:130px;text-align:right;">完成 / 创建时间</th>
                  </tr>
                </thead>
                <tbody>
                  ${jobs.map((j) => {
                    const meta = JOB_STATUS_META[j.status] || { label: String(j.status || '--'), cls: 'badge-muted' };
                    const ts = j.finished_at || j.started_at || j.created_at;
                    const detail = summarizeJobDetail(j);
                    return `
                      <tr>
                        <td class="mono text-xs text-muted">#${escapeHtml(String(j.id ?? ''))}</td>
                        <td class="mono text-xs font-semibold">${escapeHtml(String(j.job_type || '--'))}</td>
                        <td><span class="badge badge-sm ${meta.cls}">${escapeHtml(meta.label)}</span></td>
                        <td class="text-sm text-secondary" style="max-width:360px;">
                          <div class="truncate" title="${escapeHtml(detail)}">${escapeHtml(detail)}</div>
                        </td>
                        <td class="tabular text-xs text-muted" style="text-align:right;">${escapeHtml(String(j.attempts ?? 0))}/${escapeHtml(String(j.max_attempts ?? 3))}</td>
                        <td class="text-xs text-muted" style="text-align:right;">${ts ? escapeHtml(formatTime(ts)) : '--'}</td>
                      </tr>
                    `;
                  }).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="card"><div class="empty-state" style="padding:36px 12px;"><div class="text-sm text-muted">当前筛选条件下暂无后台任务记录</div></div></div>'}
        </section>
      </div>
    `;
  }

  function renderBody() {
    const body = container.querySelector('#rt-body');
    if (!body) return;
    if (activeTab === 'doctor') body.innerHTML = renderDoctorTab();
    else if (activeTab === 'sessions_runtime') body.innerHTML = renderSessionsRuntimeTab();
    else if (activeTab === 'worker_jobs') body.innerHTML = renderWorkerJobsTab();
    else body.innerHTML = renderAgyHomeTab();
    bindBodyEvents();
  }

  function bindBodyEvents() {
    const body = container.querySelector('#rt-body');
    if (!body) return;

    body.querySelector('#rt-retry-btn')?.addEventListener('click', () => loadAll({ forceDoctor: true }));
    body.querySelector('#rt-refresh-runtime-btn')?.addEventListener('click', () => loadRuntimeOnly());

    body.querySelectorAll('[data-diag-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const route = btn.dataset.diagNav;
        const tab = btn.dataset.diagTab;
        if (route === 'runtime' && tab && validTabs.has(tab)) {
          activeTab = tab;
          renderTopBar();
          renderHeaderActions();
          renderBody();
        } else if (route) {
          ctx.navigate(route, tab ? { tab } : {});
        }
      });
    });

    body.querySelectorAll('[data-jump-session]').forEach((btn) => {
      btn.addEventListener('click', () => {
        ctx.navigate('sessions', { sessionKey: btn.dataset.jumpSession });
      });
    });

    body.querySelector('#rt-ensure-home-btn')?.addEventListener('click', async () => {
      if (busyOp) return;
      busyOp = 'ensure';
      renderHeaderActions();
      renderBody();
      try {
        const res = await apiPost('/api/runtime/agy-home/ensure', {});
        if (destroyed) return;
        showToast(res?.message || '独立目录已就绪', 'success');
        await loadAll({ forceDoctor: true });
        ctx.refreshGlobalStatus?.({ silent: true, force: true });
      } catch (err) {
        if (!destroyed) showToast(`初始化失败：${err.message}`, 'error');
      } finally {
        busyOp = '';
        if (!destroyed) {
          renderHeaderActions();
          renderBody();
        }
      }
    });

    body.querySelector('#rt-pin-agy-btn')?.addEventListener('click', async () => {
      if (busyOp) return;
      const ok = await confirmModal({
        title: '固定当前 agy 版本到独立目录？',
        message: '将把当前可执行的 agy 二进制（约 200+ MB）复制到 BOT_AGY_HOME/bin/ 并生成禁用自动更新的启动脚本。不会自动修改 bot.env。',
        confirmText: '开始固定',
      });
      if (!ok || destroyed) return;
      busyOp = 'pin';
      renderHeaderActions();
      renderBody();
      try {
        const res = await apiPost('/api/runtime/agy-home/pin-agy', {});
        if (destroyed) return;
        pinResult = res;
        showToast(res?.message || '固定版本成功', 'success');
        await loadAll({ forceDoctor: true });
        ctx.refreshGlobalStatus?.({ silent: true, force: true });
      } catch (err) {
        if (!destroyed) showToast(`固定版本失败：${err.message}`, 'error');
      } finally {
        busyOp = '';
        if (!destroyed) {
          renderHeaderActions();
          renderBody();
        }
      }
    });

    body.querySelector('#rt-copy-pin-env')?.addEventListener('click', () => {
      if (pinResult?.suggested_env_line) copyText(pinResult.suggested_env_line, '已复制 AGY_BIN 配置行');
    });

    body.querySelector('#rt-copy-launcher-line')?.addEventListener('click', () => {
      const p = runtimeData?.agy_home?.pinned_launcher_display;
      if (p) copyText(`AGY_BIN=${p}`, '已复制 AGY_BIN 配置行');
    });

    body.querySelector('#rt-copy-restore-cmd')?.addEventListener('click', () => {
      copyText('python3 agy_home.py restore --apply', '已复制回迁命令');
    });

    body.querySelectorAll('[data-job-status]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const next = btn.dataset.jobStatus || '';
        if (next === jobStatusFilter) return;
        jobStatusFilter = next;
        await loadJobsOnly();
      });
    });

    body.querySelector('#rt-jobs-refresh-btn')?.addEventListener('click', () => loadJobsOnly());
  }

  async function loadJobsOnly() {
    const seq = ++loadSeq;
    loadingJobs = true;
    jobsErr = '';
    if (activeTab === 'worker_jobs') renderBody();
    try {
      const qs = new URLSearchParams({ limit: '100' });
      if (jobStatusFilter) qs.set('status', jobStatusFilter);
      const res = await apiGet(`/api/core/jobs?${qs.toString()}`);
      if (destroyed || seq !== loadSeq) return;
      jobsData = res;
    } catch (err) {
      if (destroyed || seq !== loadSeq) return;
      jobsErr = err.message;
      showToast(`刷新后台任务队列失败：${err.message}`, 'error');
    } finally {
      if (!destroyed && seq === loadSeq) {
        loadingJobs = false;
        renderTopBar();
        renderBody();
      }
    }
  }

  async function loadRuntimeOnly() {
    const seq = ++loadSeq;
    loadingRuntime = true;
    runtimeErr = '';
    try {
      const rt = await apiGet('/api/runtime/status');
      if (destroyed || seq !== loadSeq) return;
      runtimeData = rt;
    } catch (err) {
      if (destroyed || seq !== loadSeq) return;
      runtimeErr = err.message;
      showToast(`刷新运行状态失败：${err.message}`, 'error');
    } finally {
      if (!destroyed && seq === loadSeq) {
        loadingRuntime = false;
        renderTopBar();
        renderBody();
      }
    }
  }

  async function loadAll({ forceDoctor = false } = {}) {
    const seq = ++loadSeq;
    loadingDoctor = true;
    loadingRuntime = true;
    loadingJobs = true;
    doctorErr = '';
    runtimeErr = '';
    jobsErr = '';
    renderHeaderActions();
    try {
      const jobQs = new URLSearchParams({ limit: '100' });
      if (jobStatusFilter) jobQs.set('status', jobStatusFilter);
      const [docRes, rtRes, jobsRes] = await Promise.allSettled([
        apiGet(forceDoctor ? '/api/runtime/doctor?refresh=1' : '/api/runtime/doctor'),
        apiGet('/api/runtime/status'),
        apiGet(`/api/core/jobs?${jobQs.toString()}`),
      ]);
      if (destroyed || seq !== loadSeq) return;
      if (docRes.status === 'fulfilled') doctorData = docRes.value;
      else doctorErr = docRes.reason?.message || '体检请求失败';
      if (rtRes.status === 'fulfilled') runtimeData = rtRes.value;
      else runtimeErr = rtRes.reason?.message || '运行架构请求失败';
      if (jobsRes.status === 'fulfilled') jobsData = jobsRes.value;
      else jobsErr = jobsRes.reason?.message || '后台任务请求失败';
    } finally {
      if (!destroyed && seq === loadSeq) {
        loadingDoctor = false;
        loadingRuntime = false;
        loadingJobs = false;
        renderTopBar();
        renderHeaderActions();
        renderBody();
      }
    }
  }

  renderTopBar();
  renderHeaderActions();
  await loadAll();

  return {
    cleanup() {
      destroyed = true;
    },
    async refresh() {
      await loadAll({ forceDoctor: true });
    },
  };
}
