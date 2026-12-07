import {
  apiGet,
  apiPost,
  confirmModal,
  copyText,
  createIcon,
  escapeHtml,
  formatBytes,
  formatRelativeTime,
  formatTime,
  showToast,
} from '../api.js';

const TABS = [
  { id: 'doctor', label: '环境体检' },
  { id: 'worker_jobs', label: '后台任务队列' },
  { id: 'agy_home', label: '独立目录与锁版' },
  { id: 'lean_agent', label: '精简 Agent 与映射' },
  { id: 'silence_judge', label: '沉默判官观测' },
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

const JUDGE_WINDOWS = [
  { val: '1', label: '24 小时' },
  { val: '7', label: '近 7 天' },
  { val: '30', label: '近 30 天' },
  { val: '0', label: '全部' },
];

const PROMPT_MODE_LABELS = {
  v4: 'v4 · 技能卡与洗白',
  v2: 'v2 · 宪法省流',
  lean: 'lean · 增量规则',
  full: 'full · 每轮全量',
};

const JUDGE_MODE_META = {
  off: { label: '已关闭 (off)', cls: 'badge-muted' },
  shadow: { label: '影子观测 (shadow)', cls: 'badge-info' },
  active: { label: '正式启用 (active)', cls: 'badge-success' },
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

export async function mount(container, ctx) {
  const validTabs = new Set(TABS.map((t) => t.id));
  let activeTab = validTabs.has(ctx.params?.tab) ? ctx.params.tab : 'doctor';
  let judgeWindow = '7';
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
        ${createIcon('sliders', 15)}调整架构参数
      </button>
      <button type="button" class="btn btn-secondary" id="rt-rerun-doctor" ${dis}>
        <span class="${loadingDoctor ? 'spin' : ''}">${createIcon('refresh', 14)}</span>重新体检
      </button>
    `);
    el?.querySelector('#rt-goto-settings')?.addEventListener('click', () => {
      const targetTab = activeTab === 'silence_judge' ? 'reasoning' : 'architecture';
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
    const aliasCnt = Number(runtimeData?.lean_agent?.alias_count || 0);
    const judgeTotal = Number(runtimeData?.silence_judge?.summary?.total || 0);
    const judgeBypassed = Number(runtimeData?.silence_judge?.summary?.active_bypassed || 0);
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
        <button type="button" class="page-tab ${activeTab === 'lean_agent' ? 'active' : ''}" data-rt-tab="lean_agent">
          精简 Agent 与映射
          ${aliasCnt > 0 ? `<span class="count">${aliasCnt}</span>` : ''}
        </button>
        <button type="button" class="page-tab ${activeTab === 'silence_judge' ? 'active' : ''}" data-rt-tab="silence_judge">
          沉默判官观测
          ${(judgeTotal + judgeBypassed) > 0 ? `<span class="count">${judgeTotal + judgeBypassed}</span>` : ''}
        </button>
      </div>
      <div class="metric-strip hide-xs" style="padding-bottom:12px;">
        <span class="metric-chip">Prompt <strong>${escapeHtml(runtimeData?.prompt_mode || '--')}</strong></span>
        <span class="metric-sep"></span>
        <span class="metric-chip">记忆通道 <strong>${escapeHtml(runtimeData?.memory_agy_transport || '--')}</strong></span>
        <span class="metric-sep"></span>
        <span class="metric-chip">精简 Agent <strong>${runtimeData?.lean_agent?.enabled ? '开启' : '关闭'}</strong></span>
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

  function renderLeanAgentTab() {
    if (loadingRuntime && !runtimeData) {
      return '<div class="loading-skeleton" style="height:300px;border-radius:12px;"></div>';
    }
    const la = runtimeData?.lean_agent || {};
    const aliases = Array.isArray(la.aliases) ? la.aliases : [];
    const onlyList = Array.isArray(la.only_list) ? la.only_list : [];
    const dis = busyOp ? 'disabled' : '';

    return `
      <div class="stack-lg">
        <section class="kpi-strip">
          <div class="kpi">
            <span class="kpi-label">精简 Agent（hajimi-chat）</span>
            <span class="kpi-value" style="font-size:22px;color:${la.enabled ? 'var(--success)' : 'var(--text-muted)'};">${la.enabled ? '已开启' : '未开启'}</span>
            <span class="kpi-sub">${la.enabled ? (onlyList.length ? `灰度 ${onlyList.length} 个会话` : '全量普通群聊/私聊生效') : '当前使用默认编码 Agent'}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">Prompt 模式</span>
            <span class="kpi-value" style="font-size:20px;">${escapeHtml(PROMPT_MODE_LABELS[runtimeData?.prompt_mode] || runtimeData?.prompt_mode || 'lean')}</span>
            <span class="kpi-sub">增量历史：${runtimeData?.history_delta_enabled ? '开启' : '关闭'}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">hajimi-chat.md</span>
            <span class="kpi-value" style="font-size:22px;">${la.file_exists ? (la.file_in_sync ? '已同步' : '需同步') : '缺失'}</span>
            <span class="kpi-sub">${la.file_exists ? `${Number(la.file_chars || 0).toLocaleString()} 字 · 约 ${Number(la.file_tokens || 0).toLocaleString()} tok` : '点击右侧同步生成'}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">换会话压缩映射</span>
            <span class="kpi-value">${escapeHtml(String(la.alias_count ?? aliases.length))}</span>
            <span class="kpi-sub">data/agy_session_alias.json</span>
          </div>
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">精简 Agent 与编译同步</h2>
              <p class="section-desc">开启精简 Agent 后，普通群聊仅加载人设正文与 search_web（省约 67% 固定前缀），/compact 由 hakimi-core 无感换会话摘要完成。</p>
            </div>
            <div class="row-sm wrap">
              <button type="button" class="btn btn-ghost btn-sm" data-diag-nav="persona" data-diag-tab="compiled">${createIcon('eye', 14)}查看编译产物</button>
              <button type="button" class="btn btn-secondary btn-sm" id="rt-sync-sandbox-btn" ${dis}>
                <span class="${busyOp === 'sync' ? 'spin' : ''}">${createIcon('repeat', 14)}</span>重新编译同步沙盒
              </button>
            </div>
          </div>
          ${onlyList.length ? `
            <div class="card card-body row wrap" style="gap:8px;">
              <span class="text-xs text-muted">当前灰度名单（BOT_LEAN_AGENT_ONLY）：</span>
              ${onlyList.map((id) => `<span class="badge badge-sm mono">${escapeHtml(id)}</span>`).join('')}
            </div>
          ` : ''}
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">持久化会话映射（agy_session_alias.json）</h2>
              <p class="section-desc">当触发 /compact 换会话压缩时，聊天会话 Key 会自动透明映射到新的底层 agy 会话，重启不丢失。</p>
            </div>
            <button type="button" class="link-btn" data-diag-nav="tokens" data-diag-tab="audit">查看请求构成审计 ${createIcon('arrowRight', 13)}</button>
          </div>
          ${aliases.length ? `
            <div class="card table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>所属会话</th>
                    <th style="width:110px;">Agent</th>
                    <th style="width:90px;text-align:right;">压缩次数</th>
                    <th>聊天会话 Key → 当前 agy 会话 ID</th>
                    <th style="width:120px;text-align:right;">更新时间</th>
                  </tr>
                </thead>
                <tbody>
                  ${aliases.map((a) => `
                    <tr>
                      <td>
                        ${a.session_key
                          ? `<button type="button" class="link-btn" style="color:var(--text);" data-jump-session="${escapeHtml(a.session_key)}">${a.is_group ? '<span class="badge badge-sm">群</span> ' : ''}${escapeHtml(a.display_name || a.session_key)}</button>`
                          : '<span class="text-muted text-xs">未关联活跃会话</span>'}
                      </td>
                      <td><span class="badge badge-sm ${a.agent === 'hajimi-chat' ? 'badge-success' : ''}">${escapeHtml(a.agent || 'default')}</span></td>
                      <td class="tabular" style="text-align:right;">${escapeHtml(String(a.rollover_count ?? 0))} 次</td>
                      <td class="mono text-xs text-secondary">
                        <span title="${escapeHtml(a.cc_sid)}">${escapeHtml(a.cc_sid.slice(0, 8))}…</span>
                        <span class="text-muted"> → </span>
                        <span title="${escapeHtml(a.current_sid)}">${escapeHtml(a.current_sid.slice(0, 8))}…</span>
                      </td>
                      <td class="text-xs text-muted" style="text-align:right;">${a.updated_iso ? escapeHtml(formatRelativeTime(a.updated_iso)) : '--'}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="card"><div class="empty-state" style="padding:36px 12px;"><div class="text-sm text-muted">暂无换会话压缩映射记录（触发 /compact 换会话后会自动记录在此）</div></div></div>'}
        </section>
      </div>
    `;
  }

  function renderSilenceJudgeTab() {
    if (loadingRuntime && !runtimeData) {
      return '<div class="loading-skeleton" style="height:300px;border-radius:12px;"></div>';
    }
    const sj = runtimeData?.silence_judge || {};
    const sum = sj.summary || {};
    const modeMeta = JUDGE_MODE_META[sj.mode] || JUDGE_MODE_META.off;
    const okCnt = Number(sum.ok_count || 0);
    const agreePct = Number(sum.agreement_rate || 0) * 100;
    const falseSilPct = Number(sum.false_silence_rate || 0) * 100;
    const activeBypassed = Number(sum.active_bypassed || 0);
    const byModeEntries = Object.entries(sum.by_mode || {}).sort((a, b) => Number(b[1]?.total || 0) - Number(a[1]?.total || 0));

    let readinessBanner = '';
    if (sj.mode === 'shadow' && okCnt >= 50) {
      const ready = agreePct >= 82 && falseSilPct <= 12;
      readinessBanner = `
        <div class="alert-banner ${ready ? 'alert-success' : 'alert-info'}">
          <div class="row-sm text-sm">
            <span>${createIcon(ready ? 'checkCircle' : 'info', 16)}</span>
            <span>
              ${ready
                ? `影子观测已累计 ${okCnt} 条有效样本，一致率 ${agreePct.toFixed(1)}% 且误静默率仅 ${falseSilPct.toFixed(1)}%，已满足切换至正式模式（active）的参考标准。`
                : `影子观测已累计 ${okCnt} 条有效样本（一致率 ${agreePct.toFixed(1)}%，误静默率 ${falseSilPct.toFixed(1)}%），建议继续观察或调优模型后再切换 active。`}
            </span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-diag-nav="settings" data-diag-tab="reasoning">切换模式 →</button>
        </div>
      `;
    }

    return `
      <div class="stack-lg">
        <div class="row-between wrap">
          <div class="row-sm wrap">
            <span class="badge ${modeMeta.cls}">${escapeHtml(modeMeta.label)}</span>
            <span class="text-sm text-secondary">判官模型：<strong class="mono">${escapeHtml(sj.model || '--')}</strong>${sj.model_override ? '（独立覆盖）' : '（沿用 MEMORY_MODEL）'}</span>
            <span class="text-xs text-muted">· 超时 ${escapeHtml(String(sj.timeout_secs ?? 12))}s · 日志 ${formatBytes(sj.log_bytes || 0)}</span>
          </div>
          <div class="tabs" role="tablist" aria-label="统计时间窗">
            ${JUDGE_WINDOWS.map((w) => `
              <button type="button" class="tab-btn ${judgeWindow === w.val ? 'active' : ''}" data-judge-win="${w.val}">${escapeHtml(w.label)}</button>
            `).join('')}
          </div>
        </div>

        ${readinessBanner}

        <section class="kpi-strip">
          <div class="kpi">
            <span class="kpi-label">影子对比样本</span>
            <span class="kpi-value">${Number(sum.total || 0).toLocaleString()}</span>
            <span class="kpi-sub">有效解析 ${okCnt.toLocaleString()} 条</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">与主模型一致率</span>
            <span class="kpi-value ${agreePct >= 82 ? 'text-success' : ''}">${okCnt > 0 ? agreePct.toFixed(1) : '--'}<span class="kpi-unit">${okCnt > 0 ? '%' : ''}</span></span>
            <span class="kpi-sub">一致 ${Number(sum.agreed || 0).toLocaleString()} / ${okCnt.toLocaleString()}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">误静默率（判官 NO / 主模型回复）</span>
            <span class="kpi-value ${falseSilPct > 15 ? 'text-amber' : ''}">${okCnt > 0 ? falseSilPct.toFixed(1) : '--'}<span class="kpi-unit">${okCnt > 0 ? '%' : ''}</span></span>
            <span class="kpi-sub">误静默 ${Number(sum.false_silence || 0)} · 误放行 ${Number(sum.false_speak || 0)}</span>
          </div>
          <div class="kpi">
            <span class="kpi-label">Active 旁路省流轮次</span>
            <span class="kpi-value text-accent">${activeBypassed.toLocaleString()}</span>
            <span class="kpi-sub">未触碰主会话直接静默/复读</span>
          </div>
        </section>

        <section class="section">
          <div class="section-head">
            <div>
              <h2 class="section-title">按触发场景细分</h2>
              <p class="section-desc">沉默判官仅作用于未点名的普通群聊（潜水 / 续聊 / 软呼 / 复读），点名、私聊和管理员消息始终直达主会话。</p>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" data-diag-nav="settings" data-diag-tab="reasoning">修改判官配置 ${createIcon('arrowRight', 13)}</button>
          </div>
          ${byModeEntries.length ? `
            <div class="card table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>场景</th>
                    <th style="text-align:right;">总样本</th>
                    <th style="text-align:right;">有效</th>
                    <th style="text-align:right;">一致</th>
                    <th style="text-align:right;">一致率</th>
                    <th style="text-align:right;">误静默</th>
                  </tr>
                </thead>
                <tbody>
                  ${byModeEntries.map(([modeName, b]) => {
                    const bOk = Number(b?.ok || 0);
                    const bRate = bOk > 0 ? (Number(b?.agreed || 0) / bOk) * 100 : 0;
                    return `
                      <tr>
                        <td class="font-semibold">${escapeHtml(modeName)}</td>
                        <td class="tabular" style="text-align:right;">${Number(b?.total || 0).toLocaleString()}</td>
                        <td class="tabular text-secondary" style="text-align:right;">${bOk.toLocaleString()}</td>
                        <td class="tabular" style="text-align:right;">${Number(b?.agreed || 0).toLocaleString()}</td>
                        <td class="tabular font-semibold ${bRate >= 82 ? 'text-success' : ''}" style="text-align:right;">${bOk > 0 ? `${bRate.toFixed(1)}%` : '--'}</td>
                        <td class="tabular ${Number(b?.false_silence || 0) > 0 ? 'text-amber' : 'text-muted'}" style="text-align:right;">${Number(b?.false_silence || 0)}</td>
                      </tr>
                    `;
                  }).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="card"><div class="empty-state" style="padding:36px 12px;"><div class="text-sm text-muted">当前时间窗内暂无沉默判官记录（可在「行为配置 → 模型与提示词」先开启 shadow 影子模式收集样本）</div></div></div>'}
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
              <p class="section-desc">展示记忆提炼、Sleep 夜间维护与表情包标注等异步任务状态（来自 runtime.db:worker_jobs）。</p>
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
    else if (activeTab === 'worker_jobs') body.innerHTML = renderWorkerJobsTab();
    else if (activeTab === 'agy_home') body.innerHTML = renderAgyHomeTab();
    else if (activeTab === 'lean_agent') body.innerHTML = renderLeanAgentTab();
    else body.innerHTML = renderSilenceJudgeTab();
    bindBodyEvents();
  }

  function bindBodyEvents() {
    const body = container.querySelector('#rt-body');
    if (!body) return;

    body.querySelector('#rt-retry-btn')?.addEventListener('click', () => loadAll({ forceDoctor: true }));

    body.querySelectorAll('[data-diag-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const route = btn.dataset.diagNav;
        const tab = btn.dataset.diagTab;
        if (route === 'runtime' && tab) {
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

    body.querySelector('#rt-sync-sandbox-btn')?.addEventListener('click', async () => {
      if (busyOp) return;
      busyOp = 'sync';
      renderHeaderActions();
      renderBody();
      try {
        const res = await apiPost('/api/control/sync-sandbox', {});
        if (destroyed) return;
        showToast(res?.message || '已同步沙盒与 hajimi-chat.md', 'success');
        await loadAll({ forceDoctor: true });
        ctx.refreshGlobalStatus?.({ silent: true, force: true });
      } catch (err) {
        if (!destroyed) showToast(`同步失败：${err.message}`, 'error');
      } finally {
        busyOp = '';
        if (!destroyed) {
          renderHeaderActions();
          renderBody();
        }
      }
    });

    body.querySelectorAll('[data-judge-win]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const next = btn.dataset.judgeWin;
        if (next === judgeWindow) return;
        judgeWindow = next;
        await loadRuntimeOnly();
      });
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
      const rt = await apiGet(`/api/runtime/status?days=${encodeURIComponent(judgeWindow)}`);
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
        apiGet(`/api/runtime/status?days=${encodeURIComponent(judgeWindow)}`),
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
