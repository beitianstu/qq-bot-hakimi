import {
  apiDelete,
  apiGet,
  apiPost,
  apiPut,
  confirmModal,
  createIcon,
  escapeHtml,
  formatBytes,
  formatRelativeTime,
  formatTime,
  formatTokens,
  showToast,
} from '../api.js';

const MAX_UPLOAD_BYTES = 12 * 1024 * 1024;
const BATCH_CHUNK_SIZE = 500;
const POLL_INTERVAL_MS = 3000;

const ALLOWED_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/gif',
  'image/webp',
  'image/bmp',
]);

const ALLOWED_IMAGE_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp']);

function validateUploadFile(file) {
  if (!file || typeof file.size !== 'number' || !Number.isFinite(file.size) || file.size <= 0) {
    return '文件为空，已跳过';
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    return '超过 12 MB 上限，已跳过';
  }
  const name = String(file.name || '').trim();
  const dotIdx = name.lastIndexOf('.');
  const ext = dotIdx >= 0 ? name.slice(dotIdx).toLowerCase() : '';
  const mime = String(file.type || '').trim().toLowerCase();

  if (mime && !ALLOWED_IMAGE_MIMES.has(mime)) {
    return '非支持的图片格式，仅支持 PNG/JPG/GIF/WebP/BMP';
  }
  if (ext && !ALLOWED_IMAGE_EXTS.has(ext)) {
    return '不支持的文件扩展名，仅支持 PNG/JPG/GIF/WebP/BMP';
  }
  if (!mime && !ext) {
    return '无法识别图片格式，仅支持 PNG/JPG/GIF/WebP/BMP';
  }
  return '';
}

const DEFAULT_STATUS_LABELS = {
  pending: '待标注',
  annotating: '标注中',
  ready: '已标注',
  failed: '标注失败',
};

const FILTER_DEFS = [
  { id: 'all', label: '全部' },
  { id: 'ready', label: '已标注' },
  { id: 'pending', label: '待标注' },
  { id: 'failed', label: '失败' },
  { id: 'disabled', label: '已停用' },
  { id: 'chat', label: '聊天收藏' },
  { id: 'webui', label: '手动导入' },
];

const SORT_DEFS = [
  { id: 'newest', label: '最新入库' },
  { id: 'most_used', label: '最常使用' },
  { id: 'id', label: '编号' },
];

function safeStickerImageUrl(url) {
  const s = String(url || '').trim();
  return s.startsWith('/api/stickers/') ? s : '';
}

function parseTagsText(raw) {
  const parts = String(raw || '')
    .split(/[,，、\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  const seen = new Set();
  for (const part of parts) {
    if (!seen.has(part)) {
      seen.add(part);
      out.push(part);
      if (out.length >= 6) break;
    }
  }
  return out;
}

function normalizeTagsArray(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    const s = String(item ?? '').trim();
    if (s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
      if (out.length >= 6) break;
    }
  }
  return out;
}

function makeEditableSnapshot(entry) {
  const tags = normalizeTagsArray(entry?.tags);
  return {
    name: String(entry?.name || ''),
    tags,
    tagsText: tags.join(', '),
    usage: String(entry?.usage || ''),
    text: String(entry?.text || ''),
    description: String(entry?.description || ''),
    enabled: Boolean(entry?.enabled),
    pinned: Boolean(entry?.pinned),
    unsafe: Boolean(entry?.unsafe),
  };
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('读取图片文件失败'));
    reader.readAsDataURL(file);
  });
}

function formatUnixRelative(ts, emptyText = '--') {
  const n = Number(ts || 0);
  if (!Number.isFinite(n) || n <= 0) return emptyText;
  return formatRelativeTime(n);
}

function formatUnixExact(ts) {
  const n = Number(ts || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  return formatTime(n);
}

function formatSourceChat(entry) {
  const src = entry?.source === 'chat' ? '聊天收藏' : '手动导入';
  const extras = [];
  if (entry?.source_chat) extras.push(String(entry.source_chat));
  if (entry?.source_user) extras.push(`来自 ${entry.source_user}`);
  if (entry?.original_name) extras.push(`原文件 ${entry.original_name}`);
  return extras.length ? `${src} · ${extras.join(' · ')}` : src;
}

function renderStatusBadge(status, labels, compact = false) {
  const st = String(status || 'pending');
  const label = (labels && labels[st]) || DEFAULT_STATUS_LABELS[st] || st;
  const smCls = compact ? ' badge-sm' : '';
  if (st === 'ready') {
    return `<span class="badge${smCls} badge-success">${escapeHtml(label)}</span>`;
  }
  if (st === 'failed') {
    return `<span class="badge${smCls} badge-danger">${escapeHtml(label)}</span>`;
  }
  return `<span class="badge${smCls} badge-info stk-status-working"><span class="stk-pulse-dot" aria-hidden="true"></span>${escapeHtml(label)}</span>`;
}

export async function mount(container, ctx) {
  let destroyed = false;
  let pollTimer = null;
  let pollInFlight = false;
  let loadSeq = 0;
  let dragDepth = 0;

  let items = [];
  let stats = {};
  let statusLabels = { ...DEFAULT_STATUS_LABELS };
  let pluginInfo = null;
  let permissionsInfo = null;
  let loadError = '';
  let initialLoaded = false;

  let searchQuery = '';
  let filterKey = 'all';
  let sortKey = 'newest';
  const selectedIds = new Set();

  let uploading = false;
  let uploadProgress = null; // { current, total }
  let annotatingAll = false;
  let batchBusy = false;
  let batchProgress = null; // { done, total }

  let activeDrawerId = null;
  let drawerOriginal = null;
  let drawerDraft = null;
  let drawerSaving = false;
  let drawerAnnotating = false;
  let drawerDeleting = false;

  // Static root shell: search input, sort select, file input and dropzone stay mounted
  container.innerHTML = `
    <div class="stack stk-view" id="stk-root">
      <input type="file" id="stk-file-input" accept="image/png,image/jpeg,image/gif,image/webp,image/bmp" multiple hidden />
      <div id="stk-banners" class="stack-sm"></div>
      <div id="stk-kpis"></div>

      <section class="stk-toolbar" id="stk-toolbar">
        <div class="stk-toolbar-top">
          <div class="search-box stk-search">
            <span class="search-icon">${createIcon('search', 14)}</span>
            <input type="text" id="stk-search-input" placeholder="搜索名称、标签、图中文字、描述或用途…" autocomplete="off" />
            <button type="button" class="search-clear" id="stk-search-clear" aria-label="清空搜索" hidden>${createIcon('x', 13)}</button>
          </div>
          <div class="row-sm wrap stk-toolbar-right">
            <select class="select select-sm stk-sort-select" id="stk-sort-select" aria-label="排序方式">
              ${SORT_DEFS.map((s) => `<option value="${s.id}" ${sortKey === s.id ? 'selected' : ''}>${escapeHtml(s.label)}</option>`).join('')}
            </select>
            <button type="button" class="btn btn-secondary btn-sm" id="stk-select-all-btn">全选当前</button>
          </div>
        </div>
        <div class="stk-toolbar-bottom">
          <div class="filter-pills" id="stk-filter-pills" role="group" aria-label="状态与来源筛选"></div>
          <span class="text-xs text-muted tabular" id="stk-result-count"></span>
        </div>
      </section>

      <div id="stk-batch-bar"></div>

      <div class="stk-dropzone" id="stk-dropzone">
        <div class="stk-drop-overlay" aria-hidden="true">
          <div class="stk-drop-overlay-inner">
            ${createIcon('image', 28)}
            <span>松开鼠标即可导入表情包（支持多选）</span>
          </div>
        </div>
        <div id="stk-grid-host">
          <div class="stk-grid">
            <div class="loading-skeleton" style="height:220px;"></div>
            <div class="loading-skeleton" style="height:220px;"></div>
            <div class="loading-skeleton" style="height:220px;"></div>
            <div class="loading-skeleton" style="height:220px;"></div>
          </div>
        </div>
      </div>
    </div>

    <div class="drawer-backdrop" id="stk-drawer-backdrop"></div>
    <aside class="drawer stk-drawer" id="stk-drawer" aria-label="表情包详情与编辑" aria-hidden="true"></aside>
  `;

  const fileInput = container.querySelector('#stk-file-input');
  const bannersEl = container.querySelector('#stk-banners');
  const kpisEl = container.querySelector('#stk-kpis');
  const searchInput = container.querySelector('#stk-search-input');
  const searchClearBtn = container.querySelector('#stk-search-clear');
  const sortSelect = container.querySelector('#stk-sort-select');
  const selectAllBtn = container.querySelector('#stk-select-all-btn');
  const filterPillsEl = container.querySelector('#stk-filter-pills');
  const resultCountEl = container.querySelector('#stk-result-count');
  const batchBarEl = container.querySelector('#stk-batch-bar');
  const dropzoneEl = container.querySelector('#stk-dropzone');
  const gridHostEl = container.querySelector('#stk-grid-host');
  const drawerBackdropEl = container.querySelector('#stk-drawer-backdrop');
  const drawerEl = container.querySelector('#stk-drawer');

  function findItemById(sid) {
    const target = Number(sid);
    return items.find((it) => Number(it.id) === target) || null;
  }

  function getFilteredItems() {
    const q = searchQuery.trim().toLowerCase();
    const filtered = items.filter((item) => {
      if (filterKey === 'ready' && item.status !== 'ready') return false;
      if (filterKey === 'pending' && item.status !== 'pending' && item.status !== 'annotating') return false;
      if (filterKey === 'failed' && item.status !== 'failed') return false;
      if (filterKey === 'disabled' && item.enabled) return false;
      if (filterKey === 'chat' && item.source !== 'chat') return false;
      if (filterKey === 'webui' && item.source !== 'webui') return false;
      if (q) {
        const tagsStr = Array.isArray(item.tags) ? item.tags.join(' ') : '';
        const hay = `#${item.id} ${item.id} ${item.name || ''} ${tagsStr} ${item.text || ''} ${item.description || ''} ${item.usage || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (sortKey === 'most_used') {
        const diffUse = Number(b.use_count || 0) - Number(a.use_count || 0);
        if (diffUse !== 0) return diffUse;
        const diffLast = Number(b.last_used_at || 0) - Number(a.last_used_at || 0);
        if (diffLast !== 0) return diffLast;
        return Number(b.id || 0) - Number(a.id || 0);
      }
      if (sortKey === 'id') {
        return Number(a.id || 0) - Number(b.id || 0);
      }
      // newest
      const diffCreated = Number(b.created_at || 0) - Number(a.created_at || 0);
      if (diffCreated !== 0) return diffCreated;
      return Number(b.id || 0) - Number(a.id || 0);
    });

    return filtered;
  }

  function computeFilterCounts() {
    const counts = {
      all: items.length,
      ready: 0,
      pending: 0,
      failed: 0,
      disabled: 0,
      chat: 0,
      webui: 0,
    };
    for (const item of items) {
      if (item.status === 'ready') counts.ready += 1;
      if (item.status === 'pending' || item.status === 'annotating') counts.pending += 1;
      if (item.status === 'failed') counts.failed += 1;
      if (!item.enabled) counts.disabled += 1;
      if (item.source === 'chat') counts.chat += 1;
      if (item.source === 'webui') counts.webui += 1;
    }
    return counts;
  }

  function needsPolling() {
    if (stats && stats.worker_running) return true;
    return items.some((it) => it.status === 'pending' || it.status === 'annotating');
  }

  function syncPolling() {
    if (destroyed) {
      if (pollTimer) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      return;
    }
    const shouldPoll = needsPolling();
    if (shouldPoll && !pollTimer) {
      pollTimer = window.setInterval(() => {
        if (!destroyed && !document.hidden && !pollInFlight && !uploading) {
          loadStickers({ silent: true });
        }
      }, POLL_INTERVAL_MS);
    } else if (!shouldPoll && pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function renderHeaderActions() {
    if (destroyed) return;
    const pendingOrFailed = Number(stats.pending || 0) + Number(stats.failed || 0);
    const uploadLabel = uploading && uploadProgress
      ? `导入中 ${uploadProgress.current}/${uploadProgress.total}`
      : '导入图片';
    const annotateLabel = annotatingAll
      ? '提交标注中…'
      : pendingOrFailed > 0
        ? `标注全部待标注 (${pendingOrFailed})`
        : '标注全部待标注';

    const el = ctx.setActions(`
      <button type="button" class="btn btn-secondary" id="stk-annotate-all-btn" ${annotatingAll || uploading || !items.length ? 'disabled' : ''}>
        <span class="${annotatingAll || stats.worker_running ? 'spin' : ''}">${createIcon('sparkles', 15)}</span>${escapeHtml(annotateLabel)}
      </button>
      <button type="button" class="btn btn-primary" id="stk-upload-btn" ${uploading ? 'disabled' : ''}>
        ${uploading ? `<span class="spin">${createIcon('refresh', 15)}</span>` : createIcon('plus', 15)}${escapeHtml(uploadLabel)}
      </button>
    `);

    el?.querySelector('#stk-upload-btn')?.addEventListener('click', () => {
      if (!uploading) fileInput?.click();
    });
    el?.querySelector('#stk-annotate-all-btn')?.addEventListener('click', () => {
      handleAnnotateAll();
    });
  }

  function renderBanners() {
    if (destroyed || !bannersEl) return;
    const blocks = [];

    if (pluginInfo) {
      if (pluginInfo.installed === false) {
        blocks.push(`
          <div class="alert-banner alert-warning">
            <div class="row-sm flex-1">
              <span class="text-amber">${createIcon('alert', 16)}</span>
              <span><strong>未检测到表情包库插件：</strong>当前仅可管理本地表情文件，聊天中无法发送或收藏表情包。</span>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-stk-nav="plugins">查看插件</button>
          </div>
        `);
      } else if (!pluginInfo.effective_enabled) {
        const missing = Array.isArray(pluginInfo.missing_requires) ? pluginInfo.missing_requires : [];
        const reason = !pluginInfo.enabled
          ? '「本地表情包库」插件当前已关闭，机器人当前不会发送/收藏表情包。'
          : missing.length
            ? `「本地表情包库」插件缺少已启用的前置依赖（${missing.join('、')}），机器人当前不会发送/收藏表情包。`
            : '「本地表情包库」插件当前未生效，机器人当前不会发送/收藏表情包。';
        blocks.push(`
          <div class="alert-banner alert-warning">
            <div class="row-sm flex-1">
              <span class="text-amber">${createIcon('alert', 16)}</span>
              <span>${escapeHtml(reason)}</span>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-stk-nav="plugins" data-stk-plugin="sticker_library">前往插件管理</button>
          </div>
        `);
      }
    }

    if (permissionsInfo && (!pluginInfo || pluginInfo.installed !== false)) {
      const sendOff = permissionsInfo.send_sticker_library === false;
      const collectOff = permissionsInfo.collect_sticker === false;
      if (sendOff || collectOff) {
        let permMsg = '';
        if (sendOff && collectOff) {
          permMsg = '「发送本地表情包库表情」与「收藏聊天中的表情包入库」权限已在全局关闭，请前往权限与沙盒按需开启。';
        } else if (sendOff) {
          permMsg = '「发送本地表情包库表情」权限已在全局关闭，机器人目前不会发送库内表情。';
        } else {
          permMsg = '「收藏聊天中的表情包入库」权限已在全局关闭，机器人目前不会自动收藏聊天中的表情包。';
        }
        blocks.push(`
          <div class="alert-banner alert-warning">
            <div class="row-sm flex-1">
              <span class="text-amber">${createIcon('shield', 16)}</span>
              <span>${escapeHtml(permMsg)}</span>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-stk-nav="permissions">权限与沙盒</button>
          </div>
        `);
      }
    }

    bannersEl.innerHTML = blocks.join('');
    bannersEl.style.display = blocks.length ? '' : 'none';
    bannersEl.querySelectorAll('[data-stk-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const route = btn.dataset.stkNav;
        const plug = btn.dataset.stkPlugin;
        if (route) {
          ctx.navigate(route, plug ? { plugin: plug } : {});
        }
      });
    });
  }

  function renderKpis() {
    if (destroyed || !kpisEl) return;
    const total = Number(stats.total ?? items.length);
    const ready = Number(stats.ready ?? 0);
    const pending = Number(stats.pending ?? 0);
    const annotating = Number(stats.annotating ?? 0);
    const inQueue = pending + annotating;
    const failed = Number(stats.failed ?? 0);
    const disabled = Number(stats.disabled ?? 0);
    const fromChat = Number(stats.from_chat ?? 0);
    const fromWebui = Number(stats.from_webui ?? 0);
    const tokensTotal = Number(stats.annotate_tokens_total ?? 0);
    const workerRunning = Boolean(stats.worker_running);

    kpisEl.innerHTML = `
      <section class="kpi-strip stk-kpi-strip" aria-label="表情包库统计">
        <div class="kpi clickable" data-stk-kpi-filter="all" title="查看全部表情包">
          <span class="kpi-label">表情总数</span>
          <span class="kpi-value">${total.toLocaleString()}</span>
          <span class="kpi-sub">手动导入 ${fromWebui}</span>
        </div>
        <div class="kpi clickable" data-stk-kpi-filter="ready" title="筛选已标注">
          <span class="kpi-label">已标注</span>
          <span class="kpi-value ${ready > 0 ? 'text-success' : ''}">${ready.toLocaleString()}</span>
          <span class="kpi-sub">${total > 0 ? `占比 ${Math.round((ready / total) * 100)}%` : '可随时发送'}</span>
        </div>
        <div class="kpi clickable" data-stk-kpi-filter="pending" title="筛选待标注/标注中">
          <span class="kpi-label">
            <span>待标注 / 标注中</span>
            ${workerRunning ? '<span class="stk-worker-pill"><span class="stk-pulse-dot" aria-hidden="true"></span>后台标注中…</span>' : ''}
          </span>
          <span class="kpi-value ${inQueue > 0 ? 'text-accent' : ''}">${inQueue.toLocaleString()}</span>
          <span class="kpi-sub">${annotating > 0 ? `进行中 ${annotating} · 排队 ${pending}` : pending > 0 ? '等待 AI 标注' : workerRunning ? '正在同步状态' : '队列空闲'}</span>
        </div>
        <div class="kpi clickable" data-stk-kpi-filter="failed" title="筛选标注失败">
          <span class="kpi-label">失败</span>
          <span class="kpi-value ${failed > 0 ? 'text-danger' : ''}">${failed.toLocaleString()}</span>
          <span class="kpi-sub">${failed > 0 ? '可一键重试' : '无异常'}</span>
        </div>
        <div class="kpi clickable" data-stk-kpi-filter="disabled" title="筛选已停用">
          <span class="kpi-label">已停用</span>
          <span class="kpi-value">${disabled.toLocaleString()}</span>
          <span class="kpi-sub">${Number(stats.unsafe || 0) > 0 ? `含不安全 ${Number(stats.unsafe)}` : '聊天中跳过'}</span>
        </div>
        <div class="kpi clickable" data-stk-kpi-filter="chat" title="筛选聊天收藏">
          <span class="kpi-label">聊天收藏</span>
          <span class="kpi-value">${fromChat.toLocaleString()}</span>
          <span class="kpi-sub">模型自动收入</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">累计标注 Token</span>
          <span class="kpi-value" title="${tokensTotal.toLocaleString()} tokens">${escapeHtml(formatTokens(tokensTotal))}</span>
          <span class="kpi-sub">视觉模型消耗</span>
        </div>
      </section>
    `;

    kpisEl.querySelectorAll('[data-stk-kpi-filter]').forEach((el) => {
      el.addEventListener('click', () => {
        const next = el.dataset.stkKpiFilter;
        if (next && next !== filterKey) {
          filterKey = next;
          renderFilterPills();
          renderGrid();
        }
      });
    });
  }

  function renderFilterPills() {
    if (destroyed || !filterPillsEl) return;
    const counts = computeFilterCounts();
    filterPillsEl.innerHTML = FILTER_DEFS.map((f) => {
      const cnt = counts[f.id] ?? 0;
      const active = filterKey === f.id ? ' active' : '';
      return `<button type="button" class="pill-btn${active}" data-stk-filter="${f.id}">${escapeHtml(f.label)} <span class="stk-pill-cnt">${cnt}</span></button>`;
    }).join('');

    filterPillsEl.querySelectorAll('[data-stk-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset.stkFilter;
        if (next && next !== filterKey) {
          filterKey = next;
          renderFilterPills();
          renderGrid();
          renderBatchBar();
        }
      });
    });
  }

  function renderBatchBar() {
    if (destroyed || !batchBarEl) return;
    const count = selectedIds.size;
    const filtered = getFilteredItems();
    const allFilteredSelected = filtered.length > 0 && filtered.every((it) => selectedIds.has(Number(it.id)));

    if (selectAllBtn) {
      selectAllBtn.disabled = filtered.length === 0;
      selectAllBtn.textContent = allFilteredSelected ? '取消全选' : '全选当前';
    }

    if (count === 0) {
      batchBarEl.innerHTML = '';
      batchBarEl.style.display = 'none';
      return;
    }

    batchBarEl.style.display = '';
    const batchStatusText = batchBusy && batchProgress
      ? `处理中 ${batchProgress.done}/${batchProgress.total}…`
      : `已选 ${count} 张`;
    batchBarEl.innerHTML = `
      <div class="stk-batch-bar">
        <div class="row-sm wrap">
          <span class="badge badge-accent">${escapeHtml(batchStatusText)}</span>
          <button type="button" class="btn btn-ghost btn-xs" id="stk-batch-clear" ${batchBusy ? 'disabled' : ''}>取消选择</button>
        </div>
        <div class="row-sm wrap">
          <button type="button" class="btn btn-secondary btn-xs" data-stk-batch="enable" ${batchBusy ? 'disabled' : ''}>${createIcon('check', 13)}启用</button>
          <button type="button" class="btn btn-secondary btn-xs" data-stk-batch="disable" ${batchBusy ? 'disabled' : ''}>${createIcon('eyeOff', 13)}停用</button>
          <button type="button" class="btn btn-secondary btn-xs" data-stk-batch="annotate" ${batchBusy ? 'disabled' : ''}>${createIcon('sparkles', 13)}重新标注</button>
          <button type="button" class="btn btn-danger btn-xs" data-stk-batch="delete" ${batchBusy ? 'disabled' : ''}>${createIcon('trash', 13)}删除</button>
        </div>
      </div>
    `;

    batchBarEl.querySelector('#stk-batch-clear')?.addEventListener('click', () => {
      selectedIds.clear();
      renderBatchBar();
      renderGrid();
    });
    batchBarEl.querySelectorAll('[data-stk-batch]').forEach((btn) => {
      btn.addEventListener('click', () => handleBatchAction(btn.dataset.stkBatch));
    });
  }

  function renderGrid() {
    if (destroyed || !gridHostEl) return;

    if (loadError && !initialLoaded) {
      gridHostEl.innerHTML = `
        <div class="card">
          <div class="empty-state">
            <div class="empty-state-icon">${createIcon('alert', 22)}</div>
            <div class="empty-state-title">加载表情包库失败</div>
            <div class="text-sm">${escapeHtml(loadError)}</div>
            <button type="button" class="btn btn-primary btn-sm mt-8" id="stk-retry-btn">${createIcon('refresh', 14)}重试</button>
          </div>
        </div>
      `;
      gridHostEl.querySelector('#stk-retry-btn')?.addEventListener('click', () => loadStickers());
      if (resultCountEl) resultCountEl.textContent = '';
      return;
    }

    const filtered = getFilteredItems();
    if (resultCountEl) {
      resultCountEl.textContent = items.length
        ? (filtered.length === items.length ? `共 ${items.length} 张` : `显示 ${filtered.length} / ${items.length} 张`)
        : '';
    }

    if (selectAllBtn) {
      const allSelected = filtered.length > 0 && filtered.every((it) => selectedIds.has(Number(it.id)));
      selectAllBtn.disabled = filtered.length === 0;
      selectAllBtn.textContent = allSelected ? '取消全选' : '全选当前';
    }

    if (items.length === 0) {
      gridHostEl.innerHTML = `
        <div class="card">
          <div class="empty-state">
            <div class="empty-state-icon">${createIcon('image', 22)}</div>
            <div class="empty-state-title">还没有表情包</div>
            <div class="text-sm" style="max-width:460px;">把表情包拖进来或点击导入；导入后会自动调用视觉模型标注；机器人在聊天中也会把看到的好玩表情收藏进来。</div>
            <button type="button" class="btn btn-primary btn-sm mt-8" id="stk-empty-upload-btn" ${uploading ? 'disabled' : ''}>${createIcon('plus', 14)}导入图片</button>
          </div>
        </div>
      `;
      gridHostEl.querySelector('#stk-empty-upload-btn')?.addEventListener('click', () => {
        if (!uploading) fileInput?.click();
      });
      return;
    }

    if (filtered.length === 0) {
      gridHostEl.innerHTML = `
        <div class="card">
          <div class="empty-state">
            <div class="empty-state-icon">${createIcon('search', 20)}</div>
            <div class="empty-state-title">没有符合条件的表情包</div>
            <div class="text-sm">可以换个搜索词，或切换筛选条件查看全部表情。</div>
            <button type="button" class="btn btn-secondary btn-sm mt-8" id="stk-reset-filters-btn">清除筛选</button>
          </div>
        </div>
      `;
      gridHostEl.querySelector('#stk-reset-filters-btn')?.addEventListener('click', () => {
        searchQuery = '';
        filterKey = 'all';
        if (searchInput) searchInput.value = '';
        if (searchClearBtn) searchClearBtn.hidden = true;
        renderFilterPills();
        renderGrid();
        renderBatchBar();
      });
      return;
    }

    gridHostEl.innerHTML = `
      <div class="stk-grid">
        ${filtered.map((item) => {
          const id = Number(item.id);
          const imgUrl = safeStickerImageUrl(item.image_url);
          const isSelected = selectedIds.has(id);
          const isActive = activeDrawerId !== null && Number(activeDrawerId) === id;
          const isDisabled = !item.enabled;
          const tags = normalizeTagsArray(item.tags);
          const visibleTags = tags.slice(0, 3);
          const extraTags = Math.max(0, tags.length - 3);
          const displayName = item.name ? String(item.name) : '未命名';
          const sourceText = item.source === 'chat' ? '聊天收藏' : '手动导入';
          const useCount = Number(item.use_count || 0);

          return `
            <article class="stk-card${isDisabled ? ' is-disabled' : ''}${isSelected ? ' is-selected' : ''}${isActive ? ' is-active' : ''}" data-stk-card="${id}" tabindex="0" role="button" aria-label="编辑表情包 #${id} ${escapeHtml(displayName)}">
              <div class="stk-thumb">
                ${imgUrl
                  ? `<img class="js-stk-img" loading="lazy" src="${escapeHtml(imgUrl)}" alt="${escapeHtml(displayName)}" />`
                  : `<span class="stk-img-fallback">${createIcon('image', 24)}</span>`}
                <span class="stk-img-fallback stk-img-error-fallback" hidden>${createIcon('image', 22)}</span>
                <label class="stk-check-wrap" data-stk-check-wrap title="选择此表情包">
                  <input type="checkbox" class="stk-check" data-stk-check="${id}" ${isSelected ? 'checked' : ''} aria-label="选择表情包 #${id}" />
                </label>
                <div class="stk-thumb-tr">
                  ${renderStatusBadge(item.status, statusLabels, true)}
                </div>
                <div class="stk-thumb-bl">
                  ${item.pinned ? '<span class="badge badge-sm badge-accent stk-pin-badge" title="已置顶：总是放进模型的候选目录">★ 置顶</span>' : ''}
                  ${item.unsafe ? '<span class="badge badge-sm badge-danger stk-unsafe-badge" title="不安全标记，不会在聊天中发送">不安全</span>' : ''}
                </div>
                ${item.animated ? '<span class="stk-anim-pill">动图</span>' : ''}
              </div>
              <div class="stk-card-body">
                <div class="stk-card-title-row">
                  <span class="stk-card-id mono">#${id}</span>
                  <span class="stk-card-name truncate" title="${escapeHtml(displayName)}">${escapeHtml(displayName)}</span>
                </div>
                <div class="stk-tags">
                  ${visibleTags.length
                    ? visibleTags.map((t) => `<span class="stk-tag truncate">${escapeHtml(t)}</span>`).join('') + (extraTags > 0 ? `<span class="stk-tag stk-tag-more">+${extraTags}</span>` : '')
                    : `<span class="stk-tag stk-tag-empty">${item.status === 'ready' ? '无标签' : '待生成标签'}</span>`}
                </div>
                <div class="stk-card-foot">
                  <span>${escapeHtml(sourceText)}</span>
                  <span class="tabular">用 ${useCount} 次</span>
                </div>
              </div>
            </article>
          `;
        }).join('')}
      </div>
    `;

    gridHostEl.querySelectorAll('[data-stk-check-wrap]').forEach((wrap) => {
      wrap.addEventListener('click', (e) => e.stopPropagation());
    });

    gridHostEl.querySelectorAll('[data-stk-check]').forEach((chk) => {
      chk.addEventListener('change', (e) => {
        e.stopPropagation();
        const sid = Number(chk.dataset.stkCheck);
        if (chk.checked) selectedIds.add(sid);
        else selectedIds.delete(sid);
        const card = chk.closest('.stk-card');
        if (card) card.classList.toggle('is-selected', chk.checked);
        renderBatchBar();
      });
    });

    gridHostEl.querySelectorAll('[data-stk-card]').forEach((card) => {
      const openThis = () => openDrawer(Number(card.dataset.stkCard));
      card.addEventListener('click', (e) => {
        if (e.target.closest('[data-stk-check-wrap]')) return;
        openThis();
      });
      card.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          if (e.target.closest('[data-stk-check-wrap]')) return;
          e.preventDefault();
          openThis();
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  // Drawer: detail & editing
  // -------------------------------------------------------------------------
  function getDrawerPatch() {
    if (!drawerOriginal || !drawerDraft) return {};
    const patch = {};
    if (drawerDraft.name !== drawerOriginal.name) patch.name = drawerDraft.name;
    if (drawerDraft.usage !== drawerOriginal.usage) patch.usage = drawerDraft.usage;
    if (drawerDraft.text !== drawerOriginal.text) patch.text = drawerDraft.text;
    if (drawerDraft.description !== drawerOriginal.description) patch.description = drawerDraft.description;
    if (drawerDraft.enabled !== drawerOriginal.enabled) patch.enabled = drawerDraft.enabled;
    if (drawerDraft.pinned !== drawerOriginal.pinned) patch.pinned = drawerDraft.pinned;
    if (drawerDraft.unsafe !== drawerOriginal.unsafe) patch.unsafe = drawerDraft.unsafe;

    const nextTags = parseTagsText(drawerDraft.tagsText);
    if (JSON.stringify(nextTags) !== JSON.stringify(drawerOriginal.tags)) {
      patch.tags = nextTags;
    }
    return patch;
  }

  function isDrawerDirty() {
    return Object.keys(getDrawerPatch()).length > 0;
  }

  function updateDrawerSaveState() {
    if (!drawerEl) return;
    const dirty = isDrawerDirty();
    const locked = drawerSaving || drawerDeleting;
    drawerEl.querySelectorAll('#stk-drawer-form input, #stk-drawer-form textarea, #stk-drawer-form select, #stk-drawer-form button').forEach((ctrl) => {
      ctrl.disabled = locked;
    });
    const saveBtn = drawerEl.querySelector('#stk-drawer-save');
    if (saveBtn) {
      saveBtn.disabled = !dirty || locked;
      saveBtn.innerHTML = drawerSaving
        ? `<span class="spin">${createIcon('refresh', 14)}</span>保存中…`
        : `${createIcon('save', 14)}保存`;
    }
    const delBtn = drawerEl.querySelector('#stk-drawer-delete');
    if (delBtn) delBtn.disabled = locked;
    const annBtn = drawerEl.querySelector('#stk-drawer-annotate');
    if (annBtn) annBtn.disabled = drawerAnnotating || locked;
    const cancelBtn = drawerEl.querySelector('#stk-drawer-cancel');
    if (cancelBtn) cancelBtn.disabled = locked;
    const closeBtn = drawerEl.querySelector('#stk-drawer-close');
    if (closeBtn) closeBtn.disabled = locked;
    const dirtyBadge = drawerEl.querySelector('#stk-drawer-dirty-badge');
    if (dirtyBadge) dirtyBadge.hidden = !dirty;
  }

  function renderDrawerReadonlyHtml(entry) {
    const dimText = entry.width && entry.height ? `${entry.width} × ${entry.height}` : '--';
    const extText = String(entry.ext || entry.mime || '--').replace(/^image\//i, '').toUpperCase();
    const animText = entry.animated
      ? `动图${Number(entry.frames || 0) > 1 ? `（${Number(entry.frames)} 帧）` : ''}`
      : '静态图';
    const createdRel = formatUnixRelative(entry.created_at, '--');
    const createdExact = formatUnixExact(entry.created_at);
    const annotatedRel = formatUnixRelative(entry.annotated_at, '未标注');
    const annotatedExact = formatUnixExact(entry.annotated_at);
    const lastUsedRel = formatUnixRelative(entry.last_used_at, '从未使用');
    const lastUsedExact = formatUnixExact(entry.last_used_at);
    const annTokens = Number(entry.annotate_tokens || 0);
    const canPullFresh =
      !isDrawerDirty() &&
      drawerOriginal &&
      (String(entry.name || '') !== drawerOriginal.name ||
        String(entry.description || '') !== drawerOriginal.description ||
        String(entry.usage || '') !== drawerOriginal.usage ||
        String(entry.text || '') !== drawerOriginal.text ||
        Boolean(entry.enabled) !== Boolean(drawerOriginal.enabled) ||
        Boolean(entry.pinned) !== Boolean(drawerOriginal.pinned) ||
        Boolean(entry.unsafe) !== Boolean(drawerOriginal.unsafe) ||
        JSON.stringify(normalizeTagsArray(entry.tags)) !== JSON.stringify(drawerOriginal.tags));

    return `
      ${entry.annotate_error ? `
        <div class="alert-banner alert-danger" style="padding:10px 12px;">
          <div class="row-sm flex-1" style="align-items:flex-start;">
            <span class="text-danger" style="margin-top:1px;">${createIcon('alert', 15)}</span>
            <span class="text-sm"><strong>标注失败：</strong>${escapeHtml(entry.annotate_error)}</span>
          </div>
        </div>
      ` : ''}
      ${canPullFresh ? `
        <div class="alert-banner alert-info" style="padding:9px 12px;">
          <span class="text-sm">后台已完成最新标注</span>
          <button type="button" class="btn btn-secondary btn-xs" id="stk-drawer-reload-fresh">载入最新内容</button>
        </div>
      ` : ''}
      <div class="kv-list stk-meta-kv">
        <div class="kv"><span>编号</span><strong class="mono">#${Number(entry.id)}</strong></div>
        <div class="kv"><span>状态</span><span>${renderStatusBadge(entry.status, statusLabels, true)}</span></div>
        <div class="kv"><span>尺寸</span><strong class="mono">${escapeHtml(dimText)}</strong></div>
        <div class="kv"><span>格式 / 动图</span><strong>${escapeHtml(extText)} · ${escapeHtml(animText)}</strong></div>
        <div class="kv"><span>文件大小</span><strong>${escapeHtml(formatBytes(entry.size))}</strong></div>
        <div class="kv"><span>来源</span><strong title="${escapeHtml(formatSourceChat(entry))}">${escapeHtml(formatSourceChat(entry))}</strong></div>
        <div class="kv"><span>入库时间</span><strong title="${escapeHtml(createdExact)}">${escapeHtml(createdRel)}</strong></div>
        <div class="kv"><span>标注时间</span><strong title="${escapeHtml(annotatedExact)}">${escapeHtml(annotatedRel)}</strong></div>
        <div class="kv"><span>使用次数</span><strong>${Number(entry.use_count || 0)} 次</strong></div>
        <div class="kv"><span>最后使用</span><strong title="${escapeHtml(lastUsedExact)}">${escapeHtml(lastUsedRel)}</strong></div>
        <div class="kv"><span>标注消耗</span><strong title="${annTokens.toLocaleString()} tokens">${escapeHtml(formatTokens(annTokens))} tokens</strong></div>
        ${entry.hint ? `<div class="kv"><span>收藏备注</span><strong title="${escapeHtml(entry.hint)}">${escapeHtml(entry.hint)}</strong></div>` : ''}
      </div>
    `;
  }

  function updateDrawerReadonlyOnly() {
    if (destroyed || activeDrawerId === null || !drawerEl) return;
    const entry = findItemById(activeDrawerId);
    if (!entry) return;
    const slot = drawerEl.querySelector('#stk-drawer-readonly');
    if (slot) {
      slot.innerHTML = renderDrawerReadonlyHtml(entry);
      slot.querySelector('#stk-drawer-reload-fresh')?.addEventListener('click', () => {
        const latest = findItemById(activeDrawerId);
        if (!latest) return;
        drawerOriginal = makeEditableSnapshot(latest);
        drawerDraft = makeEditableSnapshot(latest);
        renderDrawerFull();
      });
    }
    const statusSlot = drawerEl.querySelector('#stk-drawer-head-status');
    if (statusSlot) {
      statusSlot.innerHTML = `
        ${renderStatusBadge(entry.status, statusLabels, true)}
        ${entry.manual ? '<span class="badge badge-sm badge-muted">手动标注</span>' : ''}
      `;
    }
  }

  function renderDrawerFull() {
    if (destroyed || !drawerEl || !drawerBackdropEl) return;
    const open = activeDrawerId !== null;
    drawerEl.classList.toggle('open', open);
    drawerBackdropEl.classList.toggle('open', open);
    drawerEl.setAttribute('aria-hidden', open ? 'false' : 'true');

    if (!open) {
      drawerEl.innerHTML = '';
      return;
    }

    const entry = findItemById(activeDrawerId);
    if (!entry) {
      activeDrawerId = null;
      drawerOriginal = null;
      drawerDraft = null;
      drawerEl.classList.remove('open');
      drawerBackdropEl.classList.remove('open');
      drawerEl.setAttribute('aria-hidden', 'true');
      drawerEl.innerHTML = '';
      return;
    }

    const imgUrl = safeStickerImageUrl(entry.image_url);
    const d = drawerDraft || makeEditableSnapshot(entry);
    const titleName = d.name || entry.name || '未命名';
    const locked = drawerSaving || drawerDeleting;
    const lockAttr = locked ? ' disabled' : '';

    drawerEl.innerHTML = `
      <div class="drawer-head">
        <div style="min-width:0;flex:1;">
          <div class="row-sm wrap">
            <h2 class="drawer-title truncate">#${Number(entry.id)} ${escapeHtml(titleName)}</h2>
            <span class="badge badge-sm badge-amber" id="stk-drawer-dirty-badge" ${isDrawerDirty() ? '' : 'hidden'}>未保存</span>
          </div>
          <div class="drawer-sub row-sm wrap" style="margin-top:6px;" id="stk-drawer-head-status">
            ${renderStatusBadge(entry.status, statusLabels, true)}
            ${entry.manual ? '<span class="badge badge-sm badge-muted">手动标注</span>' : ''}
          </div>
        </div>
        <button type="button" class="btn btn-ghost btn-icon" id="stk-drawer-close" title="关闭" aria-label="关闭"${lockAttr}>${createIcon('x', 18)}</button>
      </div>

      <div class="drawer-body">
        <div class="stk-preview-box">
          ${imgUrl
            ? `<img class="js-stk-img" src="${escapeHtml(imgUrl)}" alt="${escapeHtml(titleName)}" />`
            : `<span class="stk-img-fallback">${createIcon('image', 32)}</span>`}
          <span class="stk-img-fallback stk-img-error-fallback" hidden>${createIcon('image', 32)}</span>
        </div>

        <div id="stk-drawer-readonly" class="stack-sm">
          ${renderDrawerReadonlyHtml(entry)}
        </div>

        <div class="divider" style="margin:0;"></div>

        <form id="stk-drawer-form" class="stk-form" autocomplete="off">
          <div class="field">
            <label class="field-label" for="stk-f-name">名称 <span class="text-xs text-muted">（最多 12 字）</span></label>
            <input type="text" class="input" id="stk-f-name" maxlength="12" value="${escapeHtml(d.name)}" placeholder="简短好记的表情名"${lockAttr} />
          </div>

          <div class="field">
            <label class="field-label" for="stk-f-tags">标签 <span class="text-xs text-muted">（逗号分隔，最多 6 个）</span></label>
            <input type="text" class="input" id="stk-f-tags" value="${escapeHtml(d.tagsText)}" placeholder="例如：无语, 摸鱼, 猫猫"${lockAttr} />
          </div>

          <div class="field">
            <label class="field-label" for="stk-f-usage">适用场景 <span class="text-xs text-muted">（最多 40 字）</span></label>
            <input type="text" class="input" id="stk-f-usage" maxlength="40" value="${escapeHtml(d.usage)}" placeholder="例如：别人说离谱的话时用来吐槽"${lockAttr} />
          </div>

          <div class="field">
            <label class="field-label" for="stk-f-text">图中文字 <span class="text-xs text-muted">（最多 40 字）</span></label>
            <input type="text" class="input" id="stk-f-text" maxlength="40" value="${escapeHtml(d.text)}" placeholder="图片里出现的文字内容，没有可留空"${lockAttr} />
          </div>

          <div class="field">
            <label class="field-label" for="stk-f-desc">画面描述 <span class="text-xs text-muted">（最多 80 字）</span></label>
            <textarea class="textarea" id="stk-f-desc" rows="3" maxlength="80" placeholder="简短描述表情画面与情绪"${lockAttr}>${escapeHtml(d.description)}</textarea>
          </div>

          <div class="stk-switch-list">
            <label class="stk-switch-row">
              <div class="stk-switch-info">
                <div class="stk-switch-title">启用此表情包</div>
                <div class="stk-switch-desc">关闭后不会放进模型候选目录，也不会在聊天中发送</div>
              </div>
              <span class="switch switch-sm">
                <input type="checkbox" id="stk-f-enabled" ${d.enabled ? 'checked' : ''}${lockAttr} />
                <span class="switch-track"></span>
              </span>
            </label>

            <label class="stk-switch-row">
              <div class="stk-switch-info">
                <div class="stk-switch-title">置顶</div>
                <div class="stk-switch-desc">总是优先放进模型的候选目录</div>
              </div>
              <span class="switch switch-sm">
                <input type="checkbox" id="stk-f-pinned" ${d.pinned ? 'checked' : ''}${lockAttr} />
                <span class="switch-track"></span>
              </span>
            </label>

            <label class="stk-switch-row">
              <div class="stk-switch-info">
                <div class="stk-switch-title">不安全标记</div>
                <div class="stk-switch-desc">标记为不适于群聊发送的内容，系统会自动过滤</div>
              </div>
              <span class="switch switch-sm">
                <input type="checkbox" id="stk-f-unsafe" ${d.unsafe ? 'checked' : ''}${lockAttr} />
                <span class="switch-track"></span>
              </span>
            </label>
          </div>
        </form>
      </div>

      <div class="drawer-foot stk-drawer-foot">
        <div class="row-sm wrap">
          <button type="button" class="btn btn-danger btn-sm" id="stk-drawer-delete" ${locked ? 'disabled' : ''}>${createIcon('trash', 14)}删除</button>
          <button type="button" class="btn btn-secondary btn-sm" id="stk-drawer-annotate" ${drawerAnnotating || locked ? 'disabled' : ''}>
            <span class="${drawerAnnotating ? 'spin' : ''}">${createIcon('sparkles', 14)}</span>${drawerAnnotating ? '提交中…' : 'AI 重新标注'}
          </button>
        </div>
        <div class="row-sm">
          <button type="button" class="btn btn-secondary btn-sm" id="stk-drawer-cancel" ${locked ? 'disabled' : ''}>关闭</button>
          <button type="button" class="btn btn-primary btn-sm" id="stk-drawer-save" ${!isDrawerDirty() || locked ? 'disabled' : ''}>${drawerSaving ? `<span class="spin">${createIcon('refresh', 14)}</span>保存中…` : `${createIcon('save', 14)}保存`}</button>
        </div>
      </div>
    `;

    bindDrawerEvents();
  }

  function bindDrawerEvents() {
    drawerEl.querySelector('#stk-drawer-close')?.addEventListener('click', () => requestCloseDrawer());
    drawerEl.querySelector('#stk-drawer-cancel')?.addEventListener('click', () => requestCloseDrawer());
    drawerEl.querySelector('#stk-drawer-save')?.addEventListener('click', () => handleSaveDrawer());
    drawerEl.querySelector('#stk-drawer-annotate')?.addEventListener('click', () => handleReannotateSingle());
    drawerEl.querySelector('#stk-drawer-delete')?.addEventListener('click', () => handleDeleteSingle());
    drawerEl.querySelector('#stk-drawer-reload-fresh')?.addEventListener('click', () => {
      const latest = findItemById(activeDrawerId);
      if (!latest) return;
      drawerOriginal = makeEditableSnapshot(latest);
      drawerDraft = makeEditableSnapshot(latest);
      renderDrawerFull();
    });

    drawerEl.querySelector('#stk-drawer-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      handleSaveDrawer();
    });

    const bindText = (sel, key) => {
      const input = drawerEl.querySelector(sel);
      input?.addEventListener('input', () => {
        if (!drawerDraft) return;
        drawerDraft[key] = input.value;
        updateDrawerSaveState();
      });
    };
    const bindBool = (sel, key) => {
      const input = drawerEl.querySelector(sel);
      input?.addEventListener('change', () => {
        if (!drawerDraft) return;
        drawerDraft[key] = Boolean(input.checked);
        updateDrawerSaveState();
      });
    };

    bindText('#stk-f-name', 'name');
    bindText('#stk-f-tags', 'tagsText');
    bindText('#stk-f-usage', 'usage');
    bindText('#stk-f-text', 'text');
    bindText('#stk-f-desc', 'description');
    bindBool('#stk-f-enabled', 'enabled');
    bindBool('#stk-f-pinned', 'pinned');
    bindBool('#stk-f-unsafe', 'unsafe');
  }

  async function openDrawer(sid) {
    if (drawerSaving || drawerDeleting) return;
    const targetId = Number(sid);
    if (activeDrawerId === targetId) return;
    if (activeDrawerId !== null && isDrawerDirty()) {
      const ok = await confirmModal({
        title: '放弃未保存的修改？',
        message: '当前表情包有未保存的编辑内容，切换后将丢失这些修改。',
        confirmText: '放弃并切换',
        danger: true,
      });
      if (!ok || destroyed || drawerSaving || drawerDeleting) return;
    }
    const entry = findItemById(targetId);
    if (!entry) return;
    activeDrawerId = targetId;
    drawerOriginal = makeEditableSnapshot(entry);
    drawerDraft = makeEditableSnapshot(entry);
    renderDrawerFull();
    renderGrid();
  }

  async function requestCloseDrawer(force = false) {
    if (activeDrawerId === null) return true;
    if (!force && (drawerSaving || drawerDeleting)) return false;
    if (!force && isDrawerDirty()) {
      const ok = await confirmModal({
        title: '放弃未保存的修改？',
        message: '当前表情包有尚未保存的编辑内容，关闭后修改将丢失。',
        confirmText: '放弃并关闭',
        danger: true,
      });
      if (!ok || destroyed || drawerSaving || drawerDeleting) return false;
    }
    activeDrawerId = null;
    drawerOriginal = null;
    drawerDraft = null;
    drawerSaving = false;
    drawerAnnotating = false;
    drawerDeleting = false;
    renderDrawerFull();
    renderGrid();
    return true;
  }

  async function handleSaveDrawer() {
    if (activeDrawerId === null || drawerSaving || drawerDeleting) return;
    const patch = getDrawerPatch();
    if (!Object.keys(patch).length) return;

    const targetId = activeDrawerId;
    drawerSaving = true;
    updateDrawerSaveState();
    try {
      const res = await apiPut(`/api/stickers/${targetId}`, patch);
      if (destroyed) return;
      const updated = res?.sticker;
      if (updated && typeof updated === 'object') {
        const idx = items.findIndex((it) => Number(it.id) === targetId);
        if (idx >= 0) items[idx] = updated;
        if (activeDrawerId === targetId) {
          drawerOriginal = makeEditableSnapshot(updated);
          drawerDraft = makeEditableSnapshot(updated);
        }
      }
      showToast('表情包信息已保存', 'success');
      drawerSaving = false;
      if (activeDrawerId === targetId) renderDrawerFull();
      await loadStickers({ silent: true });
    } catch (err) {
      if (destroyed) return;
      drawerSaving = false;
      updateDrawerSaveState();
      showToast(`保存失败：${err?.message || '未知错误'}`, 'error');
    }
  }

  async function handleReannotateSingle() {
    if (activeDrawerId === null || drawerAnnotating || drawerSaving || drawerDeleting) return;
    const entry = findItemById(activeDrawerId);
    if (!entry) return;

    const hasManualContent = Boolean(entry.manual) || isDrawerDirty();
    if (hasManualContent) {
      const ok = await confirmModal({
        title: 'AI 重新标注',
        message: '重新标注会覆盖手动标注内容，确定继续吗？',
        confirmText: '重新标注',
      });
      if (!ok || destroyed) return;
    }

    const targetId = Number(entry.id);
    drawerAnnotating = true;
    renderDrawerFull();
    try {
      const res = await apiPost(`/api/stickers/${targetId}/annotate`, {});
      if (destroyed) return;
      const updated = res?.sticker;
      if (updated && typeof updated === 'object') {
        const idx = items.findIndex((it) => Number(it.id) === targetId);
        if (idx >= 0) items[idx] = updated;
        if (activeDrawerId === targetId) {
          drawerOriginal = makeEditableSnapshot(updated);
          drawerDraft = makeEditableSnapshot(updated);
        }
      }
      drawerAnnotating = false;
      showToast('已加入 AI 重新标注队列', 'success');
      if (activeDrawerId === targetId) renderDrawerFull();
      await loadStickers({ silent: true });
    } catch (err) {
      if (destroyed) return;
      drawerAnnotating = false;
      if (activeDrawerId === targetId) renderDrawerFull();
      showToast(`提交标注失败：${err?.message || '未知错误'}`, 'error');
    }
  }

  async function handleDeleteSingle() {
    if (activeDrawerId === null || drawerDeleting || drawerSaving) return;
    const entry = findItemById(activeDrawerId);
    if (!entry) return;

    const ok = await confirmModal({
      title: '删除表情包',
      message: `确定永久删除 #${Number(entry.id)}（${entry.name || '未命名'}）吗？对应图片文件也将一并删除，操作不可撤销。`,
      confirmText: '删除',
      danger: true,
    });
    if (!ok || destroyed) return;

    const targetId = Number(entry.id);
    drawerDeleting = true;
    updateDrawerSaveState();
    try {
      await apiDelete(`/api/stickers/${targetId}`);
      if (destroyed) return;
      selectedIds.delete(targetId);
      showToast(`已删除表情包 #${targetId}`, 'success');
      await requestCloseDrawer(true);
      await loadStickers({ silent: true });
    } catch (err) {
      if (destroyed) return;
      drawerDeleting = false;
      updateDrawerSaveState();
      showToast(`删除失败：${err?.message || '未知错误'}`, 'error');
    }
  }

  // -------------------------------------------------------------------------
  // Actions: load, upload, annotate all, batch
  // -------------------------------------------------------------------------
  function applyStatePayload(data) {
    items = Array.isArray(data?.items) ? data.items : [];
    stats = data?.stats && typeof data.stats === 'object' ? data.stats : {};
    statusLabels = {
      ...DEFAULT_STATUS_LABELS,
      ...(data?.status_labels && typeof data.status_labels === 'object' ? data.status_labels : {}),
    };
    pluginInfo = data?.plugin && typeof data.plugin === 'object' ? data.plugin : null;
    permissionsInfo = data?.permissions && typeof data.permissions === 'object' ? data.permissions : null;
    loadError = '';
    initialLoaded = true;

    const validIds = new Set(items.map((it) => Number(it.id)));
    for (const sid of Array.from(selectedIds)) {
      if (!validIds.has(sid)) selectedIds.delete(sid);
    }

    renderHeaderActions();
    renderBanners();
    renderKpis();
    renderFilterPills();
    renderBatchBar();
    renderGrid();
    if (activeDrawerId !== null) {
      updateDrawerReadonlyOnly();
    }
    syncPolling();
  }

  async function loadStickers({ silent = false } = {}) {
    if (destroyed) return;
    const seq = ++loadSeq;
    pollInFlight = true;
    try {
      const data = await apiGet('/api/stickers');
      if (destroyed || seq !== loadSeq) return;
      applyStatePayload(data);
    } catch (err) {
      if (destroyed || seq !== loadSeq) return;
      loadError = err?.message || '请求失败';
      if (!silent) {
        if (!initialLoaded) {
          renderHeaderActions();
          renderGrid();
        } else {
          showToast(`刷新表情包库失败：${loadError}`, 'error');
        }
      }
    } finally {
      if (seq === loadSeq) pollInFlight = false;
    }
  }

  async function handleUploadFiles(fileList) {
    const files = Array.from(fileList || []).filter((f) => f && typeof f.size === 'number');
    if (!files.length) return;
    if (uploading) {
      showToast('正在导入图片，请稍候完成后再试', 'warning');
      return;
    }

    uploading = true;
    let added = 0;
    let duplicate = 0;
    let failed = 0;
    let lastError = '';

    try {
      for (let i = 0; i < files.length; i += 1) {
        if (destroyed) return;
        const file = files[i];
        uploadProgress = { current: i + 1, total: files.length };
        renderHeaderActions();

        const validationErr = validateUploadFile(file);
        if (validationErr) {
          failed += 1;
          const msg = `「${file.name || '未命名文件'}」${validationErr}`;
          if (!lastError) lastError = msg;
          showToast(msg, 'warning');
          continue;
        }

        try {
          const dataUrl = await readFileAsDataUrl(file);
          if (destroyed) return;
          if (!/^data:image\/(png|jpe?g|gif|webp|bmp);base64,/i.test(dataUrl)) {
            throw new Error('文件内容不是支持的图片格式');
          }
          const resp = await apiPost('/api/stickers/upload', {
            filename: file.name || '',
            data: dataUrl,
          });
          if (destroyed) return;
          const res = resp?.result || {};
          if (res.duplicate) {
            duplicate += 1;
          } else if (res.created || res.ok) {
            added += 1;
          } else {
            failed += 1;
          }
        } catch (err) {
          if (destroyed) return;
          failed += 1;
          if (!lastError) lastError = `「${file.name || '未命名文件'}」${err?.message || '导入失败'}`;
        }
      }
    } finally {
      uploading = false;
      uploadProgress = null;
      if (!destroyed) {
        renderHeaderActions();
      }
    }

    if (destroyed) return;
    const summaryType =
      failed > 0 && added === 0 && duplicate === 0
        ? 'error'
        : failed > 0
          ? 'warning'
          : 'success';
    const errTail = lastError ? `（${lastError}）` : '';
    showToast(`新增 ${added} 张，重复 ${duplicate} 张，失败 ${failed} 张${errTail}`, summaryType);
    await loadStickers({ silent: true });
  }

  async function handleAnnotateAll() {
    if (annotatingAll || uploading) return;
    annotatingAll = true;
    renderHeaderActions();
    try {
      const res = await apiPost('/api/stickers/annotate', {});
      if (destroyed) return;
      const queued = Number(res?.queued || 0);
      const started = Boolean(res?.worker_started);
      if (queued > 0) {
        showToast(`已将 ${queued} 张表情加入标注队列`, 'success');
      } else if (started) {
        showToast('已启动后台标注任务', 'success');
      } else {
        showToast('当前没有需要重新排队的表情包', 'info');
      }
      await loadStickers({ silent: true });
    } catch (err) {
      if (!destroyed) showToast(`触发标注失败：${err?.message || '未知错误'}`, 'error');
    } finally {
      if (!destroyed) {
        annotatingAll = false;
        renderHeaderActions();
      }
    }
  }

  async function handleBatchAction(action) {
    if (batchBusy || !selectedIds.size) return;
    const ids = Array.from(selectedIds);
    if (action === 'delete') {
      const ok = await confirmModal({
        title: '批量删除表情包',
        message: `确定永久删除已选中的 ${ids.length} 张表情包吗？图片文件也将一并删除，操作不可撤销。`,
        confirmText: '确认删除',
        danger: true,
      });
      if (!ok || destroyed) return;
    }

    batchBusy = true;
    batchProgress = ids.length > BATCH_CHUNK_SIZE ? { done: 0, total: ids.length } : null;
    renderBatchBar();

    let totalAffected = 0;
    const processedIds = new Set();
    let chunkError = null;
    const verbMap = {
      enable: '启用',
      disable: '停用',
      annotate: '加入重新标注队列',
      delete: '删除',
    };

    try {
      for (let offset = 0; offset < ids.length; offset += BATCH_CHUNK_SIZE) {
        if (destroyed) return;
        const chunk = ids.slice(offset, offset + BATCH_CHUNK_SIZE);
        const res = await apiPost('/api/stickers/batch', { action, ids: chunk });
        if (destroyed) return;
        totalAffected += Number(res?.affected ?? 0);
        for (const sid of chunk) {
          processedIds.add(sid);
          selectedIds.delete(sid);
        }
        if (batchProgress) {
          batchProgress = { done: Math.min(ids.length, offset + chunk.length), total: ids.length };
          renderBatchBar();
        }
      }
    } catch (err) {
      chunkError = err;
    } finally {
      batchBusy = false;
      batchProgress = null;
      if (!destroyed) {
        renderBatchBar();
      }
    }

    if (destroyed) return;
    if (action === 'delete' && activeDrawerId !== null && processedIds.has(Number(activeDrawerId))) {
      await requestCloseDrawer(true);
    }
    if (chunkError) {
      const partialNote = totalAffected > 0 ? `（已完成前 ${totalAffected} 张）` : '';
      showToast(`批量操作失败${partialNote}：${chunkError?.message || '未知错误'}`, 'error');
    } else {
      showToast(`已${verbMap[action] || '处理'} ${totalAffected} 张表情包`, 'success');
    }
    await loadStickers({ silent: true });
  }

  // -------------------------------------------------------------------------
  // Static event bindings
  // -------------------------------------------------------------------------
  const onImgError = (e) => {
    const img = e.target;
    if (img && img.tagName === 'IMG' && img.classList.contains('js-stk-img')) {
      img.style.display = 'none';
      const fallback = img.parentElement?.querySelector('.stk-img-error-fallback');
      if (fallback) fallback.hidden = false;
    }
  };
  container.addEventListener('error', onImgError, true);

  fileInput?.addEventListener('change', () => {
    const selected = Array.from(fileInput.files || []);
    fileInput.value = '';
    if (selected.length) handleUploadFiles(selected);
  });

  searchInput?.addEventListener('input', () => {
    searchQuery = searchInput.value;
    if (searchClearBtn) searchClearBtn.hidden = !searchQuery;
    renderGrid();
  });

  searchClearBtn?.addEventListener('click', () => {
    searchQuery = '';
    if (searchInput) {
      searchInput.value = '';
      searchInput.focus();
    }
    searchClearBtn.hidden = true;
    renderGrid();
  });

  sortSelect?.addEventListener('change', () => {
    sortKey = sortSelect.value || 'newest';
    renderGrid();
  });

  selectAllBtn?.addEventListener('click', () => {
    const filtered = getFilteredItems();
    if (!filtered.length) return;
    const allSelected = filtered.every((it) => selectedIds.has(Number(it.id)));
    if (allSelected) {
      filtered.forEach((it) => selectedIds.delete(Number(it.id)));
    } else {
      filtered.forEach((it) => selectedIds.add(Number(it.id)));
    }
    renderBatchBar();
    renderGrid();
  });

  const hasDraggedFiles = (e) => {
    const types = e.dataTransfer?.types;
    return Boolean(types && Array.from(types).includes('Files'));
  };

  dropzoneEl?.addEventListener('dragenter', (e) => {
    if (!hasDraggedFiles(e)) return;
    e.preventDefault();
    dragDepth += 1;
    dropzoneEl.classList.add('is-dragover');
  });

  dropzoneEl?.addEventListener('dragover', (e) => {
    if (!hasDraggedFiles(e)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    dropzoneEl.classList.add('is-dragover');
  });

  dropzoneEl?.addEventListener('dragleave', (e) => {
    if (!hasDraggedFiles(e)) return;
    e.preventDefault();
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
      dropzoneEl.classList.remove('is-dragover');
    }
  });

  dropzoneEl?.addEventListener('drop', (e) => {
    e.preventDefault();
    dragDepth = 0;
    dropzoneEl.classList.remove('is-dragover');
    const dropped = Array.from(e.dataTransfer?.files || []);
    if (dropped.length) handleUploadFiles(dropped);
  });

  const onBackdropClick = () => {
    requestCloseDrawer();
  };
  drawerBackdropEl?.addEventListener('click', onBackdropClick);

  const onKeyDown = (e) => {
    if (e.key === 'Escape' && activeDrawerId !== null && !document.querySelector('.modal-backdrop')) {
      e.preventDefault();
      requestCloseDrawer();
    }
  };
  document.addEventListener('keydown', onKeyDown);

  renderHeaderActions();
  renderFilterPills();
  await loadStickers();

  return {
    cleanup() {
      destroyed = true;
      if (pollTimer) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      document.removeEventListener('keydown', onKeyDown);
      drawerBackdropEl?.removeEventListener('click', onBackdropClick);
      container.removeEventListener('error', onImgError, true);
    },
    async refresh() {
      await loadStickers({ silent: false });
    },
  };
}
