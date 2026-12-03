/* Native offline UI. Configuration uses the versioned, password-free projection. */
'use strict';
const $ = selector => document.querySelector(selector);
const LEVELS = ['NONE', 'FATAL', 'ERROR', 'WARN', 'INFO', 'DEBUG', 'VERBOSE'];
const CHANNELS = ['windows', 'linux', 'android', 'ios', 'macos'];
const PROVINCES = ['hunan'];
const THEMES = ['auto', 'light', 'dark'];
const THEME_NAMES = { auto: '跟随系统', light: '浅色', dark: '深色' };
const FIELDS = ['fUser', 'fPass', 'fPasswordAction', 'fProvince', 'fChannel', 'fPortal', 'fPortalPort', 'fMscgip', 'fLogLv', 'fConnTimeout', 'fOpTimeout', 'fWebPort', 'fLogDir'];
const state = {
  page: 'dashboard', theme: 'auto', cfg: null, configError: '', loadingConfig: false,
  compatible: false, dirty: false, saving: false, command: '', applying: false,
  forceLogoutSending: false, forceLogoutQueued: false,
  auth: null, sys: null, online: 'unknown', statusLoaded: false, statusError: false,
  pollPromise: null, pollSequence: 0, sysPromise: null, sysSequence: 0, configPromise: null, logsPromise: null, logRequest: null,
  logFile: null, logSequence: 0, pollTimer: null, logTimer: null, dialogPromise: null,
};
const text = (id, value) => { const el = $(id); if (el) el.textContent = value; };

function toast(message, kind = 'ok') {
  const el = document.createElement('div');
  el.className = 'toast toast--' + kind; el.textContent = message; $('#toasts').append(el);
  while ($('#toasts').children.length > 3) $('#toasts').firstElementChild.remove();
  setTimeout(() => el.remove(), 5000);
}
// Deadline includes reading the response body, not just receiving headers.
async function request(path, options = {}, format = 'json', timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(path, { ...options, signal: controller.signal, cache: 'no-store' });
    if (format === 'status') return res.status;
    if (!res.ok) {
      let detail = '';
      try { const body = await res.json(); detail = (body && (body.message || body.error)) || ''; } catch (_) { /* not JSON */ }
      const error = new Error(detail && detail !== 'conflict' ? detail : 'HTTP ' + res.status);
      error.status = res.status; throw error;
    }
    if (format === 'empty') return res.status;
    if (format === 'json-response') return { status: res.status, body: await res.json() };
    return format === 'text' ? await res.text() : await res.json();
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('请求超时，请稍后重试');
    if (error instanceof SyntaxError) throw new Error('返回的数据不完整，请重试');
    throw error;
  } finally { clearTimeout(timer); }
}
const post = (path, body = {}, timeoutMs) => request(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }, 'empty', timeoutMs);

function confirmAction(title, description, accept = '确定') {
  if (state.dialogPromise) return Promise.resolve(false);
  const dialog = $('#confirmDialog'), previous = document.activeElement;
  text('#dialogTitle', title); text('#dialogDescription', description); text('#dialogAccept', accept);
  state.dialogPromise = new Promise(resolve => {
    const finish = value => {
      dialog.removeEventListener('cancel', cancel);
      $('#dialogCancel').removeEventListener('click', cancel); $('#dialogAccept').removeEventListener('click', okay);
      dialog.close(); state.dialogPromise = null;
      if (previous?.isConnected) previous.focus();
      resolve(value);
    };
    const cancel = event => { event.preventDefault(); finish(false); };
    const okay = () => finish(true);
    dialog.addEventListener('cancel', cancel); $('#dialogCancel').addEventListener('click', cancel); $('#dialogAccept').addEventListener('click', okay);
    dialog.showModal(); $('#dialogCancel').focus();
  });
  return state.dialogPromise;
}
const canDiscard = () => !state.dirty || confirmAction('放弃未保存的更改？', '重新读取配置后，当前表单中的更改将被替换。', '放弃更改');

function applyTheme(theme) {
  state.theme = THEMES.includes(theme) ? theme : 'auto';
  const dark = matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme = state.theme === 'auto' ? (dark ? 'dark' : 'light') : state.theme;
  $('#themeSelect').value = state.theme;
  $('#btnTheme').title = '外观：' + THEME_NAMES[state.theme];
  $('#btnTheme').setAttribute('aria-label', '切换外观，当前' + THEME_NAMES[state.theme]);
  try { localStorage.setItem('esurfing-theme', state.theme); } catch (_) { /* disabled storage */ }
}
function initTheme() {
  let theme = 'auto';
  try { theme = localStorage.getItem('esurfing-theme') || 'auto'; } catch (_) { /* use system */ }
  applyTheme(theme);
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (state.theme === 'auto') applyTheme('auto'); });
  $('#themeSelect').addEventListener('change', e => applyTheme(e.target.value));
  $('#btnTheme').addEventListener('click', () => applyTheme(THEMES[(THEMES.indexOf(state.theme) + 1) % THEMES.length]));
}
function showPage(name) {
  state.page = name;
  document.querySelectorAll('.nav__item').forEach(el => {
    const active = el.dataset.page === name; el.classList.toggle('is-active', active);
    if (active) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current');
  });
  document.querySelectorAll('.page').forEach(el => { const active = el.dataset.page === name; el.classList.toggle('is-active', active); el.hidden = !active; });
  if (name === 'logs') loadLogFiles();
  syncLogTimer();
}
function duration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  const minutes = Math.floor(ms / 60000), hours = Math.floor(minutes / 60), days = Math.floor(hours / 24);
  return days ? `${days} 天 ${hours % 24} 小时` : hours ? `${hours} 小时 ${minutes % 60} 分钟` : `${minutes} 分钟`;
}
function bytes(n) { return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`; }
function pollSystem(force) {
  if (state.sysPromise && !force) return state.sysPromise;
  const sequence = ++state.sysSequence;
  state.sysPromise = request('/api/status/sys').then(sys => {
    if (sequence === state.sysSequence) { state.sys = sys; renderStatus(); }
  }, () => {
    if (sequence === state.sysSequence) { state.sys = null; renderStatus(); }
  }).finally(() => { if (sequence === state.sysSequence) state.sysPromise = null; });
  return state.sysPromise;
}
function pollStatus(force = false) {
  if (state.forceLogoutSending) return Promise.resolve();
  force = force === true; // Event listeners may pass an Event, not a refresh request.
  if (state.pollPromise && !force) return state.pollPromise;
  const sequence = ++state.pollSequence;
  let authResult, legacyOnline = 'unknown';
  const onlineTask = request('/api/status/online', {}, 'status').then(status => {
    legacyOnline = status === 204 ? 'ok' : status === 302 ? 'need_auth' : status === 503 ? 'offline' : 'unknown';
    if (sequence === state.pollSequence && authResult && !Object.hasOwn(authResult, 'network')) {
      state.online = legacyOnline; renderStatus();
    }
  }, () => {});
  const authTask = request('/api/status/auth').then(auth => {
    if (sequence !== state.pollSequence) return;
    if (state.forceLogoutQueued && auth && typeof auth.force_logout_pending === 'boolean') {
      if (!auth.force_logout_pending) {
        state.forceLogoutQueued = false;
        text('#forceLogoutProgress', auth.force_logout_store_delete_failed
          ? '门户已确认注销，但无法删除本机会话文件。'
          : auth.force_logout_ok ? '强制注销成功。' : '强制注销失败，请查看日志。');
      }
    }
    authResult = auth; state.auth = auth; state.statusError = !auth; state.statusLoaded = true;
    // Auth and network in this response came from the same control query.
    // A present null/stale snapshot must not fall back to an older UP result.
    state.online = deriveOnlineState(auth, legacyOnline);
    renderStatus();
  }, () => {
    if (sequence !== state.pollSequence) return;
    state.auth = null; state.online = 'unknown'; state.statusError = true; state.statusLoaded = true; renderStatus();
  });
  // Metadata has its own in-flight guard: a slow system read must neither delay
  // auth rendering nor prevent the next routine auth poll.
  pollSystem(force);
  state.pollPromise = Promise.allSettled([onlineTask, authTask]).finally(() => {
    if (sequence === state.pollSequence) state.pollPromise = null;
  });
  return state.pollPromise;
}
function readProbeState(auth) {
  const raw = auth?.network?.probe ?? auth?.probe;
  if (raw === 'ok' || raw === 'timeout' || raw === 'failed' || raw === 'stale') return raw;
  if (auth?.network?.stale) return 'stale';
  return null;
}
function deriveOnlineState(auth, legacyOnline = 'unknown') {
  if (auth && Object.hasOwn(auth, 'network')) {
    const n = auth.network;
    const probe = readProbeState(auth);
    return !n || n.stale || probe === 'stale' || !n.configured || !n.service_reachable ? 'unknown'
      : ({ up: 'ok', captive: 'need_auth', down: 'offline' })[n.internet] || 'unknown';
  }
  return legacyOnline;
}
function describeStatus({ auth: a, sys: s, online, command, statusLoaded, statusError }) {
  const unavailable = statusLoaded && (statusError || a?.reachable === false);
  const probe = readProbeState(a);
  let kind = 'busy', title = '正在读取状态', hint = '正在连接本地客户端，请稍候。';
  let onlineLabel = ({ ok: '已连接', need_auth: '需要认证', offline: '不可用', unknown: probe === 'stale' ? '状态未知' : '待确认' })[online] || '待确认';
  let onlineSub = '互联网访问状态';
  let probeTooltip = '连接状态';
  if (probe === 'ok') probeTooltip = '外网连通探测正常';
  else if (probe === 'timeout') probeTooltip = '外网连通探测超时，客户端会稍后自动重试';
  else if (probe === 'failed') probeTooltip = '外网连通探测连接失败';
  else if (probe === 'stale') probeTooltip = '尚无最新探测结果，状态待确认';

  if (command) { title = command; hint = '请求正在处理中，请稍候。'; }
  else if (unavailable) { kind = 'err'; title = '认证服务不可达'; hint = '请确认客户端正在运行，或稍后重试。'; probeTooltip = '无法连接本地认证服务'; }
  else if (s?.configured === false) { kind = 'warn'; title = '等待配置'; hint = '在设置中填写账号和密码，启用认证后保存并应用。'; }
  else if (s?.program_enabled === false) { kind = 'warn'; title = '认证已停用'; hint = '可在设置中重新启用认证。'; }
  else if (a?.offline) { kind = 'neutral'; title = '已断开连接'; hint = '自动重连已暂停，点击连接恢复。'; }
  else if (online === 'ok') {
    kind = 'ok';
    if (a?.status && probe === 'timeout') {
      title = '在线（探测超时）';
      hint = '校园网会话与心跳正常，仅外网探测超时，稍后将自动重试。';
      onlineLabel = '在线（探测超时）';
      onlineSub = '会话正常，外网探测超时';
      probeTooltip = '校园网认证会话在线，仅外网连通探测超时，客户端将在短时间后自动重试';
    } else if (a?.status && probe === 'failed') {
      title = '在线（探测失败）';
      hint = '校园网会话与心跳正常，仅外网探测连接失败，稍后将自动重试。';
      onlineLabel = '在线（探测失败）';
      onlineSub = '会话正常，外网探测失败';
      probeTooltip = '校园网认证会话在线，仅外网连通探测连接失败，客户端会继续重试';
    } else {
      title = a?.status ? '已连接并认证' : '互联网连接正常';
      hint = a?.status ? '校园网会话已建立，当前可以访问互联网。' : '互联网可用，当前未建立本客户端的认证会话。';
      if (a?.status && probe === 'ok') probeTooltip = '校园网认证会话在线，外网连通探测正常';
    }
  } else if (probe === 'stale' && statusLoaded) {
    kind = 'warn'; title = '互联网状态未知';
    hint = a?.status ? '校园网会话已建立，尚无最新探测结果。' : '本地服务可用，暂时无法确认互联网连接。';
    onlineLabel = '状态未知';
    onlineSub = '等待最新探测结果';
  } else if (a?.status) { kind = 'warn'; title = '已认证，联网待确认'; hint = '校园网会话已建立，互联网探测尚未确认可用。'; }
  else if (online === 'need_auth') { kind = 'warn'; title = '等待校园网认证'; hint = '网络需要认证，客户端将按配置尝试连接。'; }
  else if (online === 'offline') {
    kind = 'err'; title = '互联网连接不可用';
    hint = probe === 'timeout' ? '外网探测超时，请检查网络连接，客户端会继续重试。' : '请检查网线或 Wi-Fi 连接，客户端会继续尝试。';
    if (probe === 'timeout') onlineSub = '外网探测超时';
    else if (probe === 'failed') onlineSub = '外网探测失败';
  } else if (statusLoaded) { kind = 'warn'; title = '互联网状态未知'; hint = '本地服务可用，暂时无法确认互联网连接。'; }
  return { unavailable, probe, kind, title, hint, onlineLabel, onlineSub, probeTooltip };
}
function renderStatus() {
  const a = state.auth, s = state.sys;
  const view = describeStatus(state);
  const { unavailable, kind, title, hint, onlineLabel, onlineSub, probeTooltip } = view;
  $('#heroCard').className = 'hero is-' + kind; $('#heroCard').setAttribute('aria-busy', String(!!state.command || !state.statusLoaded));
  text('#heroState', title); text('#heroHint', hint); $('#heroState').title = probeTooltip;
  $('#tbStatus').className = 'status-pill is-' + kind; $('#tbStatus').title = probeTooltip; text('#tbStatus .status-pill__text', title);
  $('#heroBar').setAttribute('stroke-dasharray', '113.1'); $('#heroBar').setAttribute('stroke-dashoffset', kind === 'ok' ? '0' : kind === 'busy' ? '75' : '113.1');
  text('#stAuth', unavailable ? '不可达' : !a ? '检测中' : a.offline ? '已断开' : a.status ? '已认证' : '未认证');
  text('#stAuthSub', unavailable ? '无法确认认证状态' : '本客户端的认证会话');
  text('#stOnline', onlineLabel); $('#stOnline').title = probeTooltip; text('#stOnlineSub', onlineSub);
  text('#stUptime', s ? duration(s.uptime_ms) : '—'); text('#stUptimeSub', '自本次客户端启动');
  text('#stAccounts', s ? String(s.account_count) : '—'); text('#stAccountsSub', s ? `${s.thread_count} 个认证线程` : '等待客户端响应'); text('#navUptime', s ? '已运行 ' + duration(s.uptime_ms) : '等待连接');
  for (const id of ['#tbVersion', '#siVersion', '#abVersion']) text(id, s?.version || '—');
  text('#siLogLv', s ? LEVELS[s.log_level] || '—' : '—'); text('#siLogDir', s?.log_dir || '—'); text('#siCfg', s?.config_file || '—'); text('#siRestart', s ? s.restart_pending ? '有更改等待应用' : '已是最新配置' : '—');
  const live = s?.portal_live ? s.portal_live + (s.portal_live_port ? ':' + s.portal_live_port : '') : '尚未获取';
  const source = s?.portal_source === 'dhcp' ? '接入设备下发' : s?.portal_source === 'config' ? '配置回退' : '尚未判定';
  text('#portalLiveAddr', live); text('#portalLiveNote', source + (a?.status && s?.portal_live ? ' · 上次认证时使用' : '')); $('#portalLive').dataset.kind = s?.portal_source === 'dhcp' ? 'ok' : 'unknown'; text('#abPortal', live); text('#abPortalSrc', source);
  const banner = $('#connectionBanner'); banner.hidden = !unavailable; banner.replaceChildren();
  if (unavailable) {
    const label = document.createElement('span'); label.textContent = '无法读取最新状态。请检查客户端是否运行。';
    const retry = document.createElement('button'); retry.type = 'button'; retry.className = 'btn btn--sm'; retry.textContent = '重试'; retry.id = 'btnStatusRetry'; retry.addEventListener('click', () => pollStatus(true)); banner.append(label, retry);
  }
  renderControls(); renderSettingsBanner();
}
function setSwitch(id, on) { $(id).setAttribute('aria-checked', String(on)); }
function getSwitch(id) { return $(id).getAttribute('aria-checked') === 'true'; }
function updateDirty(dirty) { state.dirty = dirty; text('#dirtyIndicator', dirty ? '有未保存的更改' : '更改已保存'); $('#dirtyIndicator').classList.toggle('is-dirty', dirty); }
function renderControls() {
  const writable = !!state.cfg && state.compatible && !state.sys?.config_corrupt && !state.configError && !state.loadingConfig && !state.saving && !state.applying;
  for (const id of FIELDS) $('#' + id).disabled = !writable;
  for (const id of ['fPortal', 'fPortalPort', 'fMscgip']) $('#' + id).disabled = !writable || $('#fProvince').value !== 'hunan';
  for (const id of ['#fEnabled', '#fWebExternal', '#btnPeek']) $(id).disabled = !writable;
  $('#fPass').disabled = !writable || $('#fPasswordAction').value !== 'set';
  $('#btnPeek').disabled = $('#fPass').disabled;
  for (const id of ['#btnSave', '#btnApply']) { $(id).disabled = !writable; $(id).setAttribute('aria-busy', String(state.saving)); }
  $('#btnReload').disabled = !state.dirty || state.saving || state.loadingConfig || state.applying; $('#btnRefresh').disabled = state.loadingConfig || state.saving || state.applying;
  const unavailable = !state.statusLoaded || state.statusError || state.auth?.reachable === false;
  const logoutBusy = state.forceLogoutQueued || !!state.auth?.force_logout_pending;
  $('#btnDisconnect').disabled = !!state.command || logoutBusy || unavailable || !state.sys?.configured; text('#btnDisconnect', state.auth?.offline ? '连接' : '断开连接');
  $('#btnDisconnect').classList.toggle('btn--accent', !!state.auth?.offline); $('#btnDisconnect').classList.toggle('btn--danger', !state.auth?.offline);
  $('#btnReauth').disabled = !!state.command || logoutBusy || unavailable || !state.sys?.configured || !!state.auth?.offline || state.sys?.program_enabled === false;
  $('#btnForceLogout').disabled = !!state.command || unavailable;
  $('#btnForceLogout').setAttribute('aria-disabled', String(logoutBusy));
  for (const id of ['#btnDisconnect', '#btnReauth', '#btnForceLogout']) $(id).setAttribute('aria-busy', String(!!state.command || logoutBusy));
}
function renderSettingsBanner() {
  const box = $('#settingsBanner'); box.replaceChildren();
  let message = '', kind = 'accent', retry = false;
  if (state.loadingConfig) message = '正在读取配置…';
  else if (state.configError) { message = '读取配置失败：' + state.configError + '。未读取成功前不能保存。'; kind = 'err'; retry = true; }
  else if (!state.compatible && state.cfg) { message = '当前客户端的 v2 配置不完整，已禁用保存。请升级客户端后重新读取。'; kind = 'warn'; }
  else if (state.sys?.config_corrupt) { message = '原配置文件无法解析，已禁用保存。请先修复原文件后重新读取。'; kind = 'warn'; }
  else if (state.sys?.configured === false) { message = '尚未填写账号或密码。请填写后启用认证，再保存并应用。'; kind = 'warn'; }
  if (!message) return;
  const notice = document.createElement('div'); notice.className = 'banner banner--' + kind;
  const label = document.createElement('span'); label.textContent = message; notice.append(label);
  if (retry) {
    const button = document.createElement('button'); button.type = 'button'; button.id = 'btnConfigRetry'; button.className = 'btn btn--sm'; button.textContent = '重新读取';
    button.addEventListener('click', async () => { if (await canDiscard()) loadConfig(); }); notice.append(button);
  }
  box.append(notice);
}
function clearErrors() { document.querySelectorAll('[data-error-for]').forEach(el => { el.textContent = ''; }); FIELDS.forEach(id => $('#' + id).removeAttribute('aria-invalid')); }
function compatibleConfig(value) {
  const cfg = value?.config;
  if (value?.api_version !== 2 || !Number.isInteger(value.revision) || value.revision < 0 || value.revision > 2147483647 || typeof value.selected_account_id !== 'string' || !cfg || !Array.isArray(cfg.accounts) || !cfg.accounts.length) return false;
  if (typeof cfg.enabled !== 'boolean' || typeof cfg.web_external_acc !== 'boolean' || typeof cfg.log_dir !== 'string') return false;
  if (!['log_lv', 'conn_timeout', 'op_timeout', 'web_port'].every(key => Number.isInteger(cfg[key]))) return false;
  const ids = new Set();
  for (const account of cfg.accounts) {
    if (!account || typeof account.id !== 'string' || !account.id || ids.has(account.id) || Object.hasOwn(account, 'password') || typeof account.password_set !== 'boolean' || !['username', 'channel', 'province', 'portal', 'mscgip'].every(key => typeof account[key] === 'string') || !Number.isInteger(account.portal_port)) return false;
    if (!CHANNELS.includes(account.channel) || !PROVINCES.includes(account.province)) return false;
    ids.add(account.id);
  }
  return ids.has(value.selected_account_id);
}
function fillForm(projection) {
  const cfg = projection.config, a = cfg.accounts.find(account => account.id === projection.selected_account_id);
  const values = { fUser: a.username, fPass: '', fPasswordAction: a.password_set ? 'keep' : 'set', fChannel: a.channel, fProvince: a.province, fPortal: a.portal, fPortalPort: a.portal_port, fMscgip: a.mscgip, fLogLv: cfg.log_lv, fConnTimeout: cfg.conn_timeout, fOpTimeout: cfg.op_timeout, fWebPort: cfg.web_port, fLogDir: cfg.log_dir };
  for (const [id, value] of Object.entries(values)) $('#' + id).value = value ?? '';
  setSwitch('#fEnabled', !!cfg.enabled); setSwitch('#fWebExternal', !!cfg.web_external_acc); $('#fPass').type = 'password'; text('#btnPeek', '显示'); $('#btnPeek').setAttribute('aria-pressed', 'false');
  $('#fPass').placeholder = a.password_set ? '已设置密码；选择“设置新密码”后输入' : '请输入密码';
  text('#editingAccount', '正在编辑账号：' + a.id);
  text('#multiAccountHint', cfg.accounts.length > 1 ? `共有 ${cfg.accounts.length} 个账号，本页仅编辑当前账号；其他账号及其设置会保留。` : '本页编辑当前账号。');
  text('#logLvName', LEVELS[Number($('#fLogLv').value)] || '—'); clearErrors(); updateDirty(false); renderControls();
}
function loadConfig() {
  if (state.configPromise) return state.configPromise;
  state.loadingConfig = true; renderControls(); renderSettingsBanner();
  state.configPromise = (async () => {
    try {
      const cfg = await request('/api/v2/config');
      state.compatible = compatibleConfig(cfg);
      if (!state.compatible) throw new Error('v2 配置不完整，已禁用保存，请升级客户端');
      state.cfg = cfg; state.configError = '';
      fillForm(cfg); text('#saveMsg', '');
    } catch (error) { state.compatible = false; state.configError = error.status === 404 || error.status === 410 ? '客户端不支持 v2 配置接口，请升级客户端' : error.status === 422 ? '原配置文件无法解析，请先修复原文件' : error.message; }
    finally { state.loadingConfig = false; renderControls(); renderSettingsBanner(); }
  })().finally(() => { state.configPromise = null; });
  return state.configPromise;
}
function validateForm() {
  clearErrors(); let first = null;
  const error = (id, message) => {
    const el = $('#' + id); el.setAttribute('aria-invalid', 'true');
    const hint = document.querySelector(`[data-error-for="${id}"]`); if (hint) hint.textContent = message;
    first ||= el;
  };
  if (!$('#fUser').value.trim()) error('fUser', '请输入账号或手机号');
  else if ($('#fUser').value.trim().length > 15) error('fUser', '账号最多 15 个字符');
  const action = $('#fPasswordAction').value;
  const account = state.cfg.config.accounts.find(a => a.id === state.cfg.selected_account_id);
  if (!['keep', 'set', 'clear'].includes(action)) error('fPasswordAction', '请选择密码操作');
  if ((action === 'set' && !$('#fPass').value) || (action === 'keep' && !account.password_set)) error('fPass', '请输入密码');
  const encoder = new TextEncoder();
  for (const [id, max] of [['fPass', 127], ['fPortal', 63], ['fMscgip', 15]]) if (!$('#' + id).disabled && encoder.encode($('#' + id).value).length > max) error(id, `内容过长，最多 ${max} 字节`);
  for (const [id, min, max] of [['fConnTimeout', 1, 120], ['fOpTimeout', 1, 300], ['fWebPort', 1, 65535], ['fPortalPort', 1, 65535]]) {
    const el = $('#' + id); if (el.disabled) continue;
    const value = Number(el.value);
    if (!el.value.trim() || !Number.isInteger(value) || value < min || value > max) error(id, `请输入 ${min}–${max} 之间的整数`);
  }
  if (first) { const details = first.closest('details'); if (details) details.open = true; first.focus(); toast('请检查标出的设置项', 'err'); return false; }
  return true;
}
function collectForm() {
  const patch = {
    revision: state.cfg.revision, account_id: state.cfg.selected_account_id,
    set: { enabled: getSwitch('#fEnabled'), web_external_acc: getSwitch('#fWebExternal'), log_lv: Number($('#fLogLv').value), log_dir: $('#fLogDir').value.trim() || './', conn_timeout: Number($('#fConnTimeout').value), op_timeout: Number($('#fOpTimeout').value), web_port: Number($('#fWebPort').value) },
    account_set: { username: $('#fUser').value.trim(), channel: $('#fChannel').value, province: $('#fProvince').value, portal: $('#fPortal').value.trim(), portal_port: Number($('#fPortalPort').value), mscgip: $('#fMscgip').value.trim() },
    password_action: $('#fPasswordAction').value,
  };
  if (patch.password_action === 'set') patch.password = $('#fPass').value;
  return patch;
}
async function saveConfig(apply = false) {
  if (state.saving || state.applying || state.loadingConfig || state.sys?.config_corrupt || state.configError || !state.compatible || !state.cfg || !validateForm()) return;
  if (apply && !await confirmAction('保存并应用配置？', '客户端会重新加载配置，网络连接可能短暂中断。', '保存并应用')) return;
  state.saving = true; const cfg = collectForm(); renderControls(); text('#saveMsg', '正在保存…'); $('#saveMsg').className = 'actions__msg';
  let saved = false;
  try {
    const next = await request('/api/v2/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) });
    if (!compatibleConfig(next)) throw new Error('保存响应的 v2 配置不完整，请重新读取后确认');
    saved = true; state.cfg = next; fillForm(next);
    if (apply) {
      if (await post('/api/applyConfigs', { apply: true }) !== 204) throw new Error('客户端未确认应用');
      state.applying = true;
      const account = next.config.accounts.find(a => a.id === next.selected_account_id);
      const warning = !account.username || !account.password_set ? '尚未填写账号或密码，认证不会启动。'
        : !next.config.enabled ? '认证已停用。启用后保存并应用即可连接。' : '';
      text('#saveMsg', warning || '已提交应用，请等待客户端重新连接');
      $('#saveMsg').className = 'actions__msg ' + (warning ? 'is-warn' : 'is-ok');
      toast(warning || '配置已保存并提交应用', warning ? 'warn' : 'ok');
      pollStatus(true);
      setTimeout(() => { state.applying = false; renderControls(); pollStatus(true); }, 5000);
    } else { text('#saveMsg', '已保存，应用后生效'); $('#saveMsg').className = 'actions__msg is-ok'; toast('配置已保存'); }
  } catch (error) {
    const detail = !saved && error.status === 409 ? '配置已被修改，请重新读取后再保存；当前草稿已保留' : error.message;
    text('#saveMsg', (saved ? '已保存，但应用失败：' : '保存失败：') + detail); $('#saveMsg').className = 'actions__msg is-err'; toast(saved ? '配置已保存，应用失败，请重试' : detail, 'err');
  }
  finally { state.saving = false; renderControls(); }
}
function logNotice(message, retry) {
  const box = $('#logNotice'); box.hidden = !message; box.replaceChildren(); if (!message) return;
  const label = document.createElement('span'); label.textContent = message; box.append(label);
  if (retry) { const button = document.createElement('button'); button.type = 'button'; button.id = 'btnLogRetry'; button.className = 'btn btn--sm'; button.textContent = '重试'; button.addEventListener('click', retry); box.append(button); }
}
function loadLogFiles() {
  if (state.logsPromise) return state.logsPromise;
  $('#btnLogRefresh').disabled = true; $('#logFiles').setAttribute('aria-busy', 'true'); logNotice('正在读取日志文件…');
  state.logsPromise = (async () => {
    try {
      const data = await request('/api/logs'); if (!Array.isArray(data.files)) throw new Error('日志列表格式不正确');
      text('#logsDir', data.dir || '—'); const box = $('#logFiles'); box.replaceChildren();
      if (!data.files.length) {
        clearLogSelection();
        const empty = document.createElement('p'); empty.className = 'empty-state'; empty.textContent = '还没有日志文件'; box.append(empty);
        text('#logName', '未选择文件'); text('#logBody', '客户端生成日志后，会在这里显示。');
      } else {
        for (const file of data.files) {
          const button = document.createElement('button'); button.type = 'button'; button.className = 'log-file'; button.dataset.file = file.name;
          const name = document.createElement('span'); name.className = 'log-file__name'; name.textContent = file.name;
          const meta = document.createElement('span'); meta.className = 'log-file__meta'; meta.textContent = file.current ? '当前 · ' + bytes(file.size) : bytes(file.size);
          button.append(name, meta); button.title = new Date(file.mtime * 1000).toLocaleString();
          button.addEventListener('click', () => { state.logFile = file.name; markLogSelection(); loadLogFile(); syncLogTimer(); }); box.append(button);
        }
        if (!data.files.some(file => file.name === state.logFile)) {
          state.logFile = data.files.find(file => file.current)?.name || data.files[0].name;
        }
        markLogSelection();
      }
      logNotice(''); loadLogFile();
    } catch (error) { logNotice('读取日志列表失败：' + error.message, loadLogFiles); }
    finally { $('#btnLogRefresh').disabled = false; $('#logFiles').setAttribute('aria-busy', 'false'); }
  })().finally(() => { state.logsPromise = null; });
  return state.logsPromise;
}
function markLogSelection() { document.querySelectorAll('.log-file').forEach(button => { const selected = button.dataset.file === state.logFile; button.classList.toggle('is-active', selected); button.setAttribute('aria-pressed', String(selected)); }); }
function clearLogSelection() {
  state.logFile = null; state.logSequence++; state.logRequest = null;
  $('#logBody').setAttribute('aria-busy', 'false'); syncLogTimer();
}
function loadLogFile(quiet = false) {
  const file = state.logFile; if (!file) return Promise.resolve();
  if (state.logRequest?.file === file) return state.logRequest.promise;
  const sequence = ++state.logSequence;
  if (!quiet) { text('#logName', file); $('#logBody').setAttribute('aria-busy', 'true'); logNotice('正在读取日志…'); }
  const promise = (async () => {
    try {
      const content = await request('/api/logs?file=' + encodeURIComponent(file), {}, 'text'); if (sequence !== state.logSequence) return;
      const body = $('#logBody'), bottom = body.scrollHeight - body.scrollTop - body.clientHeight < 40;
      body.textContent = content || '这个日志文件还是空的。'; if (bottom) body.scrollTop = body.scrollHeight; logNotice('');
    } catch (error) { if (sequence === state.logSequence) logNotice('读取日志失败：' + error.message, loadLogFile); }
    finally {
      if (sequence === state.logSequence) $('#logBody').setAttribute('aria-busy', 'false');
      if (state.logRequest?.promise === promise) state.logRequest = null;
    }
  })();
  state.logRequest = { file, promise }; return promise;
}
function syncLogTimer() {
  clearInterval(state.logTimer); state.logTimer = null;
  if (state.page === 'logs' && $('#logFollow').checked) {
    state.logTimer = setInterval(() => {
      if (document.hidden) return;
      if (state.logFile) loadLogFile(true); else loadLogFiles();
    }, 3000);
  }
}
async function connectionCommand(action) {
  if (state.command) return;
  const disconnect = action === 'disconnect', reauth = action === 'restartAuth';
  if ((disconnect || reauth) && !await confirmAction(disconnect ? '断开校园网连接？' : '重新认证？', disconnect ? '将登出当前会话并暂停自动重连，直到你再次点击连接。' : '将先登出再重新登录，其间网络会短暂中断。', disconnect ? '断开连接' : '重新认证')) return;
  state.command = disconnect ? '正在断开连接' : '正在连接'; renderStatus();
  try { if (await post('/api/' + action) !== 204) throw new Error('客户端未确认请求'); toast('操作已提交，正在确认最新状态'); }
  catch (error) { toast('操作失败：' + error.message, 'err'); }
  finally { state.command = ''; await pollStatus(true); }
}
async function forceLogout() {
  const busy = () => state.command || state.forceLogoutQueued || state.auth?.force_logout_pending;
  if (busy() || !await confirmAction('强制注销校园网会话？', '注销成功后会断开当前校园网会话，并暂停自动重连。', '强制注销')) return;
  if (busy()) return;
  const button = $('#btnForceLogout');
  state.forceLogoutSending = true;
  ++state.pollSequence; ++state.sysSequence;
  state.pollPromise = null; state.sysPromise = null;
  state.command = '正在提交强制注销'; renderStatus();
  text('#forceLogoutProgress', '正在提交强制注销请求。');
  try {
    const { status, body: reply } = await request('/api/forceLogout', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
    }, 'json-response');
    if (status === 202 && reply?.queued === true && reply.logged_out === undefined) {
      state.forceLogoutQueued = true;
      text('#forceLogoutProgress', '已提交强制注销，正在等待门户回应。');
    } else if (status === 200 && reply?.logged_out === true && reply.queued === undefined) {
      text('#forceLogoutProgress', '强制注销成功。');
    } else throw new Error('客户端未确认注销请求');
  } catch (error) { text('#forceLogoutProgress', '强制注销请求失败。' + error.message); }
  finally {
    state.forceLogoutSending = false;
    state.command = '';
    renderStatus();
    if (state.page === 'dashboard') (button.disabled ? $('#dashboardTitle') : button).focus();
    await pollStatus(true);
  }
}
function bind() {
  document.querySelectorAll('.nav__item').forEach(button => button.addEventListener('click', () => showPage(button.dataset.page)));
  $('#settingsForm').addEventListener('submit', event => event.preventDefault());
  $('#settingsForm').addEventListener('input', event => {
    if (!FIELDS.includes(event.target.id)) return;
    updateDirty(true); text('#saveMsg', ''); event.target.removeAttribute('aria-invalid');
    const hint = document.querySelector(`[data-error-for="${event.target.id}"]`); if (hint) hint.textContent = '';
    text('#logLvName', LEVELS[Number($('#fLogLv').value)] || '—'); renderControls();
  });
  $('#fProvince').addEventListener('change', renderControls);
  $('#fPasswordAction').addEventListener('change', () => { if ($('#fPasswordAction').value !== 'set') $('#fPass').value = ''; updateDirty(true); clearErrors(); renderControls(); });
  for (const id of ['#fEnabled', '#fWebExternal']) $(id).addEventListener('click', () => { setSwitch(id, !getSwitch(id)); updateDirty(true); renderControls(); });
  $('#btnPeek').addEventListener('click', () => { const show = $('#fPass').type === 'password'; $('#fPass').type = show ? 'text' : 'password'; text('#btnPeek', show ? '隐藏' : '显示'); $('#btnPeek').setAttribute('aria-pressed', String(show)); });
  $('#btnSave').addEventListener('click', () => saveConfig()); $('#btnApply').addEventListener('click', () => saveConfig(true));
  $('#btnReload').addEventListener('click', async () => { if (await canDiscard()) { fillForm(state.cfg); text('#saveMsg', '已放弃更改'); } });
  $('#btnRefresh').addEventListener('click', async () => { if (!await canDiscard()) return; await Promise.all([pollStatus(true), loadConfig()]); if (state.page === 'logs') await loadLogFiles(); });
  $('#btnReauth').addEventListener('click', () => connectionCommand('restartAuth')); $('#btnDisconnect').addEventListener('click', () => connectionCommand(state.auth?.offline ? 'connect' : 'disconnect'));
  $('#btnForceLogout').addEventListener('click', forceLogout);
  $('#btnLogRefresh').addEventListener('click', () => loadLogFiles()); $('#logFollow').addEventListener('change', syncLogTimer);
  window.addEventListener('beforeunload', event => { if (state.dirty) { event.preventDefault(); event.returnValue = ''; } });
}
async function boot() {
  initTheme(); bind(); renderControls(); text('#abUrl', location.origin);
  state.pollTimer = setInterval(() => { if (!document.hidden) pollStatus(); }, 3000);
  await Promise.all([pollStatus(), loadConfig(), state.sysPromise]); if (state.sys?.configured === false) showPage('settings');
}
if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded', boot);
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { readProbeState, deriveOnlineState, describeStatus };
}
