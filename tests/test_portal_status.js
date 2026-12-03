'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { readProbeState, deriveOnlineState, describeStatus } = require('../portal/assets/js/app.js');

const baseSys = { configured: true, program_enabled: true };

// 1. ONLINE + internet 'up' + probe 'timeout' => '在线（探测超时）', never offline or proxy hint.
{
  const auth = {
    status: true, reachable: true, offline: false, probe: 'timeout',
    network: { internet: 'up', probe: 'timeout', stale: false, configured: true, service_reachable: true },
  };
  const online = deriveOnlineState(auth);
  assert.strictEqual(online, 'ok');
  assert.strictEqual(readProbeState(auth), 'timeout');
  const view = describeStatus({ auth, sys: baseSys, online, command: '', statusLoaded: true, statusError: false });
  assert.strictEqual(view.title, '在线（探测超时）');
  assert.strictEqual(view.onlineLabel, '在线（探测超时）');
  assert.strictEqual(view.kind, 'ok');
  assert.ok(!view.title.includes('离线') && !view.hint.includes('离线'));
  assert.ok(!view.hint.includes('代理') && !view.hint.includes('VPN'));
  assert.ok(!view.probeTooltip.includes('代理') && !view.probeTooltip.includes('VPN'));
  assert.ok(view.probeTooltip.includes('超时'));
}

// 2. ONLINE + internet 'up' + probe 'failed' => '在线（探测失败）'.
{
  const auth = {
    status: true, reachable: true, offline: false, probe: 'failed',
    network: { internet: 'up', probe: 'failed', stale: false, configured: true, service_reachable: true },
  };
  const online = deriveOnlineState(auth);
  assert.strictEqual(online, 'ok');
  const view = describeStatus({ auth, sys: baseSys, online, command: '', statusLoaded: true, statusError: false });
  assert.strictEqual(view.title, '在线（探测失败）');
  assert.strictEqual(view.onlineLabel, '在线（探测失败）');
  assert.ok(view.probeTooltip.includes('失败'));
}

// 3. ONLINE + internet 'up' + probe 'ok' => normal connected label.
{
  const auth = {
    status: true, reachable: true, offline: false, probe: 'ok',
    network: { internet: 'up', probe: 'ok', stale: false, configured: true, service_reachable: true },
  };
  const online = deriveOnlineState(auth);
  const view = describeStatus({ auth, sys: baseSys, online, command: '', statusLoaded: true, statusError: false });
  assert.strictEqual(view.title, '已连接并认证');
  assert.strictEqual(view.onlineLabel, '已连接');
}

// 4. probe 'stale' keeps '状态未知' (both offline and online).
for (const status of [false, true]) {
  const auth = {
    status, reachable: true, offline: false, probe: 'stale',
    network: { internet: 'down', probe: 'stale', stale: true, configured: true, service_reachable: true },
  };
  const online = deriveOnlineState(auth);
  assert.strictEqual(online, 'unknown');
  const view = describeStatus({ auth, sys: baseSys, online, command: '', statusLoaded: true, statusError: false });
  assert.ok(view.title.includes('状态未知'));
  assert.strictEqual(view.onlineLabel, '状态未知');
}

// 5. Offline + probe 'timeout' => unavailable, never shows proxy/VPN hint.
{
  const auth = {
    status: false, reachable: true, offline: false, probe: 'timeout',
    network: { internet: 'down', probe: 'timeout', stale: false, configured: true, service_reachable: true },
  };
  const online = deriveOnlineState(auth);
  assert.strictEqual(online, 'offline');
  const view = describeStatus({ auth, sys: baseSys, online, command: '', statusLoaded: true, statusError: false });
  assert.strictEqual(view.title, '互联网连接不可用');
  assert.strictEqual(view.onlineLabel, '不可用');
  assert.ok(!view.hint.includes('代理') && !view.hint.includes('VPN'));
  assert.ok(!view.probeTooltip.includes('代理') && !view.probeTooltip.includes('VPN'));
}

// 6. Accessibility: hero status sits inside a polite live region in portal/index.html.
{
  const html = fs.readFileSync(path.join(__dirname, '..', 'portal', 'index.html'), 'utf8');
  assert.ok(html.includes('role="status" aria-live="polite"'), 'Missing polite live region for hero status');
  assert.ok(html.includes('id="heroState"'));
}

console.log('portal.status OK');
