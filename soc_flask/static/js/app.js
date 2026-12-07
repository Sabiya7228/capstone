/*
 * app.js - wires the SentinelSOC interface to the live Flask API.
 *
 * - The visible screen refreshes itself every 3 seconds, so alerts appear
 *   without any button press.
 * - Every piece of data is HTML-escaped before display (events can come from
 *   outside through /api/ingest, so they are untrusted).
 * - Buttons use data-* attributes + delegated click handlers (no inline
 *   onclick strings built from data).
 * - Email Security / PCAP / Certificates are static mockups: no API calls.
 * - Nothing on screen is invented: every number comes from an API response.
 */

const REFRESH_MS = 3000;
let currentScreen = 'dashboard';
let searchQuery = '';
let simRunning = false;
let silenced = [];
let serverDownShown = false;
let lastHealth = {};          // source_id -> freshness % (from /api/summary), reused on Log Health
let eventRows = [];           // last rows shown on Security Events (for the details modal)
let cfgDirty = false;

// ---------------------------------------------------------------- helpers
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const $ = (id) => document.getElementById(id);
const icon = (name, cls = '') => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

const SEV_PILL = (sev) => {
  const cls = sev === 'Critical' ? 'critical' : sev === 'Moderate' ? 'moderate' : 'low';
  return `<span class="pill ${cls}">${esc(sev)}</span>`;
};
const STATUS_CLASS = (st) =>
  st === 'Open' ? 'status-open' : (st === 'Response Applied' || st === 'Acknowledged') ? 'status-action' : 'status-ok';
const STATUS_TEXT = (st) => `<span class="st ${STATUS_CLASS(st)}">${esc(st)}</span>`;

function fmtTime(iso) {
  if (!iso || iso === '-') return '-';
  const d = new Date(iso);
  if (isNaN(d)) return esc(iso);
  return d.toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtRemaining(ms) {
  if (ms <= 0) return 'Expiring';
  const m = Math.floor(ms / 60000), h = Math.floor(m / 60), d = Math.floor(h / 24);
  if (d >= 1) return `${d}d ${h % 24}h`;
  if (h >= 1) return `${h}h ${String(m % 60).padStart(2, '0')}m`;
  return `${Math.max(m, 1)}m`;
}

const setState = (id, state) => { const el = $(id); if (el) el.dataset.state = state; };
function setBadge(id, n) { const el = $(id); if (!el) return; el.textContent = n > 99 ? '99+' : n; el.hidden = !n; }
const emptyBlock = (ic, title, text) =>
  `<div class="empty"><span class="empty-ic">${icon(ic)}</span><b>${esc(title)}</b><span>${esc(text)}</span></div>`;
const emptyRow = (cols, text) => `<tr><td colspan="${cols}" class="empty-row">${text}</td></tr>`;

// ---------------------------------------------------------------- toast
window.toast = function (msg, ms = 2800, type) {
  const t = $('toastbox');
  const text = String(msg ?? '');
  if (!type) type = /^(Action failed|Not saved|Cannot reach|Error)/i.test(text) ? 'error' : 'info';
  const ic = type === 'error' ? 'circle-alert' : type === 'success' ? 'circle-check' : 'info';
  t.dataset.type = type;
  t.innerHTML = `<span class="t-ic">${icon(ic)}</span><span class="t-msg"></span>`;
  t.querySelector('.t-msg').textContent = text;           // message text is never parsed as HTML
  t.classList.remove('show'); void t.offsetWidth; t.classList.add('show');
  t.style.display = '';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => t.classList.remove('show'), ms);
};

async function api(url, method = 'GET', body) {
  const opts = { method };
  if (body !== undefined) {
    opts.headers = { 'Content-Type': 'application/json' };
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(url, opts);
  let data = null;
  try { data = await res.json(); } catch (e) { /* not json */ }
  if (!res.ok && !(data && (data.error || data.errors))) throw new Error(`${url} -> ${res.status}`);
  return data;
}

// run an async action with a loading spinner on its button
async function withLoading(btn, fn) {
  if (!btn) return fn();
  btn.classList.add('is-loading'); btn.setAttribute('aria-busy', 'true');
  try { return await fn(); } finally { btn.classList.remove('is-loading'); btn.removeAttribute('aria-busy'); }
}

// ---------------------------------------------------------------- navigation
const screens = [...document.querySelectorAll('.screen')];
const mqMobile = window.matchMedia('(max-width: 960px)');

function closeNav() {
  document.body.classList.remove('nav-open');
  $('navToggle')?.setAttribute('aria-expanded', 'false');
}

function go(id, btn) {
  const target = document.getElementById(id);
  if (!target) return;
  screens.forEach((s) => s.classList.toggle('active', s === target));
  const navBtn = (btn && btn.classList && btn.classList.contains('nav-item')) ? btn
    : document.querySelector(`.nav-item[data-screen="${id}"]`);
  document.querySelectorAll('.nav-item').forEach((b) => {
    const on = b === navBtn;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  });
  if (navBtn) {
    $('pageTitle').textContent = navBtn.dataset.title;
    $('pageGroup').textContent = navBtn.dataset.group;
    document.title = `${navBtn.dataset.title} · SentinelSOC`;
  }
  closeNav();
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (window.onScreenShown) window.onScreenShown(id);
}
window.go = go;

// ---------------------------------------------------------------- modal (event details)
let modalReturnFocus = null;
function openEventModal(r) {
  $('mtitle').textContent = r.event;
  $('modalSub').textContent = `Security finding · ${r.severity}`;
  $('m1').textContent = r.source;
  $('m2').innerHTML = SEV_PILL(r.severity);
  $('m3').textContent = r.detection;
  $('m4').innerHTML = STATUS_TEXT(r.status);
  $('m5').textContent = r.src_ip;
  $('m6').textContent = fmtTime(r.time);
  modalReturnFocus = document.activeElement;
  $('modal').classList.add('show');
  $('modal').querySelector('.close').focus();
}
function closeModal() {
  $('modal').classList.remove('show');
  if (modalReturnFocus && modalReturnFocus.focus) modalReturnFocus.focus();
}
window.closeModal = closeModal;

// ---------------------------------------------------------------- simulator session log
function simLog(html) {
  const box = $('simLog');
  const t = new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  if (box.dataset.started !== '1') { box.innerHTML = ''; box.dataset.started = '1'; }
  box.insertAdjacentHTML('beforeend', `<div class="term-line"><time>${t}</time><span>${html}</span></div>`);
  while (box.children.length > 40) box.firstElementChild.remove();
  box.scrollTop = box.scrollHeight;
}

// ---------------------------------------------------------------- dashboard
const ALERT_ICON = { LOG_DELAY: 'wifi-off', AUTH_FAILURE: 'key-round', NETWORK_THREAT: 'radar' };

function renderPosture(d) {
  const lvl = $('postureLevel'), why = $('postureWhy');
  const crit = d.priority_alerts.filter((a) => a.severity === 'Critical' && a.alert_type !== 'LOG_DELAY').length;
  let level, label, text;
  if (crit) { level = 'critical'; label = 'Critical'; text = `${plural(crit, 'critical alert')} awaiting review.`; }
  else if (d.active_alerts) { level = 'elevated'; label = 'Elevated'; text = `${plural(d.active_alerts, 'open alert')} in the queue.`; }
  else if (d.delayed_sources) { level = 'guarded'; label = 'Guarded'; text = `${plural(d.delayed_sources, 'log source')} silent.`; }
  else if (!d.health.length) { level = 'unknown'; label = 'Standby'; text = 'No log sources reporting yet.'; }
  else { level = 'calm'; label = 'Calm'; text = 'No open alerts; all sources reporting.'; }
  lvl.dataset.level = level; lvl.textContent = label; why.textContent = text;

  // one blip per priority alert, placed deterministically from its id
  const col = { Critical: 'var(--crit)', Moderate: 'var(--mod)', Low: 'var(--low)' };
  $('radarBlips').innerHTML = d.priority_alerts.map((a) => {
    const ang = (a.alert_id * 137.508) % 360 * Math.PI / 180;
    const rad = 30 + ((a.alert_id * 53) % 40);
    const x = 50 + (rad / 88) * 50 * Math.cos(ang), y = 50 + (rad / 88) * 50 * Math.sin(ang);
    return `<span class="blip" style="left:${x.toFixed(1)}%;top:${y.toFixed(1)}%;--b:${col[a.severity] || 'var(--rose)'}"></span>`;
  }).join('');
}

function renderChart(chart) {
  const max = Math.max(...chart.map((b) => b.events), 1);
  const total = chart.reduce((s, b) => s + b.events, 0);
  $('chartTotal').textContent = total.toLocaleString();
  $('chartPeak').textContent = Math.max(...chart.map((b) => b.events), 0).toLocaleString();
  $('mainChart').innerHTML = chart.map((b, i) => {
    const h = b.events ? Math.max(4, Math.round((b.events / max) * 100)) : 1.5;
    const ago = chart.length - 1 - i;
    const when = ago === 0 ? 'this minute' : `${ago} min ago`;
    const tip = `${b.events} event${b.events === 1 ? '' : 's'} · ${when}${b.critical ? ' · Critical alert' : ''}`;
    return `<div class="barwrap"><span class="tip">${tip}</span><div class="bar ${b.critical ? 'red' : ''} ${b.events ? '' : 'zero'}" style="height:${h}%" title="${b.events} events"></div></div>`;
  }).join('');
}

function renderDonut(dist) {
  const C = 2 * Math.PI * 48;
  const total = dist.critical + dist.moderate + dist.low;
  $('donutTotal').textContent = total;
  let start = 0;
  [['donutCrit', dist.critical], ['donutMod', dist.moderate], ['donutLow', dist.low]].forEach(([id, n]) => {
    const len = total ? (n / total) * C : 0;
    const el = $(id);
    el.setAttribute('stroke-dasharray', `${len} ${C - len}`);
    el.setAttribute('stroke-dashoffset', String(-start));
    start += len;
  });
}

let lastHowState;
function renderHowPanel({ policy, engine, response_by_severity: counts }) {
  const stateKey = JSON.stringify([policy, counts, engine.ml_enabled, engine.model_ready,
    engine.triage_enabled, engine.triage_ready]);
  if (stateKey === lastHowState) return;
  const state = (enabled, ready) => !enabled ? 'Off' : ready ? 'Active' : 'Model unavailable';
  const pill = (level) => `<span class="pill ${level.toLowerCase()}">${level} ${counts[level.toLowerCase()]}</span>`;
  $('kpiResponsesSev').innerHTML = ['Critical', 'Moderate', 'Low'].map(pill).join('');
  const simulatedResponse = policy.auto_response
    ? `High-confidence alerts with an eligible source IP can create a simulated ${policy.block_hours}-hour restriction.`
    : 'Automatic IP restrictions are off. Alerts go to the analyst for review.';
  $('howCard').innerHTML = `
    <div class="card-head">
      <div><h3>How Automated Response Works</h3><p class="sub">The engine evaluates events from agents and the simulator as they arrive.</p></div>
      <span class="pill ${policy.auto_response ? 'low' : 'moderate'}">Auto-response ${policy.auto_response ? 'ON' : 'OFF'}</span>
    </div>
    <div class="policy-grid">
      <div class="policy-step"><b>Failed logins</b><small>${policy.failed_login_threshold}+ from one IP in ${policy.failed_login_window} seconds triggers an alert. At ${policy.critical_failed_logins} it becomes Critical.</small></div>
      <div class="policy-step"><b>Network anomalies</b><small>Isolation Forest scores unusual network activity. ${state(engine.ml_enabled, engine.model_ready)}.</small></div>
      <div class="policy-step"><b>GUIDE alert triage</b><small>The model classifies imported security alerts. ${state(engine.triage_enabled, engine.triage_ready)}.</small></div>
      <div class="policy-step"><b>Log freshness</b><small>A source silent for more than ${policy.log_delay_seconds} seconds raises a log-delay alert.</small></div>
    </div>
    <div class="table-wrap mt">
      <table>
        <thead><tr><th>Severity</th><th>Response</th><th>Actions logged</th></tr></thead>
        <tbody>
          <tr><td>${SEV_PILL('Critical')}</td><td>${simulatedResponse}</td><td>${counts.critical}</td></tr>
          <tr><td>${SEV_PILL('Moderate')}</td><td>Route to an analyst for review.</td><td>${counts.moderate}</td></tr>
          <tr><td>${SEV_PILL('Low')}</td><td>Record for routine review.</td><td>${counts.low}</td></tr>
        </tbody>
      </table>
    </div>
    <p class="sub">Actions count simulated restrictions and analyst notifications by current incident severity. Allowlisted IPs (${esc(policy.allowlist.join(', '))}) and alerts without an IP cannot trigger automatic restrictions.</p>`;
  lastHowState = stateKey;
}

async function loadDashboard() {
  let d;
  try {
    d = await api('/api/summary');
    serverDownShown = false;
  } catch (e) {
    $('liveStatus').textContent = 'Server unreachable';
    $('sideStatus').textContent = 'Server unreachable';
    $('heroEngine').textContent = 'Server unreachable';
    setState('liveBox', 'bad'); setState('sideStatusBox', 'bad'); setState('heroEngineBox', 'bad');
    if (!serverDownShown) { toast('Cannot reach the Flask server. Is python app.py still running?', 5000, 'error'); serverDownShown = true; }
    return;
  }
  simRunning = d.engine.simulator_running;
  silenced = d.engine.silenced || [];
  lastHealth = Object.fromEntries(d.health.map((h) => [h.label, h.pct]));

  // KPIs
  $('kpiActiveAlerts').textContent = d.active_alerts;
  $('kpiActiveAlertsNote').textContent = d.delayed_sources ? `${d.delayed_sources} silent source(s)` : (d.active_alerts ? 'Awaiting action' : 'Queue is clear');
  $('kpiActiveAlertsNote').className = 'metric-note ' + (d.active_alerts ? 'warn' : 'good');
  $('kpiCritical').textContent = d.critical_events;
  $('kpiCriticalNote').textContent = d.critical_events ? 'Review auto-responses' : 'None recorded';
  $('kpiCriticalNote').className = 'metric-note ' + (d.critical_events ? 'up' : 'good');
  $('kpiResponses').textContent = d.automated_responses;
  renderHowPanel(d);
  $('kpiResponsesNote').textContent = d.automated_responses ? 'Automatic blocks by the system' : 'No automatic blocks yet';
  $('kpiResponsesNote').className = 'metric-note ' + (d.automated_responses ? 'good' : '');
  $('kpiBlocks').textContent = d.active_blocks;
  $('kpiBlocksNote').textContent = `${d.active_blocks} IP(s) currently restricted (simulated)`;

  setBadge('navAlertCount', d.active_alerts);
  setBadge('notifCount', d.active_alerts);

  // top bar + sidebar status
  const engineOk = d.engine.monitor_running && d.engine.model_ready;
  $('liveStatus').textContent = engineOk ? (simRunning ? 'Monitoring active · simulator on' : 'Monitoring active') : 'Engine starting…';
  setState('liveBox', engineOk ? 'ok' : 'warn');
  $('sideStatus').textContent = !d.health.length ? 'Waiting for logs'
    : d.delayed_sources ? `${d.delayed_sources} source(s) silent` : 'All sources reporting';
  setState('sideStatusBox', !d.health.length ? 'idle' : d.delayed_sources ? 'warn' : 'ok');

  // hero
  $('heroEngine').textContent = engineOk ? `Engine online · ML ${d.engine.ml_enabled ? 'active' : 'off'}` : 'Engine starting';
  setState('heroEngineBox', engineOk ? 'ok' : 'warn');
  $('heroSim').textContent = simRunning ? 'Simulator running' : 'Simulator stopped';
  $('heroEvents').textContent = `${d.events_processed.toLocaleString()} events processed`;
  renderPosture(d);

  // simulator card
  $('simPill').textContent = simRunning ? 'running' : 'stopped';
  $('simPill').className = 'pill ' + (simRunning ? 'live-on' : 'live-off');
  $('simToggleLabel').textContent = simRunning ? 'Stop live traffic' : 'Start live traffic';
  $('simToggle').className = 'btn lg ' + (simRunning ? 'danger' : 'success');
  $('simToggleIcon').querySelector('use').setAttribute('href', simRunning ? '#i-square' : '#i-play');
  const isSil = silenced.includes('firewall-02');
  $('silenceBtnLabel').textContent = isSil ? 'Restore firewall-02' : 'Silence firewall-02';
  $('silenceBtnSub').textContent = isSil ? 'Source is silent; restoring closes its alert' : 'Stops one source; a log-delay alert follows';
  $('silenceBtn').setAttribute('aria-pressed', String(isSil));
  $('silenceIcon').querySelector('use').setAttribute('href', isSil ? '#i-signal' : '#i-wifi-off');

  renderChart(d.chart);

  // log freshness
  $('healthRows').innerHTML = d.health.length ? d.health.map((h) => {
    const cls = h.pct < 40 ? 'red' : h.pct < 80 ? 'warn' : '';
    return `<div class="healthrow"><span title="${esc(h.label)}">${esc(h.label)}</span><div class="track"><div class="fill ${cls}" style="width:${h.pct}%"></div></div><b>${h.pct}%</b></div>`;
  }).join('') : emptyBlock('server', 'No log sources yet', 'Start the simulator or send events to /api/ingest.');

  $('dashboardPills').innerHTML =
    `<span class="pill ${d.delayed_sources ? 'moderate' : 'low'}">${d.delayed_sources} silent source(s)</span>` +
    `<span class="pill info">${d.automated_responses} auto response(s)</span>` +
    `<span class="pill purple">${d.events_processed.toLocaleString()} events processed</span>`;

  $('priorityAlerts').innerHTML = d.priority_alerts.length ? d.priority_alerts.map((a) => `
    <div class="alert"><div class="aicon ${esc(a.severity.toLowerCase())}">${icon(ALERT_ICON[a.alert_type] || 'shield-alert', 'ic-sm')}</div>
    <div class="alert-body"><b>${esc(a.description)}</b><p>${SEV_PILL(a.severity)}<span class="tag">${esc(a.alert_type.replace('_', ' '))}</span><span class="mono">${fmtTime(a.updated_at)}</span></p></div></div>`).join('')
    : emptyBlock('shield-check', 'No open alerts', 'Quiet network, or nothing connected yet.');

  const dist = d.severity_distribution;
  const total = Math.max(dist.critical + dist.moderate + dist.low, 1);
  ['Critical', 'Moderate', 'Low'].forEach((name) => {
    const k = name.toLowerCase();
    $(`dist${name}N`).textContent = dist[k];
    $(`dist${name}Bar`).style.width = `${(dist[k] / total) * 100}%`;
  });
  renderDonut(dist);

  if (currentScreen === 'dashboard') loadSimStatus();
}

async function loadSimStatus() {
  try {
    const s = await api('/api/sim/status');
    $('simActive').textContent = s.active_attacks ? `${plural(s.active_attacks, 'attack')} running`
      : (s.running ? 'traffic flowing' : 'idle');
  } catch (e) { /* the summary call already reports connectivity */ }
}

// ---------------------------------------------------------------- events
async function loadEvents() {
  const params = new URLSearchParams();
  const sev = $('evsev').value, src = $('evsource').value;
  if (sev !== 'All Severity') params.set('severity', sev);
  if (src !== 'All Sources') params.set('source', src);
  if (searchQuery) params.set('q', searchQuery);
  $('evQueryChip').hidden = !searchQuery;
  $('evQueryText').textContent = searchQuery;
  let rows;
  try { rows = await api(`/api/events?${params}`); } catch (e) { return; }
  eventRows = rows;
  $('evCount').textContent = rows.length ? `${plural(rows.length, 'event')}${rows.length >= 200 ? ' (latest 200 shown)' : ''}` : 'No matching events';
  $('eventsBody').innerHTML = rows.length ? rows.map((r, i) => `
    <tr class="clickable sev-row sev-${esc(r.severity)}" data-idx="${i}" tabindex="0" aria-label="Open details for ${esc(r.event)}">
    <td class="mono">${fmtTime(r.time)}</td><td class="cell-text"><b>${esc(r.event)}</b></td><td class="mono">${esc(r.src_ip)}</td><td class="mono">${esc(r.source)}</td>
    <td>${SEV_PILL(r.severity)}</td><td class="nowrap">${r.detection === 'AI Model' ? icon('cpu', 'ic-xs') + ' ' : ''}${esc(r.detection)}</td><td>${STATUS_TEXT(r.status)}</td></tr>`).join('')
    : emptyRow(7, searchQuery ? `No events match “${esc(searchQuery)}”.` : 'No events yet. Start the simulator on the Command Center to generate traffic.');
}

// ---------------------------------------------------------------- alerts
async function loadAlerts() {
  let d;
  try { d = await api('/api/alerts'); } catch (e) { return; }
  $('alertCritN').textContent = d.counts.critical;
  $('alertModN').textContent = d.counts.moderate;
  $('alertLowN').textContent = d.counts.low;
  const tot = Math.max(d.counts.critical + d.counts.moderate + d.counts.low, 1);
  $('alertCritBar').style.width = `${(d.counts.critical / tot) * 100}%`;
  $('alertModBar').style.width = `${(d.counts.moderate / tot) * 100}%`;
  $('alertLowBar').style.width = `${(d.counts.low / tot) * 100}%`;
  $('alertsBody').innerHTML = d.queue.length ? d.queue.map((a) => {
    const live = a.raw_status === 'OPEN' || a.raw_status === 'RESPONDED' || a.raw_status === 'ACKNOWLEDGED';
    const btns = live ? `<div class="rowbtns">
      ${a.raw_status !== 'ACKNOWLEDGED' ? `<button class="btn small" data-action="ack" data-id="${a.alert_id}">${icon('check')}Acknowledge</button>` : ''}
      <button class="btn small ghost" data-action="fp" data-id="${a.alert_id}">${icon('ban')}False positive</button></div>` : '';
    return `<tr class="sev-row sev-${esc(a.priority)}" data-alert-id="${a.alert_id}" data-status="${esc(a.raw_status)}"><td>${SEV_PILL(a.priority)}</td><td class="cell-text"><b>${esc(a.finding)}</b></td>
      <td class="mono">${esc(a.source)}</td><td>${esc(a.risk)}</td><td class="cell-action">${esc(a.recommended_action)}</td>
      <td>${STATUS_TEXT(a.status)}</td><td>${btns}</td></tr>`;
  }).join('') : emptyRow(7, 'No alerts. Launch an attack from the Command Center to see the queue fill.');
}

// ---------------------------------------------------------------- logs
async function loadLogs() {
  let d;
  try { d = await api('/api/logs/health'); } catch (e) { return; }
  $('logsMonitoredN').textContent = d.counts.monitored;
  $('logsHealthyN').textContent = d.counts.healthy;
  $('logsDelayedN').textContent = d.counts.delayed;
  $('logsMissingN').textContent = d.counts.missing;
  $('logsBody').innerHTML = d.rows.length ? d.rows.map((r) => {
    const pct = lastHealth[r.source];
    const cls = pct === undefined ? '' : pct < 40 ? 'red' : pct < 80 ? 'warn' : '';
    const fresh = pct === undefined ? '<span class="mono">-</span>'
      : `<div class="fresh"><div class="track"><div class="fill ${cls}" style="width:${pct}%"></div></div><b>${pct}%</b></div>`;
    const pill = r.status === 'Healthy' ? 'low' : r.status === 'Missing' ? 'critical' : 'moderate';
    return `<tr><td><b class="mono">${esc(r.source)}</b></td><td>${fresh}</td><td class="mono">${fmtTime(r.last_received)}</td><td class="mono">${esc(r.alert_after)}</td><td class="mono">${esc(r.delay)}</td>
    <td><span class="pill ${pill}">${esc(r.status)}</span></td></tr>`;
  }).join('') : emptyRow(6, 'No log sources have reported yet.');
}

// ---------------------------------------------------------------- authentication
async function loadAuth() {
  let d;
  try { d = await api('/api/auth/summary'); } catch (e) { return; }
  $('authFailedN').textContent = d.counts.failed_attempts;
  $('authCrossN').textContent = d.counts.threshold_crossings;
  $('authBlockedN').textContent = d.counts.sources_blocked;
  $('authThreshold').textContent = `Alert at ${d.counts.threshold}+ failed logins per source${d.rows.length ? ` within ${d.rows[0].window}` : ''}`;
  $('authBody').innerHTML = d.rows.length ? d.rows.map((r) => {
    let action;
    if (r.blocked) action = `<span class="st status-action">Restricted</span>`;
    else if (r.allowlisted) action = `<span class="st status-ok">Allowlisted</span>`;
    else if (r.crosses_threshold) action = `<button class="btn danger small" data-action="restrict" data-ip="${esc(r.src_ip)}">${icon('shield-ban')}Restrict IP</button>`;
    else action = `<span class="st status-ok">Below threshold (${d.counts.threshold})</span>`;
    return `<tr class="sev-row sev-${esc(r.severity)}"><td><b class="mono">${esc(r.src_ip)}</b></td><td>${esc(r.target)}</td><td class="num"><b>${r.failures}</b></td><td class="mono">${esc(r.window)}</td><td>${SEV_PILL(r.severity)}</td><td>${action}</td></tr>`;
  }).join('') : emptyRow(6, 'No failed logins in the current window.');
}

// ---------------------------------------------------------------- response console
async function loadResponse() {
  let d, blocks;
  try { [d, blocks] = await Promise.all([api('/api/response/history'), api('/api/blocks')]); } catch (e) { return; }
  $('respActionsN').textContent = d.counts.actions_today;
  $('respActiveN').textContent = d.counts.active_restrictions;
  $('respPendingN').textContent = d.counts.pending_approval;
  const now = Date.now();
  $('blocksBody').innerHTML = blocks.length ? blocks.map((b) => {
    const start = new Date(b.blocked_at).getTime(), end = new Date(b.expires_at).getTime();
    let remaining = '<span class="mono">-</span>';
    if (!isNaN(start) && !isNaN(end) && end > start) {
      const pct = Math.max(0, Math.min(100, ((end - now) / (end - start)) * 100));
      remaining = `<div class="expiry"><div class="top"><b>${fmtRemaining(end - now)}</b><span>left</span></div><div class="track"><div class="fill" style="width:${pct.toFixed(1)}%"></div></div></div>`;
    }
    return `<tr><td><b class="mono">${esc(b.ip)}</b></td><td class="mono">${fmtTime(b.blocked_at)}</td><td class="mono">${fmtTime(b.expires_at)}</td><td>${remaining}</td><td>${esc(b.triggered_by)}</td>
    <td><div class="rowbtns"><button class="btn small" data-action="unblock" data-ip="${esc(b.ip)}">${icon('lock-open')}Unblock</button></div></td></tr>`;
  }).join('') : emptyRow(6, 'No IPs are currently restricted.');
  const STATUS_PILL = { Applied: 'purple', Lifted: 'low', Resolved: 'low' };
  $('responseBody').innerHTML = d.rows.length ? d.rows.map((r) => `
    <tr><td class="mono">${fmtTime(r.time)}</td><td class="cell-text">${esc(r.trigger)}</td><td class="mono">${esc(r.source)}</td>
    <td class="nowrap"><span class="actor ${r.actor === 'System' ? 'sys' : ''}">${icon(r.actor === 'System' ? 'cpu' : 'user-round', 'ic-xs')}${esc(r.actor)}</span></td><td><b>${esc(r.action)}</b></td>
    <td class="mono">${esc(r.duration)}</td><td><span class="pill ${STATUS_PILL[r.status] || 'info'}">${esc(r.status)}</span></td></tr>`).join('')
    : emptyRow(7, 'No response actions recorded yet.');
}

// ---------------------------------------------------------------- configuration
function setDirty(on) { cfgDirty = on; $('cfgUnsaved').classList.toggle('show', on); }

async function loadConfig() {
  const d = await api('/api/config');
  const s = d.settings;
  $('cfgDelay').value = s.LOG_DELAY_THRESHOLD_SECONDS;
  $('cfgFails').value = s.FAILED_LOGIN_THRESHOLD;
  $('cfgWindow').value = s.FAILED_LOGIN_WINDOW_SECONDS;
  $('cfgBlockHrs').value = s.IP_BLOCK_DURATION_HOURS;
  $('cfgMl').checked = s.ML_ENABLED;
  $('cfgTriage').checked = s.TRIAGE_ENABLED;
  $('cfgAuto').disabled = d.lan_mode;
  $('cfgAuto').checked = s.AUTO_RESPONSE_ENABLED;
  setDirty(false);
  $('policyPills').innerHTML =
    `<span class="pill ${s.AUTO_RESPONSE_ENABLED ? 'low' : 'moderate'}">Auto response ${s.AUTO_RESPONSE_ENABLED ? 'ON' : 'OFF'}</span>` +
    `<span class="pill info">${s.IP_BLOCK_DURATION_HOURS}-hour IP restriction</span>` +
    `<span class="pill info">Critical + high-confidence only</span>` +
    `<span class="pill purple">Allowlist: ${esc(d.allowlist.join(', '))}</span><span class="pill low">Audit logging enabled</span>`;
}

async function saveConfig() {
  const res = await api('/api/config', 'POST', {
    LOG_DELAY_THRESHOLD_SECONDS: $('cfgDelay').value,
    FAILED_LOGIN_THRESHOLD: $('cfgFails').value,
    FAILED_LOGIN_WINDOW_SECONDS: $('cfgWindow').value,
    IP_BLOCK_DURATION_HOURS: $('cfgBlockHrs').value,
    ML_ENABLED: $('cfgMl').checked,
    TRIAGE_ENABLED: $('cfgTriage').checked,
    ...(!$('cfgAuto').disabled && { AUTO_RESPONSE_ENABLED: $('cfgAuto').checked }),
  });
  if (res.ok) toast('Configuration saved. It applies immediately to new events.', 2800, 'success');
  else toast('Not saved: ' + res.errors.join('; '), 6000, 'error');
  loadConfig();
}

// ---------------------------------------------------------------- actions (one delegated handler)
document.addEventListener('click', async (ev) => {
  const el = ev.target.closest('[data-action],[data-attack]');
  if (!el) return;
  try {
    if (el.dataset.attack) {
      if (el.classList.contains('is-loading')) return;
      el.classList.remove('is-done', 'is-fail');
      el.classList.add('is-loading'); el.setAttribute('aria-busy', 'true');
      try {
        const r = await api('/api/sim/attack', 'POST', { kind: el.dataset.attack });
        if (!r || !r.ok) throw new Error((r && r.error) || 'attack rejected');
        toast(r.message + '. Watch the alerts appear.', 4500, 'success');
        simLog(`<span class="acc">attack</span> ${esc(el.dataset.attack)} <span class="ok">launched</span> <span class="dim">· ${esc(r.message)}</span>`);
        el.classList.add('is-done');
        setTimeout(() => el.classList.remove('is-done'), 2400);
        loadSimStatus();
      } catch (e) {
        el.classList.add('is-fail');
        simLog(`<span class="acc">attack</span> ${esc(el.dataset.attack)} <span class="err">failed · ${esc(e.message)}</span>`);
        throw e;
      } finally { el.classList.remove('is-loading'); el.removeAttribute('aria-busy'); }
      return;
    }
    const { action, id, ip } = el.dataset;
    if (action === 'ack') { await withLoading(el, () => api(`/api/alerts/${id}/acknowledge`, 'POST')); toast('Alert acknowledged', 2800, 'success'); loadAlerts(); loadDashboard(); }
    else if (action === 'fp') { await withLoading(el, () => api(`/api/alerts/${id}/false-positive`, 'POST')); toast('Marked as false positive and removed from the queue', 2800, 'success'); loadAlerts(); loadDashboard(); }
    else if (action === 'restrict') {
      const r = await withLoading(el, () => api('/api/auth/restrict', 'POST', { ip }));
      toast(r.ok ? `${ip} restricted (simulated block, recorded in the audit trail)` : r.error, 4000, r.ok ? 'success' : 'error'); loadAuth();
    } else if (action === 'unblock') { await withLoading(el, () => api('/api/blocks/unblock', 'POST', { ip })); toast(`${ip} unblocked`, 2800, 'success'); loadResponse(); loadDashboard(); }
  } catch (e) { toast('Action failed: ' + e.message, 4000, 'error'); }
});

// in-app links (data-go) and sidebar navigation
document.addEventListener('click', (ev) => {
  const nav = ev.target.closest('.nav-item[data-screen]');
  if (nav) { go(nav.dataset.screen, nav); return; }
  const link = ev.target.closest('[data-go]');
  if (link) go(link.dataset.go);
});

// ---------------------------------------------------------------- screen router + refresh loop
const LOADERS = { dashboard: loadDashboard, events: loadEvents, alerts: loadAlerts, logs: loadLogs, auth: loadAuth, response: loadResponse };

window.onScreenShown = function (id) {
  currentScreen = id;
  if (id === 'settings') loadConfig();
  if (LOADERS[id]) LOADERS[id]();
};

async function refresh() {
  if (document.hidden) return;
  loadDashboard();                                           // keeps top bar / sidebar status live
  if (currentScreen !== 'dashboard' && LOADERS[currentScreen]) LOADERS[currentScreen]();
}

// ---------------------------------------------------------------- clock + greeting (client time)
function tickClock() {
  const now = new Date();
  const h = now.getHours();
  const part = h < 5 ? 'evening' : h < 12 ? 'morning' : h < 18 ? 'afternoon' : 'evening';
  $('heroGreeting').textContent = `Good ${part}, Security Analyst.`;
  $('heroClock').textContent = now.toLocaleDateString(undefined, { weekday: 'short', day: '2-digit', month: 'short' }) + '  ' +
    now.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

// ---------------------------------------------------------------- shell: theme, sidebar, keyboard
function initShell() {
  const store = { get: (k) => { try { return localStorage.getItem(k); } catch (e) { return null; } },
                  set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked */ } } };

  if (document.documentElement.dataset.theme === 'light') document.querySelector('meta[name="theme-color"]').setAttribute('content', '#F8F2F5');
  $('themeBtn').addEventListener('click', () => {
    const light = document.documentElement.dataset.theme !== 'light';
    if (light) document.documentElement.dataset.theme = 'light'; else delete document.documentElement.dataset.theme;
    document.querySelector('meta[name="theme-color"]').setAttribute('content', light ? '#F8F2F5' : '#100D12');
    store.set('sentinel-theme', light ? 'light' : 'dark');
  });

  const rail = store.get('sentinel-rail');
  if (rail === '1' || (rail === null && window.innerWidth > 960 && window.innerWidth <= 1180)) document.body.classList.add('rail');
  $('collapseBtn').addEventListener('click', () => {
    const on = document.body.classList.toggle('rail');
    $('collapseBtn').setAttribute('aria-label', on ? 'Expand sidebar' : 'Collapse sidebar');
    store.set('sentinel-rail', on ? '1' : '0');
  });

  $('navToggle').addEventListener('click', () => {
    const open = document.body.classList.toggle('nav-open');
    $('navToggle').setAttribute('aria-expanded', String(open));
    if (open) document.querySelector('.nav-item.active')?.focus();
  });
  $('navScrim').addEventListener('click', closeNav);
  mqMobile.addEventListener?.('change', (e) => { if (!e.matches) closeNav(); });

  $('notifBtn').addEventListener('click', () => go('alerts'));

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if ($('modal').classList.contains('show')) closeModal();
      else if (document.body.classList.contains('nav-open')) closeNav();
      return;
    }
    const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName);
    if (e.key === '/' && !typing) { e.preventDefault(); $('globalSearch').focus(); }
  });
  $('modal').addEventListener('click', (e) => { if (e.target === $('modal')) closeModal(); });
}

document.addEventListener('DOMContentLoaded', () => {
  initShell();
  tickClock();
  setInterval(tickClock, 1000);

  $('simToggle').addEventListener('click', async () => {
    const btn = $('simToggle');
    const wasRunning = simRunning;
    try {
      await withLoading(btn, () => api(wasRunning ? '/api/sim/stop' : '/api/sim/start', 'POST'));
      toast(wasRunning ? 'Live traffic stopped. Silent sources will be flagged after the log-delay threshold.' : 'Live traffic started', 4500, 'success');
      simLog(wasRunning ? '<span class="acc">traffic</span> background traffic <span class="err">stopped</span>'
        : '<span class="acc">traffic</span> background traffic <span class="ok">started</span> <span class="dim">· firewall-01, firewall-02, auth-server-01</span>');
    } catch (e) { toast('Action failed: ' + e.message, 4000, 'error'); }
    loadDashboard();
  });
  $('silenceBtn').addEventListener('click', async () => {
    const btn = $('silenceBtn');
    const isSil = silenced.includes('firewall-02');
    btn.classList.add('is-loading');
    try {
      await api('/api/sim/silence', 'POST', { source: 'firewall-02', silenced: !isSil });
      toast(isSil ? 'firewall-02 restored. Its alert will close by itself.' : 'firewall-02 now silent. A Log Delay alert appears after the threshold (default 3 minutes; lower it in Configuration to see it faster).', 7000, 'success');
      simLog(isSil ? '<span class="acc">source</span> firewall-02 <span class="ok">restored</span>' : '<span class="acc">source</span> firewall-02 <span class="err">silenced</span> <span class="dim">· log-delay alert after threshold</span>');
    } catch (e) { toast('Action failed: ' + e.message, 4000, 'error'); }
    finally { btn.classList.remove('is-loading'); }
    loadDashboard();
  });
  $('resetBtn').addEventListener('click', async () => {
    if (!confirm('Delete all events, alerts, blocks and history?')) return;
    await withLoading($('resetBtn'), () => api('/api/data/reset', 'POST'));
    toast('All data cleared', 2800, 'success');
    simLog('<span class="acc">data</span> all events, alerts and history <span class="err">cleared</span>');
    refresh();
  });
  $('ackAllBtn').addEventListener('click', async () => {
    const ids = [...document.querySelectorAll('#alertsBody tr[data-status="OPEN"]')].map((r) => Number(r.dataset.alertId));
    if (!ids.length) return toast('No open alerts to acknowledge');
    const r = await withLoading($('ackAllBtn'), () => api('/api/alerts/acknowledge-all', 'POST', { ids }));
    toast(`${r.acknowledged} alert(s) acknowledged`, 2800, 'success');
    loadAlerts(); loadDashboard();
  });
  $('logsCheckBtn').addEventListener('click', async () => {
    await withLoading($('logsCheckBtn'), () => api('/api/logs/check', 'POST'));
    toast('Log health re-checked against the clock', 2800, 'success'); loadLogs();
  });
  $('authEvalBtn').addEventListener('click', async () => { await withLoading($('authEvalBtn'), loadAuth); toast('Refreshed', 2000, 'success'); });
  $('respTestBtn').addEventListener('click', async () => {
    const r = await withLoading($('respTestBtn'), () => api('/api/response/test-policy', 'POST'));
    toast(r.message, 9000);
  });
  $('saveConfigBtn').addEventListener('click', () => withLoading($('saveConfigBtn'), saveConfig));
  ['cfgDelay', 'cfgFails', 'cfgWindow', 'cfgBlockHrs', 'cfgMl', 'cfgTriage', 'cfgAuto'].forEach((id) =>
    $(id).addEventListener(id.startsWith('cfgM') || id === 'cfgAuto' ? 'change' : 'input', () => setDirty(true)));

  // Security Events filters
  $('evsev').addEventListener('change', loadEvents);
  $('evsource').addEventListener('change', loadEvents);
  document.querySelectorAll('.seg [data-sev]').forEach((b) => b.addEventListener('click', () => {
    document.querySelectorAll('.seg [data-sev]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    $('evsev').value = b.dataset.sev;
    $('evsev').dispatchEvent(new Event('change'));
  }));
  $('evQueryClear').addEventListener('click', () => {
    searchQuery = ''; $('globalSearch').value = '';
    loadEvents(); toast('Search cleared');
  });
  const openRow = (tr) => { const r = eventRows[Number(tr.dataset.idx)]; if (r) openEventModal(r); };
  $('eventsBody').addEventListener('click', (e) => { const tr = e.target.closest('tr[data-idx]'); if (tr) openRow(tr); });
  $('eventsBody').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const tr = e.target.closest('tr[data-idx]'); if (tr) { e.preventDefault(); openRow(tr); }
  });

  $('globalSearch').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    searchQuery = e.target.value.trim();
    go('events');
    toast(searchQuery ? `Showing events matching “${searchQuery}”` : 'Search cleared');
  });

  loadDashboard();
  setInterval(refresh, REFRESH_MS);
});
