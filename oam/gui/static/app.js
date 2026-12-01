// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
'use strict';

const S = { blocks: [], byId: {}, groups: [], selected: null, filter: '', live: false };
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(method, url, body) {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(url, opt);
  if (!r.ok) throw new Error(await r.text() || r.status);
  return r.headers.get('content-type')?.includes('json') ? r.json() : r.text();
}

// ---- load ----
async function load() {
  const m = await api('GET', '/api/model');
  S.blocks = m.blocks; S.groups = m.groups; S.live = !!m.live;
  S.byId = Object.fromEntries(m.blocks.map(b => [b.id, b]));
  renderMode();
  renderSidebar();
  await refreshSummary();
  if (S.selected && S.byId[S.selected]) renderDetail(S.byId[S.selected]);
  else if (S.blocks.length) select(S.blocks[0].id);
}

function renderMode() {
  $('#mode').innerHTML = S.live
    ? '<span class="badge text-bg-success"><span class="live-dot me-1"></span>LIVE</span>'
    : '<span class="badge text-bg-secondary" title="Seeded sample data — start with OAM_GUI_LIVE=1 to scrape the fleet">SAMPLE</span>';
}

async function refreshSummary() {
  const s = await api('GET', '/api/summary');
  const a = s.alarms;
  const totalAl = a.critical + a.major + a.minor + a.warning;
  $('#summary').innerHTML = `
    <span class="navbar-text small">
      <span class="badge rounded-pill text-bg-secondary">${s.nfCount} NFs</span>
      <span class="ms-1"><span class="dot up d-inline-block align-middle"></span> ${s.up}</span>
      <span class="ms-1"><span class="dot degraded d-inline-block align-middle"></span> ${s.degraded}</span>
      <span class="ms-1"><span class="dot down d-inline-block align-middle"></span> ${s.down}</span>
    </span>
    <span class="navbar-text small">
      <i class="bi bi-bell-fill ${totalAl ? 'text-warning' : 'text-white-50'}"></i>
      ${a.critical ? `<span class="badge sev-critical ms-1">${a.critical} crit</span>` : ''}
      ${a.major ? `<span class="badge sev-major ms-1">${a.major} maj</span>` : ''}
      ${a.minor ? `<span class="badge sev-minor ms-1">${a.minor} min</span>` : ''}
      ${a.warning ? `<span class="badge sev-warning ms-1">${a.warning} warn</span>` : ''}
      ${totalAl ? '' : '<span class="text-white-50 ms-1">no active alarms</span>'}
    </span>`;
}

// ---- sidebar ----
function renderSidebar() {
  const f = S.filter.toLowerCase();
  let html = '';
  for (const g of S.groups) {
    const items = S.blocks.filter(b => b.group === g &&
      (!f || b.id.includes(f) || b.name.toLowerCase().includes(f) || b.full.toLowerCase().includes(f)));
    if (!items.length) continue;
    html += `<h6 class="grp-hdr">${esc(g)}</h6>`;
    for (const b of items) {
      const nAl = b.alarms.filter(a => !a.cleared).length;
      html += `<button class="blk ${b.id === S.selected ? 'active' : ''}" data-id="${b.id}">
        <span class="dot ${b.status}" title="${b.status}"></span>
        <span class="flex-grow-1">
          <span class="blk-id">${esc(b.name)}</span>
          <span class="blk-full d-block">${esc(b.full)}</span>
        </span>
        ${nAl ? `<span class="badge rounded-pill text-bg-warning">${nAl}</span>` : ''}
      </button>`;
    }
  }
  $('#blocks').innerHTML = html || '<p class="text-secondary small p-3">No match.</p>';
  $('#blocks').querySelectorAll('.blk').forEach(el => el.onclick = () => select(el.dataset.id));
}

// ---- detail ----
function select(id) {
  S.selected = id;
  renderSidebar();
  renderDetail(S.byId[id]);
}

function statusBadge(s) {
  const map = { up: 'text-bg-success', degraded: 'text-bg-warning', down: 'text-bg-danger' };
  return `<span class="badge ${map[s] || 'text-bg-secondary'}"><span class="dot ${s} d-inline-block me-1 align-middle"></span>${esc(s)}</span>`;
}
const specBadges = (a) => (a || []).map(s => `<span class="badge text-bg-light border badge-spec me-1">${esc(s)}</span>`).join('');

function liveBadge(b) {
  const L = b.live;
  if (!L || L.source !== 'live')
    return '<span class="badge text-bg-light border text-secondary" title="Seeded sample data">sample data</span>';
  if (!L.ok)
    return `<span class="badge text-bg-danger" title="${esc(L.detail || '')}"><i class="bi bi-wifi-off me-1"></i>unreachable</span>`;
  const when = (L.at || '').replace('T', ' ').replace('Z', ' UTC');
  return `<span class="badge text-bg-success" title="${esc(L.probe || '')}"><span class="live-dot me-1"></span>live · ${esc(when)}</span>`;
}

function renderDetail(b) {
  const tab = (id, label, icon, n) => `<li class="nav-item"><button class="nav-link${id === 'overview' ? ' active' : ''}" data-bs-toggle="tab" data-bs-target="#tab-${id}">
      <i class="bi ${icon} me-1"></i>${label}${n ? ` <span class="badge rounded-pill text-bg-secondary">${n}</span>` : ''}</button></li>`;
  const nAl = b.alarms.filter(a => !a.cleared).length;

  $('#detail').classList.remove('text-secondary', 'd-flex', 'align-items-center', 'justify-content-center');
  $('#detail').innerHTML = `
    <div class="detail-hero pb-3 mb-3">
      <div class="d-flex align-items-center gap-3 flex-wrap">
        <h3>${esc(b.name)}</h3>${statusBadge(b.status)}
        <span class="badge text-bg-light border">${esc(b.group)}</span>
        ${liveBadge(b)}
      </div>
      <div class="text-secondary">${esc(b.full)}</div>
      <p class="mt-2 mb-0">${esc(b.desc)}</p>
    </div>
    <ul class="nav nav-tabs mb-3">
      ${tab('overview', 'Overview', 'bi-info-circle')}
      ${tab('config', 'Config', 'bi-sliders', b.config.length)}
      ${tab('fm', 'FM', 'bi-bell', nAl)}
      ${tab('kpi', 'KPI / PM', 'bi-graph-up', b.kpis.length)}
      ${tab('iface', 'Interfaces', 'bi-plugin', b.interfaces.length)}
    </ul>
    <div class="tab-content pb-4">
      <div class="tab-pane fade show active" id="tab-overview">${overviewTab(b)}</div>
      <div class="tab-pane fade" id="tab-config">${configTab(b)}</div>
      <div class="tab-pane fade" id="tab-fm">${fmTab(b)}</div>
      <div class="tab-pane fade" id="tab-kpi">${kpiTab(b)}</div>
      <div class="tab-pane fade" id="tab-iface">${ifaceTab(b)}</div>
    </div>`;
  wireDetail(b);
}

const row = (k, v) => `<tr><th class="text-secondary fw-normal" style="width:34%">${esc(k)}</th><td>${v}</td></tr>`;
function overviewTab(b) {
  return `<div class="row"><div class="col-lg-8">
    <table class="table table-sm">
      ${row('Workload', esc(b.kind) + ' · ' + b.replicas + ' replica' + (b.replicas === 1 ? '' : 's'))}
      ${row('SBI / endpoint', `<span class="mono">${esc(b.sbiPath)}</span>`)}
      ${row('State', esc(b.state))}
      ${row('Specs', specBadges(b.specs))}
    </table></div></div>`;
}

function configTab(b) {
  const rows = b.config.map(c => `<tr>
      <td class="mono">${esc(c.key)}</td>
      <td class="mono">${esc(c.value)}</td>
      <td class="text-end">${c.editable
        ? `<button class="btn btn-sm btn-outline-primary py-0 cfg-edit" data-key="${esc(c.key)}" data-val="${esc(c.value)}"><i class="bi bi-pencil"></i></button>`
        : '<span class="badge text-bg-light border">read-only</span>'}</td>
    </tr>`).join('');
  return `<p class="text-secondary sample-note">Configuration management (CM). Editable items write to the local model.</p>
    <table class="table table-sm align-middle"><thead><tr><th>Key</th><th>Value</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function fmTab(b) {
  if (!b.alarms.length) return '<div class="text-secondary"><i class="bi bi-check-circle text-success me-1"></i>No alarms.</div>';
  const rows = b.alarms.map(a => `<tr class="${a.cleared ? 'alarm-cleared' : ''}">
      <td><span class="badge sev-${a.severity} text-uppercase">${esc(a.severity)}</span></td>
      <td><div class="fw-semibold">${esc(a.name)}</div><div class="small text-secondary">${esc(a.detail)}</div></td>
      <td class="small text-secondary mono">${esc(a.raised)}</td>
      <td class="text-end">${a.cleared
        ? '<span class="badge text-bg-light border">cleared</span>'
        : `<button class="btn btn-sm btn-outline-success py-0 al-clear" data-id="${esc(a.id)}">Clear</button>`}</td>
    </tr>`).join('');
  return `<p class="text-secondary sample-note">Fault management (FM, TS 28.532/28.545). Clearing acknowledges the alarm locally.</p>
    <table class="table table-sm align-middle"><thead><tr><th>Severity</th><th>Alarm</th><th>Raised</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function kpiTab(b) {
  if (!b.kpis.length) return '<div class="text-secondary">No counters.</div>';
  const cards = b.kpis.map(k => `<div class="col-6 col-md-4 col-xl-3">
      <div class="kpi-card">
        <div class="kpi-val">${esc(k.value)} <span class="kpi-unit">${esc(k.unit)}</span></div>
        <div class="kpi-name">${esc(k.name)}</div>
        ${k.spec ? `<div class="mt-1"><span class="badge text-bg-light border badge-spec">${esc(k.spec)}</span></div>` : ''}
      </div></div>`).join('');
  return `<p class="text-secondary sample-note">Performance counters (PM, TS 28.552/28.554).</p>
    <div class="row g-3">${cards}</div>`;
}

function ifaceTab(b) {
  if (!b.interfaces.length) return '<div class="text-secondary">No SBI/reference points listed.</div>';
  const rows = b.interfaces.map(i => `<tr>
      <td class="fw-semibold">${esc(i.name)}</td><td>${esc(i.peer)}</td>
      <td class="mono">${esc(i.protocol)}</td>
      <td><span class="badge text-bg-light border badge-spec">${esc(i.spec)}</span></td>
    </tr>`).join('');
  return `<table class="table table-sm align-middle"><thead><tr><th>Interface</th><th>Peer</th><th>Protocol</th><th>Spec</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// ---- actions ----
let cfgModal, cfgCtx = {};
function wireDetail(b) {
  $('#detail').querySelectorAll('.cfg-edit').forEach(el => el.onclick = () => {
    cfgCtx = { id: b.id, key: el.dataset.key };
    $('#cfgKey').textContent = el.dataset.key;
    $('#cfgValue').value = el.dataset.val;
    cfgModal.show();
  });
  $('#detail').querySelectorAll('.al-clear').forEach(el => el.onclick = async () => {
    await api('POST', `/api/nfs/${b.id}/alarms/${el.dataset.id}/clear`);
    const fresh = await api('GET', `/api/nfs/${b.id}`);
    S.byId[b.id] = fresh; S.blocks = S.blocks.map(x => x.id === b.id ? fresh : x);
    renderDetail(fresh); renderSidebar(); refreshSummary();
    // keep the FM tab open after clearing
    new bootstrap.Tab($('#detail [data-bs-target="#tab-fm"]')).show();
  });
}

async function saveConfig() {
  const val = $('#cfgValue').value;
  const updated = await api('PUT', `/api/nfs/${cfgCtx.id}/config`, { key: cfgCtx.key, value: val });
  const b = S.byId[cfgCtx.id];
  b.config = b.config.map(c => c.key === updated.key ? updated : c);
  cfgModal.hide();
  renderDetail(b);
  new bootstrap.Tab($('#detail [data-bs-target="#tab-config"]')).show();
}

// ---- boot ----
window.addEventListener('DOMContentLoaded', () => {
  cfgModal = new bootstrap.Modal($('#cfgModal'));
  $('#cfgSave').onclick = saveConfig;
  $('#cfgValue').addEventListener('keydown', e => { if (e.key === 'Enter') saveConfig(); });
  $('#filter').addEventListener('input', e => { S.filter = e.target.value; renderSidebar(); });
  $('#refreshBtn').onclick = async () => {
    const btn = $('#refreshBtn'), icon = btn.querySelector('i');
    btn.disabled = true; icon.classList.add('spin');
    try { await api('POST', '/api/refresh'); await load(); }
    catch (e) { console.error(e); }
    finally { btn.disabled = false; icon.classList.remove('spin'); }
  };
  $('#themeBtn').onclick = () => {
    const el = document.documentElement;
    el.dataset.bsTheme = el.dataset.bsTheme === 'dark' ? 'light' : 'dark';
    $('#themeBtn').innerHTML = `<i class="bi ${el.dataset.bsTheme === 'dark' ? 'bi-sun' : 'bi-moon-stars'}"></i>`;
  };
  load().catch(e => $('#detail').innerHTML = `<div class="alert alert-danger m-4">Failed to load: ${esc(e.message)}</div>`);
});
